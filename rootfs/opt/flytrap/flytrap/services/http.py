"""Minimal HTTP/1.1 decoy with persona sites. Captures form logins and Basic auth on any path."""
from __future__ import annotations

import asyncio
import base64
import html
import secrets
import time
import urllib.parse
from email.utils import formatdate

from .. import webui
from ..personas import fill
from .base import Conn

MAX_HEADER = 16384
MAX_BODY = 65536

USER_KEYS = ("user", "login", "name", "account", "agentid")
PASS_KEYS = ("pass", "pwd", "secret", "credential")


class Request:
    def __init__(self, method, path, query, version, headers, body):
        self.method, self.path, self.query, self.version = method, path, query, version
        self.headers, self.body = headers, body

    def form(self) -> dict:
        ctype = self.headers.get("content-type", "")
        if "application/x-www-form-urlencoded" in ctype or (self.body and b"=" in self.body[:200]):
            try:
                return {k: v[0] for k, v in urllib.parse.parse_qs(self.body.decode("latin-1"),
                                                                  keep_blank_values=True).items()}
            except Exception:
                return {}
        return {}


async def read_request(conn: Conn) -> Request | None:
    head = b""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 15          # whole header block, not per chunk (slowloris)
    while b"\r\n\r\n" not in head and b"\n\n" not in head:
        remaining = deadline - loop.time()
        if remaining <= 0:
            return None
        chunk = await asyncio.wait_for(conn.reader.read(2048), remaining)
        if not chunk:
            return None
        head += chunk
        if len(head) > MAX_HEADER:
            first = head.split(b"\n", 1)[0].decode("latin-1", "replace")[:200]
            if "/oauth/idp/" in first.lower():
                # CitrixBleed: an oversized Host header makes NetScaler leak memory (session tokens)
                conn.emit("exploit", severity="attempt", signature="NetScaler memory leak 'CitrixBleed' (CVE-2023-4966)",
                          method=first.split(" ")[0][:10], path=first[:200], body=f"header block over {MAX_HEADER} bytes")
            else:
                conn.emit("data", note=f"oversized HTTP header block (>{MAX_HEADER} bytes): {first[:80]!r}")
            return None
    sep = b"\r\n\r\n" if b"\r\n\r\n" in head else b"\n\n"
    head, _, body = head.partition(sep)
    lines = head.decode("latin-1").splitlines()
    if not lines:
        return None
    parts = lines[0].split(" ")
    if len(parts) < 2:
        conn.emit("data", note=f"non-HTTP data: {lines[0][:80]!r}")
        return None
    method, target = parts[0].upper(), parts[1]
    version = parts[2] if len(parts) > 2 else "HTTP/1.0"
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        headers[k.strip().lower()] = v.strip()
    raw_len = headers.get("content-length", "0") or "0"
    if raw_len.isascii() and raw_len.isdigit() and len(raw_len) <= 12:
        length = min(int(raw_len), MAX_BODY)
    else:
        # non-numeric or negative: read no body and close after the reply, as a strict server
        # would, so the rest of the stream is not parsed as a second request; the request line
        # and headers (which may carry a login) are still handled
        conn.emit("data", note=f"invalid Content-Length {raw_len[:40]!r}")
        length = 0
        headers["connection"] = "close"
    while len(body) < length:
        chunk = await asyncio.wait_for(conn.reader.read(length - len(body)), 30)
        if not chunk:
            break
        body += chunk
    path, _, query = target.partition("?")
    return Request(method, path, query, version, headers, body[:length])


def page(title: str, body: str, head_extra: str = "") -> str:
    return (f"<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>{title}</title>"
            f"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">{head_extra}</head>"
            f"<body>{body}</body></html>")


# ---------------------------------------------------------------------------------- sites

def site_redirect_https(req, ctx, err):
    host = req.headers.get("host", ctx.fill["ip"]).split(":")[0]
    return 301, {"Location": f"https://{host}{req.path}"}, page("301 Moved Permanently", "<h1>Moved Permanently</h1>")


HP_HDRS = {"X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff", "X-XSS-Protection": "1; mode=block",
           "Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache", "Expires": "-1"}


def _hp_shell(ctx, page_id, content_html, signin=False):
    # FutureSmart EWS frame: masthead (logo, product, host, IP), tab bar, Information left nav
    return webui.render("hp-ews", "shell.html", product=ctx.persona["title"], hostname=ctx.fill["hostname"],
                        ip=ctx.fill["ip"], page_id=page_id, content_html=content_html,
                        tab_info="" if signin else "selected", nav_status="" if signin else "selected",
                        nav_signin="selected" if signin else "")


def site_hp_ews(req, ctx, err):
    p = req.path.rstrip("/") or "/"
    if p == "/":
        return 302, {"Location": "/hp/device/DeviceStatus/Index"}, ""
    if p.lower() == "/hp/device/devicestatus/index":
        return 200, HP_HDRS, _hp_shell(ctx, "DeviceStatusPage", webui.render("hp-ews", "status.html"))
    if p.lower() == "/hp/device/signin/index":
        q = urllib.parse.parse_qs(req.query or "")
        form = webui.render("hp-ews", "signin.html", csrf=secrets.token_hex(16),
                            return_url=q.get("ReturnUrl", ["/hp/device/DeviceStatus/Index"])[0][:200],
                            error_style="display:block" if err else "")
        cookie = {"Set-Cookie": f"sessionId={secrets.token_hex(16)}; path=/; secure; HttpOnly"}
        return 200, {**HP_HDRS, **cookie}, _hp_shell(ctx, "SignInPage", form, signin=True)
    return 404, HP_HDRS, _hp_shell(ctx, "PageNotFound", webui.render("hp-ews", "notfound.html"))


APC_HDRS = {"Cache-Control": "no-cache", "Pragma": "no-cache", "Expires": "0", "X-Frame-Options": "SAMEORIGIN",
            "X-Content-Type-Options": "nosniff", "X-XSS-Protection": "1; mode=block"}


def site_apc_nmc(req, ctx, err):
    p = req.path.rstrip("/") or "/"
    if p == "/":
        return 303, {"Location": "/logon.htm"}, ""
    if p.lower() in ("/logon.htm", "/forms/login1"):
        body = webui.render("apc-nmc", "logon.html", ups=ctx.persona["title"], hostname=ctx.fill["hostname"],
                            error_style="display:block" if err else "")
        return 200, APC_HDRS, body
    return 404, {}, page("Not Found", "<h1>Not Found</h1><p>The requested URL was not found.</p>")


VC_VERSION, VC_BUILD = "8.0.3", "24022515"


def _vc_headers(extra=None):
    """What envoy in front of vCenter adds: the upstream timing header is a tell scanners key on."""
    return {"x-envoy-upstream-service-time": str(secrets.randbelow(9) + 2), "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff", "X-XSS-Protection": "1; mode=block",
            "Cache-Control": "no-cache, no-store, must-revalidate", **(extra or {})}


def _vc_login(req, err):
    tenant = (req.path.rstrip("/").split("/")[-1] or "vsphere.local")[:64]
    action = req.path + ("?" + req.query if req.query else "")
    body = webui.render("vcenter", "websso.html", action=action[:600], tenant=tenant,
                        error="Invalid credentials" if err else "", error_style="display:block" if err else "")
    jsid = secrets.token_hex(16).upper()
    return (401 if err else 200), _vc_headers({
        "Set-Cookie": f"JSESSIONID={jsid}; Path=/websso; Secure; HttpOnly",
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                   "style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
        "Pragma": "no-cache", "Expires": "0"}), body


def site_vcenter(req, ctx, err):
    p = req.path.rstrip("/") or "/"
    lp = p.lower()
    if lp in ("/", "/index.html"):
        return 200, _vc_headers(), webui.render("vcenter", "landing.html", version=VC_VERSION, build=VC_BUILD)
    if lp in ("/ui", "/vsphere-client"):
        return 302, _vc_headers({"Location": "/ui/login"}), ""
    if lp == "/ui/login":
        state = base64.urlsafe_b64encode(secrets.token_bytes(48)).decode().rstrip("=")
        return 302, _vc_headers({"Location": f"/websso/SAML2/SSO/vsphere.local?SAMLRequest={state}"}), ""
    if lp.startswith("/websso/saml2/sso"):
        return _vc_login(req, err)
    if lp in ("/rest/com/vmware/cis/session", "/api/session"):
        return 401, {"Content-Type": "application/json"}, (
            '{"error_type":"UNAUTHENTICATED","messages":[{"args":[],"default_message":"Authentication required.",'
            '"id":"com.vmware.vapi.endpoint.method.authentication.required"}]}')
    if lp == "/sdk":
        return 500, {"Content-Type": "text/xml"}, ("<?xml version=\"1.0\" encoding=\"UTF-8\"?><soapenv:Envelope "
                                                   "xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\">"
                                                   "<soapenv:Body><soapenv:Fault><faultcode>ServerFaultCode</faultcode>"
                                                   "<faultstring>Unable to parse</faultstring></soapenv:Fault>"
                                                   "</soapenv:Body></soapenv:Envelope>")
    return 404, {}, ""


def site_vcenter_vami(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    if lp in ("/rest/com/vmware/cis/session", "/api/session"):
        return 401, {"Content-Type": "application/json"}, '{"error_type":"UNAUTHENTICATED"}'
    if lp == "/" and req.method in ("GET", "HEAD"):
        return 302, _vc_headers({"Location": "/ui/"}), ""
    if lp in ("/", "/login", "/ui", "/ui/login"):
        body = webui.render("vcenter-vami", "login.html", fqdn=ctx.fill.get("fqdn", ctx.fill["hostname"]),
                            error="Unable to login. Invalid credentials." if err else "",
                            error_style="display:block" if err else "")
        return (401 if err else 200), _vc_headers(), body
    return 404, _vc_headers(), ""


def site_winrm(req, ctx, err):
    if req.path.lower().startswith("/wsman"):
        return 401, {"WWW-Authenticate": "Negotiate"}, ""
    return 404, {}, page("Not Found", "<h2>Not Found</h2><hr><p>HTTP Error 404. The requested resource is not found.</p>")


def site_zyxel_usg(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    if lp in ("/", "/weblogin.cgi", "/login", "/ext-js/index.html"):
        body = webui.render("zyxel-usg", "login.html", model=ctx.persona["title"],
                            username=req.form().get("username", "")[:31] if err else "",
                            error_style="display:block" if err else "")
        return (401 if err else 200), {"Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache",
                                       "Expires": "0", "X-Frame-Options": "SAMEORIGIN",
                                       "X-Content-Type-Options": "nosniff", "X-XSS-Protection": "1; mode=block"}, body
    if lp.startswith("/ztp/cgi-bin/handler"):
        return 500, {"Content-Type": "application/json"}, '{"result":"fail"}'
    return 404, {}, page("404 Not Found", "<h1>Not Found</h1><p>The requested URL was not found on this server.</p>")


JSON = {"Content-Type": "application/json;charset=UTF-8"}

LOGIN_CSS = ("<style>body{{font-family:{font};margin:0;background:{bg};color:#333}}"
             "#box{{width:360px;margin:110px auto;background:#fff;padding:32px 36px;border-radius:4px;"
             "box-shadow:0 2px 10px rgba(0,0,0,.2)}}h2{{margin:0 0 6px;font-weight:400;color:{accent}}}"
             ".sub{{font-size:12px;color:#777;margin-bottom:18px}}label{{display:block;font-size:13px;margin:12px 0 4px}}"
             "input[type=text],input[type=password]{{width:100%;padding:8px;box-sizing:border-box;border:1px solid #bbb}}"
             ".btn{{margin-top:20px;width:100%;padding:10px;background:{accent};color:#fff;border:0;font-size:14px}}"
             ".err{{color:#c00;font-size:13px;margin-top:12px}}</style>")


def login_page(title, heading, sub, action, user_field, pass_field, err, font, bg, accent, err_text):
    msg = f"<div class=\"err\">{err_text}</div>" if err else ""
    body = (f"<div id=\"box\"><h2>{heading}</h2><div class=\"sub\">{sub}</div>"
            f"<form method=\"post\" action=\"{action}\" autocomplete=\"off\">"
            f"<label>Username</label><input type=\"text\" name=\"{user_field}\">"
            f"<label>Password</label><input type=\"password\" name=\"{pass_field}\">"
            f"<input class=\"btn\" type=\"submit\" value=\"Log In\">{msg}</form></div>")
    return page(title, body, LOGIN_CSS.format(font=font, bg=bg, accent=accent))


def site_unifi(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    if lp == "/":
        return 302, {"Location": "/manage"}, ""
    if lp == "/status":   # what scanners use to fingerprint a controller
        return 200, JSON, '{"meta":{"rc":"ok","up":true,"server_version":"8.0.26","uuid":"' + \
            ctx.fill["serial"].lower() + '"},"data":[]}'
    if lp in ("/api/login", "/api/auth/login"):
        if req.method != "POST":
            return 404, JSON, '{"meta":{"rc":"error","msg":"api.err.NotFound"},"data":[]}'
        return 400, JSON, '{"meta":{"rc":"error","msg":"api.err.Invalid"},"data":[]}'
    if lp.startswith("/manage"):
        body = webui.render("unifi", "login.html", version="8.0.26", error_style="display:block" if err else "")
        return 200, {"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                     "Cache-Control": "no-cache, no-store, max-age=0, must-revalidate", "Pragma": "no-cache",
                     "Expires": "0", "Content-Language": "en"}, body
    return 404, JSON, '{"meta":{"rc":"error","msg":"api.err.NotFound"},"data":[]}'


def site_unifi_inform(req, ctx, err):
    if req.path.lower().startswith("/inform"):
        return 400, {}, ""
    host = req.headers.get("host", ctx.fill["ip"]).split(":")[0]
    return 302, {"Location": f"https://{host}:8443/manage"}, ""


IDRAC_HDRS = {"X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff",
              "X-XSS-Protection": "1; mode=block", "Cache-Control": "no-store, no-cache, must-revalidate",
              "Content-Security-Policy": "default-src 'self'; connect-src *; style-src 'self' 'unsafe-inline'; "
                                         "script-src 'self' 'unsafe-inline' 'unsafe-eval'; img-src 'self' data:",
              "Pragma": "no-cache"}


def site_idrac(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    if lp == "/":
        return 302, {"Location": "/restgui/start.html"}, ""
    if lp in ("/restgui/start.html", "/login.html", "/restgui/index.html"):
        body = webui.render("idrac", "start.html", hostname=ctx.fill["hostname"], serial=ctx.fill["serial"],
                            model="PowerEdge R740", firmware="7.00.00.172",
                            error="Incorrect user name or password." if err else "",
                            error_style="display:block" if err else "")
        return 200, IDRAC_HDRS, body
    if lp == "/sysmgmt/2015/bmc/session":
        if req.method == "DELETE":
            return 200, {**IDRAC_HDRS, **JSON}, '{"status":"OK"}'
        return 401, {**IDRAC_HDRS, **JSON}, '{"authResult":1,"forwardUrl":"index.html","errorMsg":""}'
    if lp == "/redfish/v1":
        return 200, JSON, ('{"@odata.id":"/redfish/v1","@odata.type":"#ServiceRoot.v1_14_0.ServiceRoot",'
                           '"Id":"RootService","Name":"Root Service","RedfishVersion":"1.17.0","Vendor":"Dell",'
                           '"Product":"Integrated Dell Remote Access Controller",'
                           '"Systems":{"@odata.id":"/redfish/v1/Systems"}}')
    if lp.startswith("/redfish/"):
        return 401, {"WWW-Authenticate": 'Basic realm="RedfishService"', **JSON}, \
            '{"error":{"code":"Base.1.12.GeneralError","message":"Unable to authenticate."}}'
    return 404, {}, page("404 Not Found", "<h1>Not Found</h1>")


ILO_PRODUCT, ILO_FW = "ProLiant DL360 Gen10", "2.81"
ILO_HDRS = {"X-Frame-Options": "sameorigin", "X-Content-Type-Options": "nosniff",
            "X-XSS-Protection": "1; mode=block", "Cache-Control": "no-cache", "Pragma": "no-cache",
            "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
                                       "style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'self'"}


def site_ilo(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    if lp in ("/", "/index.html", "/html/login.html"):
        body = webui.render("ilo", "login.html", product=ILO_PRODUCT, serial=ctx.fill["serial"], firmware=ILO_FW,
                            fqdn=ctx.fill.get("fqdn", ctx.fill["hostname"]),
                            error="Login failed." if err else "", error_style="display:block" if err else "")
        return 200, ILO_HDRS, body
    if lp == "/json/login_session":
        if req.method == "GET":       # the real UI reads this before login: product strings and login banner
            return 200, {**ILO_HDRS, **JSON}, (
                '{"secjmp":true,"login_message_enabled":false,"login_message":"","sso_url":"",'
                f'"ilo_name":"iLO 5","fw_version":"{ILO_FW}","hostname":"{html.escape(ctx.fill["hostname"])}",'
                f'"product_name":"{ILO_PRODUCT}","server_name":"","serial_number":"{ctx.fill["serial"]}",'
                '"features":{"remote_console":true,"virtual_media":true}}')
        return 403, {**ILO_HDRS, **JSON}, '{"message":"JS_ERR_LOST_SESSION","details":null}'
    if lp == "/xmldata":              # unauthenticated RIMP summary: the classic iLO fingerprint
        return 200, {**ILO_HDRS, "Content-Type": "text/xml"}, (
            f"<?xml version=\"1.0\"?><RIMP><HSI><SBSN>{ctx.fill['serial']}</SBSN><SPN>{ILO_PRODUCT}</SPN>"
            "<SP>1</SP><VIRTUAL><STATE>Inactive</STATE><VID><BSN></BSN><cUUID></cUUID></VID></VIRTUAL>"
            "</HSI><MP><ST>1</ST><PN>Integrated Lights-Out 5 (iLO 5)</PN>"
            f"<FWRI>{ILO_FW}</FWRI><BBLK></BBLK><HWRI>ASIC: 33</HWRI><SN>ILO{ctx.fill['serial']}</SN>"
            "<IPM>1</IPM><SSO>0</SSO><PWRM>1.0.9</PWRM><ERS>0</ERS><EALERT>1</EALERT></MP>"
            "<HEALTH><STATUS>OK</STATUS></HEALTH></RIMP>")
    if lp == "/redfish/v1":
        return 200, JSON, ('{"@odata.id":"/redfish/v1/","@odata.type":"#ServiceRoot.v1_10_0.ServiceRoot",'
                           '"Id":"RootService","Name":"HPE RESTful Root Service","RedfishVersion":"1.6.0",'
                           '"Vendor":"HPE","Product":"ProLiant DL360 Gen10","Systems":{"@odata.id":"/redfish/v1/Systems/"}}')
    if lp.startswith("/redfish/"):
        return 401, {"WWW-Authenticate": 'Basic realm="iLO"', **JSON}, \
            '{"error":{"code":"iLO.0.10.ExtendedInfo","message":"See @Message.ExtendedInfo"}}'
    return 404, {}, page("404 Not Found", "<h1>Not Found</h1>")


def site_cisco_ios(req, ctx, err):
    # IOS HTTP server: everything sits behind Basic auth (captured by _extract_creds). A failed login is
    # simply another 401, so the browser asks again; the body is what shows if the user cancels.
    return 401, {"WWW-Authenticate": 'Basic realm="level_15 access"', "Accept-Ranges": "none",
                 "Content-Type": "text/html"}, webui.render("cisco-ios", "401.html")


def site_jweb(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    if lp in ("/", "/index.php", "/login.php"):
        user = req.form().get("username", "")[:64] if err and req.method == "POST" else ""
        body = webui.render("jweb", "login.html", model=ctx.persona["title"].lower(), hostname=ctx.fill["hostname"],
                            username=user, error_style="display:block" if err else "")
        # J-Web is PHP behind Embedthis Appweb: PHP's session cookie and its no-cache defaults
        return 200, {"Set-Cookie": f"PHPSESSID={secrets.token_hex(16)}; path=/; secure; HttpOnly",
                     "Expires": "Thu, 19 Nov 1981 08:52:00 GMT", "Pragma": "no-cache",
                     "Cache-Control": "no-store, no-cache, must-revalidate", "X-Frame-Options": "SAMEORIGIN",
                     "X-XSS-Protection": "1; mode=block", "X-Content-Type-Options": "nosniff"}, body
    if lp.startswith("/webauth_operation.php") or lp.startswith("/about.php"):
        return 200, {}, ""
    return 404, {}, page("404 Not Found", "<h1>Not Found</h1>")


SYNO_FAIL = '{"error":{"code":400},"success":false}'     # "No such account or incorrect password"


def site_synology_dsm(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    if lp in ("/", "/index.cgi", "/webman/index.cgi", "/signin"):
        # the login page carries the SYNO.* script names that scanners and Shodan key on
        acct = req.form().get("account", "") if err and req.method == "POST" else ""
        body = webui.render("synology-dsm", "login.html", hostname=ctx.fill["hostname"], account=acct[:64],
                            secure_html="true" if getattr(ctx, "svc", {}).get("type") == "https" else "false",
                            password_style="display:block" if err else "",
                            error="The account or password is invalid. Please try again." if err else "",
                            error_style="display:block" if err else "")
        return 200, {"X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff",
                     "X-XSS-Protection": "1; mode=block", "Cache-Control": "no-cache, no-store, must-revalidate",
                     "Pragma": "no-cache", "Expires": "0", "P3P": 'CP="IDC DSP COR ADM DEVi TAIi PSA PSD IVAi '
                     'IVDi CONi HIS OUR IND CNT"'}, body
    if lp == "/webapi/query.cgi":   # SYNO.API.Info: what tools call first to discover the API
        return 200, JSON, ('{"data":{"SYNO.API.Auth":{"maxVersion":7,"minVersion":1,"path":"entry.cgi"},'
                           '"SYNO.API.Info":{"maxVersion":1,"minVersion":1,"path":"query.cgi"}},"success":true}')
    if lp in ("/webapi/entry.cgi", "/webapi/auth.cgi"):
        return 200, JSON, SYNO_FAIL if err or "login" in (req.query + req.body.decode("latin-1", "replace")) \
            else '{"error":{"code":119},"success":false}'
    if lp.startswith("/webapi/"):
        return 200, JSON, '{"error":{"code":119},"success":false}'   # no valid session
    return 404, {}, page("404 Not Found", "<center><h1>404 Not Found</h1></center><hr><center>nginx</center>")


# Requests that are exploitation, not just browsing: known vulnerable endpoints and shell-injection
# payloads. Flagged on every persona, because scanners spray them at anything that answers HTTP.
EXPLOIT_PATHS = [
    # 1.1.0 personas (more specific paths first: the first match names an injection payload)
    ("/npm-pwg/..;/", "Mitel MiCollab NuPoint path traversal (CVE-2024-41713)"),
    ("/reconcilewizard/", "Mitel MiCollab ReconcileWizard file read (CVE-2024-55550)"),
    ("/oauth/idp/.well-known/openid-configuration", "NetScaler 'CitrixBleed' endpoint (CVE-2023-4966)"),
    ("/gwtest/formssso", "NetScaler unauthenticated RCE (CVE-2023-3519)"),
    ("newbm.pl", "Citrix ADC traversal template write (CVE-2019-19781)"),
    ("/cucm-uds/users", "Cisco UCM UDS user enumeration"),
    ("configfilecachelist.txt", "Cisco UCM TFTP phone-config harvest"),
    (".cnf.xml", "Cisco UCM TFTP phone-config harvest"),
    ("/api/v2/cmdb/system/admin", "FortiOS authentication bypass (CVE-2022-40684)"),
    ("/remote/info", "FortiOS SSL-VPN version probe"),
    ("/ssl-vpn/hipreport.esp", "PAN-OS GlobalProtect command injection (CVE-2024-3400)"),
    ("/php/ztp_gate.php", "PAN-OS management authentication bypass (CVE-2024-0012)"),
    ("/cgi-bin/jarrewrite.sh", "SonicWall SMA Shellshock (CVE-2014-6271)"),
    ("/cgi-bin/supportlogin", "SonicWall SMA SQL injection (CVE-2021-20016)"),
    ("x-beresource", "Exchange ProxyLogon (CVE-2021-26855)"),
    ("x-anonresource-backend", "Exchange ProxyLogon (CVE-2021-26855)"),
    ("/ztp/cgi-bin/handler", "Zyxel ZTP command injection (CVE-2022-30525)"),
    ("/webauth_operation.php", "Juniper J-Web upload / PHP env injection (CVE-2023-36844 chain)"),
    ("phprc=", "Juniper J-Web PHPRC injection (CVE-2023-36845)"),
    ("/sysmgmt/2015/bmc/firmware", "iDRAC firmware endpoint probe"),
    ("/cgi-bin/luci", "OpenWrt/LuCI router admin probe"),
    ("/boaform/admin/formlogin", "Realtek/Boa router default-login spray"),
    ("/hnap1", "D-Link HNAP probe"),
    ("/remote/fgt_lang", "FortiOS SSL-VPN path traversal (CVE-2018-13379)"),
    ("/dana-na/", "Pulse/Ivanti Connect Secure probe"),
    ("/vpn/../vpns/", "Citrix ADC traversal (CVE-2019-19781)"),
    ("/owa/auth/x.js", "Exchange ProxyLogon probe"),
    ("/autodiscover/autodiscover.json", "Exchange ProxyShell/ProxyNotShell probe"),
    ("/.env", "secrets file grab"),
    ("/.git/config", "source repository grab"),
    ("/wp-login.php", "WordPress login probe"),
    ("/cgi-bin/", "CGI probe"),
]
INJECTION_MARKERS = (";wget", ";curl", "|wget", "|curl", "$(", "`", "/bin/sh", "/bin/bash", "busybox",
                     "chmod 777", "../../", "%2e%2e%2f", "${jndi:", "<script", "' or '1'='1", "union select",
                     "() {", "pg_sleep(", "waitfor delay", "sleep(", "' and '1'='1", "/etc/passwd",
                     "binaryformatter", "objectdataprovider", "typeconfusedelegate")


# Names for an injection payload sent to a page that is also a normal login (visiting it is not a probe).
INJECTION_NAMES = [
    ("/awv/", "Mitel MiCollab AWV SQL injection (CVE-2024-47223)"),
    ("/npm-admin/", "Mitel MiCollab NuPoint SQL injection (CVE-2024-35286)"),
    ("/ccmadmin/", "Cisco Unified CM admin SQL injection (CVE-2023-20010)"),
    ("/api/sonicos/", "SonicOS management API injection (CVE-2024-40766 family)"),
    ("/cgi-bin/userlogin", "SonicWall SSL-VPN login SQL injection (CVE-2021-20016)"),
    ("/owa/", "Exchange OWA injection"),
]

# Login endpoints that live under a generically suspicious prefix (/cgi-bin/) on the real product.
LOGIN_ACTIONS = ("/cgi-bin/userlogin",)

# Paths whose mere GET is the exploit (traversal reads), not a probe for one.
EXPLOIT_BY_GET = ("/remote/fgt_lang", "/vpn/../vpns/", "phprc=", "/npm-pwg/..;/", "newbm.pl", "x-beresource",
                  "x-anonresource-backend")


def _special(req, target: str, hay: str) -> tuple[str, str] | None:
    """Exploits recognised by a header or request shape rather than a payload string."""
    h = {k: v.lower() for k, v in req.headers.items()}
    if "/api/v2/" in target and ("for=127.0.0.1" in h.get("forwarded", "") or "report runner" in h.get("user-agent", "")):
        return "attempt", "FortiOS authentication bypass (CVE-2022-40684)"
    if h.get("x-pan-authcheck", "") == "off":
        return "attempt", "PAN-OS management authentication bypass (CVE-2024-0012)"
    if target.startswith("/remote/") and req.method == "POST" and "chunked" in h.get("transfer-encoding", ""):
        return "attempt", "FortiOS SSL-VPN out-of-bounds write (CVE-2024-21762)"
    if "/oauth/idp/" in target and len(h.get("host", "")) > 1024:
        return "attempt", "NetScaler memory leak 'CitrixBleed' (CVE-2023-4966)"
    if "/gwtest/formssso" in target and len(target) > 200:
        return "attempt", "NetScaler unauthenticated RCE (CVE-2023-3519)"
    if "autodiscover.json" in target and ("@" in target or "powershell" in target or "/mapi/" in target):
        return "attempt", "Exchange ProxyShell / ProxyNotShell SSRF (CVE-2021-34473 / CVE-2022-41040)"
    if target.startswith("/api/sonicos/") and req.method in ("POST", "PUT", "PATCH") and "/auth" not in target:
        return "attempt", "SonicOS management access control (CVE-2024-40766)"
    if target.startswith("/axl/") and "soapaction" in h and not h.get("authorization"):
        return "probe", "Cisco UCM AXL SOAP without credentials"
    return None


def exploit_signature(req) -> tuple[str, str] | None:
    """-> (severity, name). severity "attempt" = a payload or exploitation request;
    "probe" = checking whether a known-vulnerable endpoint exists (what nmap -sC and mass scanners do)."""
    target = urllib.parse.unquote_plus(req.path + "?" + req.query).lower()
    body = urllib.parse.unquote_plus(req.body[:4096].decode("latin-1", "replace")).lower()
    hay = target + " " + body + " " + " ".join(v.lower() for v in req.headers.values())
    special = _special(req, target, hay)
    if special:
        return special
    # header-only exploits (ProxyLogon cookies): treat the cookie names as part of the target
    cookie = req.headers.get("cookie", "").lower()
    if "x-beresource" in cookie or "x-anonresource-backend" in cookie:
        target += " " + cookie
    for marker in INJECTION_MARKERS:
        if marker in hay:
            named = next((name for path, name in EXPLOIT_PATHS + INJECTION_NAMES if path in target), None)
            return "attempt", named or f"injection payload ({marker.strip()!r})"
    if req.path.lower() in LOGIN_ACTIONS:
        return None          # a real login form posts here: credentials are captured, not flagged
    for path, name in EXPLOIT_PATHS:
        if path in target:
            if any(p in target for p in EXPLOIT_BY_GET) or (req.method in ("POST", "PUT") and req.body.strip()):
                return "attempt", name
            return "probe", name
    return None


SITES = {
    "zyxel-usg": site_zyxel_usg,
    "unifi": site_unifi,
    "unifi-inform": site_unifi_inform,
    "idrac": site_idrac,
    "ilo": site_ilo,
    "cisco-ios": site_cisco_ios,
    "jweb": site_jweb,
    "redirect-https": site_redirect_https,
    "hp-ews": site_hp_ews,
    "apc-nmc": site_apc_nmc,
    "vcenter": site_vcenter,
    "vcenter-vami": site_vcenter_vami,
    "winrm": site_winrm,
    "synology-dsm": site_synology_dsm,
}
from .vendor_sites import SITES as _VENDOR_SITES  # noqa: E402  (1.1.0 personas; imports helpers above)
SITES.update(_VENDOR_SITES)

REASON = {200: "OK", 301: "Moved Permanently", 302: "Found", 303: "See Other", 400: "Bad Request",
          401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
          500: "Internal Server Error"}


def _extract_creds(req: Request):
    """Return list of (username, password, how)."""
    found = []
    auth = req.headers.get("authorization", "") or req.headers.get("castleauthorization", "")
    scheme, _, val = auth.partition(" ")
    if scheme.lower() == "basic" and val:
        try:
            dec = base64.b64decode(val.strip() + "==", validate=False).decode("latin-1")
            u, _, pw = dec.partition(":")
            found.append((u, pw, "HTTP Basic"))
        except Exception:
            found.append(("", val[:60], "HTTP Basic (undecodable)"))
    elif scheme.lower() in ("ntlm", "negotiate") and val:
        from . import ntlm
        try:
            tok = base64.b64decode(val.strip() + "==", validate=False)
            auth3 = ntlm.parse_authenticate(tok)
        except Exception:
            tok, auth3 = b"", None
        if auth3:
            who, how = ntlm.describe(auth3)
            found.append((who, None, f"HTTP {scheme} {how} {req.path[:40]}"))
        elif ntlm.negotiate_flags(tok) is None:
            found.append(("", None, f"HTTP {scheme} token"))
        # an NTLM NEGOTIATE carries no name: the site answers with a CHALLENGE and the next request has it
    # iDRAC-style login: credentials in request headers
    if req.method == "POST" and "password" in req.headers:
        found.append((req.headers.get("user", req.headers.get("username", "")), req.headers["password"],
                      "login headers " + req.path[:60]))
    form, how = {}, "web form"
    if req.method in ("POST", "PUT"):
        if "json" in req.headers.get("content-type", "") or req.body[:1] in (b"{", b"["):
            form, how = _json_fields(req.body), "JSON login"
        else:
            form = req.form()
    elif req.query:
        # scripted logins put credentials in the URL (DSM: /webapi/auth.cgi?account=..&passwd=..)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(req.query, keep_blank_values=True).items()}
        if any(x in k.lower() for k in q for x in PASS_KEYS):
            form, how = q, "URL query"
    # USER_KEYS is in priority order: a real user name field beats a selector such as HP's agentIdSelect
    user = next((v for x in USER_KEYS for k, v in form.items() if x in k.lower() and str(v).strip()),
                next((v for k, v in form.items() if any(x in k.lower() for x in USER_KEYS)), None))
    pw = next((v for k, v in form.items() if any(x in k.lower() for x in PASS_KEYS)), None)
    if user is not None or pw is not None:
        found.append((str(user or ""), str(pw or ""), f"{how} {req.path[:60]}"))
    return found


def _json_fields(body: bytes) -> dict:
    """Flatten a JSON login body to {key: scalar} (one level of nesting is enough for real logins)."""
    import json
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, RecursionError):   # deeply nested JSON raises RecursionError, not ValueError
        return {}
    out = {}
    items = data.items() if isinstance(data, dict) else []
    for k, v in items:
        if isinstance(v, dict):
            out.update({f"{k}.{k2}": v2 for k2, v2 in v.items() if not isinstance(v2, (dict, list))})
        elif not isinstance(v, list):
            out[str(k)] = v
    return out


async def http(conn: Conn):
    ctx = conn.ctx
    site = SITES[ctx.svc["site"]]
    server_hdr = fill(ctx.persona.get("server_header", ""), ctx.fill)
    conn.service = "https" if ctx.svc["type"] == "https" else "http"
    for _ in range(20):
        req = await read_request(conn)
        if req is None:
            return
        conn.emit("http", method=req.method[:10], path=(req.path + ("?" + req.query if req.query else ""))[:200],
                  ua=req.headers.get("user-agent", "")[:200])
        found = exploit_signature(req)
        if found:
            conn.emit("exploit", severity=found[0], signature=found[1], method=req.method[:10],
                      path=(req.path + ("?" + req.query if req.query else ""))[:200],
                      body=req.body[:300].decode("latin-1", "replace"))
        creds = _extract_creds(req)
        for u, p, how in creds:
            conn.emit("login", username=u, password=p, extra=how)
        asset = webui.serve(ctx.svc["site"], req.path) if req.method in ("GET", "HEAD") else None
        if asset:
            status, (headers, body) = 200, asset
            headers = {**headers, "Cache-Control": "max-age=86400"}
        else:
            status, headers, body = site(req, ctx, bool(creds))
        body_b = body.encode("utf-8") if isinstance(body, str) else body
        hdrs = {"Date": formatdate(time.time(), usegmt=True)}
        if server_hdr:
            hdrs["Server"] = server_hdr
        hdrs["Content-Type"] = "text/html; charset=utf-8"
        hdrs.update(headers)
        hdrs["Content-Length"] = str(len(body_b))
        keep = req.headers.get("connection", "").lower() != "close" and req.version == "HTTP/1.1"
        hdrs["Connection"] = "keep-alive" if keep else "close"
        if ctx.svc["type"] == "https" and ctx.persona.get("hsts"):   # only where the real product sends it
            hdrs.setdefault("Strict-Transport-Security", ctx.persona["hsts"])
        head = f"HTTP/1.1 {status} {REASON.get(status, 'OK')}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
        await conn.write(head.encode("latin-1", "replace") + b"\r\n" + (b"" if req.method == "HEAD" else body_b))
        if not keep:
            return
