"""Minimal HTTP/1.1 decoy with persona sites. Captures form logins and Basic auth on any path."""
from __future__ import annotations

import asyncio
import base64
import html
import secrets
import time
import urllib.parse
from email.utils import formatdate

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
    length = min(int(headers.get("content-length", "0") or 0), MAX_BODY)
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


HP_CSS = ("<style>body{font-family:Arial,Helvetica,sans-serif;margin:0;background:#f4f4f4;color:#333}"
          "#hdr{background:#0096d6;color:#fff;padding:10px 20px;font-size:18px}"
          "#nav{float:left;width:200px;background:#fff;min-height:500px;border-right:1px solid #ccc}"
          "#nav a{display:block;padding:8px 16px;color:#0096d6;text-decoration:none;font-size:13px}"
          "#main{margin-left:220px;padding:20px}.box{background:#fff;border:1px solid #ccc;padding:20px;width:420px}"
          "label{display:block;margin:10px 0 4px;font-size:13px}input,select{width:260px;padding:5px}"
          ".err{color:#c00;font-size:13px;margin-top:10px}.btn{width:auto;margin-top:14px;padding:6px 18px;"
          "background:#0096d6;color:#fff;border:0}</style>")


def _hp_shell(ctx, inner):
    title = f"{ctx.persona['title']}&nbsp;&nbsp;&nbsp;{ctx.fill['ip']}"
    nav = ("<div id=\"nav\"><a href=\"/hp/device/DeviceStatus/Index\">Home</a><a>Copy/Print</a><a>Scan/Digital Send</a>"
           "<a>Fax</a><a>Supplies</a><a>Troubleshooting</a><a>Security</a><a>HP Web Services</a>"
           "<a>Networking</a></div>")
    hdr = (f"<div id=\"hdr\">{ctx.persona['title']} &nbsp;&nbsp; {html.escape(ctx.fill['hostname'])} "
           f"<span style=\"float:right;font-size:13px\"><a style=\"color:#fff\" href=\"/hp/device/SignIn/Index\">"
           f"Sign In</a></span></div>")
    return page(title, hdr + nav + f"<div id=\"main\">{inner}</div>", HP_CSS)


def site_hp_ews(req, ctx, err):
    p = req.path.rstrip("/") or "/"
    if p == "/":
        return 302, {"Location": "/hp/device/DeviceStatus/Index"}, ""
    if p.lower() == "/hp/device/devicestatus/index":
        inner = ("<h2>Device Status</h2><div class=\"box\"><p><b>Ready</b></p>"
                 "<p>Black Cartridge: 64%</p><p>Tray 1: Any size, Any type</p>"
                 "<p>Tray 2: A4, Plain</p></div>")
        return 200, {}, _hp_shell(ctx, inner)
    if p.lower() == "/hp/device/signin/index":
        msg = "<div class=\"err\">The password you entered is not correct. Try again.</div>" if err else ""
        inner = ("<h2>Sign In</h2><div class=\"box\"><form method=\"post\" action=\"/hp/device/SignIn/Index\">"
                 "<label>Access code</label><select name=\"agentIdSelect\"><option value=\"hp_EmbeddedPin_v1\">"
                 "Administrator</option><option value=\"hp_EmbeddedPin_v2\">Device User</option></select>"
                 "<label>Username</label><input name=\"UserNameTextBox\" autocomplete=\"off\">"
                 "<label>Password</label><input type=\"password\" name=\"PasswordTextBox\">"
                 "<input type=\"hidden\" name=\"CSRFToken\" value=\"" + secrets.token_hex(16) + "\">"
                 f"<br><input class=\"btn\" type=\"submit\" value=\"Sign In\" id=\"signInOk\">{msg}</form></div>")
        return (401 if err else 200), {}, _hp_shell(ctx, inner)
    return 404, {}, _hp_shell(ctx, "<h2>Page Not Found</h2><p>The requested page could not be found.</p>")


APC_CSS = ("<style>body{font-family:Verdana,Arial,sans-serif;font-size:12px;background:#fff;margin:0}"
           "#top{background:#3c3c3c;color:#fff;padding:12px 18px;font-size:16px}"
           "#box{margin:60px auto;width:360px;border:1px solid #999;padding:24px;background:#f7f7f7}"
           "td{padding:6px}input[type=text],input[type=password]{width:180px}"
           ".err{color:#c00;margin-top:10px}</style>")


def site_apc_nmc(req, ctx, err):
    p = req.path.rstrip("/") or "/"
    if p == "/":
        return 303, {"Location": "/logon.htm"}, ""
    if p.lower() in ("/logon.htm", "/forms/login1"):
        msg = "<div class=\"err\">Your login attempt has failed.</div>" if err else ""
        body = ("<div id=\"top\">Schneider Electric &nbsp;|&nbsp; Network Management Card</div>"
                f"<div id=\"box\"><b>{html.escape(ctx.fill['hostname'])}</b><br>{ctx.persona['title']}<br><br>"
                "<form name=\"HashForm1\" method=\"post\" action=\"/Forms/login1\">"
                "<table><tr><td>User Name</td><td><input type=\"text\" name=\"login_username\" size=\"20\" "
                "maxlength=\"64\" autocomplete=\"off\"></td></tr>"
                "<tr><td>Password</td><td><input type=\"password\" name=\"login_password\" size=\"20\" "
                "maxlength=\"64\"></td></tr><tr><td>Language</td><td><select name=\"prefLanguage\">"
                "<option value=\"00000000\">English</option></select></td></tr></table>"
                "<input type=\"submit\" name=\"submit\" value=\"Log On\"></form>"
                f"{msg}<p style=\"color:#666;margin-top:20px\">Network Management Card AOS v6.9.6</p></div>")
        return (200 if req.method == "GET" else 403), {}, page("Log On", body, APC_CSS)
    return 404, {}, page("Not Found", "<h1>Not Found</h1><p>The requested URL was not found.</p>")


VC_CSS = ("<style>body{font-family:Metropolis,'Avenir Next','Helvetica Neue',Arial,sans-serif;margin:0;"
          "background:#1b2a32;color:#fff}#login{width:380px;margin:120px auto;background:#fff;color:#333;"
          "padding:36px;border-radius:3px}h1{font-weight:300;font-size:28px;margin:0 0 20px}"
          "input{width:100%;padding:8px;margin:6px 0 14px;box-sizing:border-box;border:0;border-bottom:1px solid #999}"
          "button{background:#0072a3;color:#fff;border:0;padding:10px 0;width:100%;font-size:14px}"
          ".err{color:#c21d00;margin-bottom:12px}a{color:#49afd9}</style>")


def _vc_login(ctx, err, action):
    msg = ("<div class=\"err\">Invalid credentials</div>" if err else "")
    body = ("<div id=\"login\"><h1>VMware<sup>&reg;</sup> vSphere</h1>" + msg +
            f"<form method=\"post\" action=\"{action}\" autocomplete=\"off\">"
            "<input id=\"username\" name=\"username\" placeholder=\"example@domain.local\">"
            "<input id=\"password\" name=\"password\" type=\"password\">"
            "<button id=\"submit\" type=\"submit\">LOGIN</button></form></div>")
    return page("VMware vSphere", body, VC_CSS)


def site_vcenter(req, ctx, err):
    p = req.path.rstrip("/") or "/"
    lp = p.lower()
    if lp == "/":
        body = ("<div style=\"padding:60px\"><h1 style=\"font-weight:300\">Getting Started</h1>"
                "<p><a href=\"/ui/\">LAUNCH VSPHERE CLIENT</a></p><p style=\"color:#aaa\">"
                "Documentation &nbsp; VMware vSphere Documentation Center &nbsp; Functional APIs</p></div>")
        return 200, {}, page(" ", body, VC_CSS)
    if lp in ("/ui", "/vsphere-client"):
        state = base64.urlsafe_b64encode(secrets.token_bytes(48)).decode().rstrip("=")
        return 302, {"Location": f"/websso/SAML2/SSO/vsphere.local?SAMLRequest={state}"}, ""
    if lp.startswith("/websso/saml2/sso"):
        return (401 if err else 200), {}, _vc_login(ctx, err, req.path)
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
    if lp in ("/", "/login", "/ui", "/ui/login"):
        msg = "<div class=\"err\">Invalid user name or password</div>" if err else ""
        body = ("<div id=\"login\"><h1>VMware Appliance Management</h1>" + msg +
                "<form method=\"post\" action=\"/login\"><input name=\"username\" placeholder=\"User name\">"
                "<input name=\"password\" type=\"password\" placeholder=\"Password\">"
                "<button type=\"submit\">LOG IN</button></form></div>")
        return (401 if err else 200), {}, page("VMware Appliance Management", body, VC_CSS)
    return 404, {}, ""


def site_winrm(req, ctx, err):
    if req.path.lower().startswith("/wsman"):
        return 401, {"WWW-Authenticate": "Negotiate"}, ""
    return 404, {}, page("Not Found", "<h2>Not Found</h2><hr><p>HTTP Error 404. The requested resource is not found.</p>")


ZY_CSS = ("<style>body{font-family:Arial,Helvetica,sans-serif;margin:0;background:#eef1f5;color:#333}"
          "#top{background:#1d2a3a;color:#fff;padding:12px 24px;font-size:18px;letter-spacing:1px}"
          "#box{width:360px;margin:90px auto;background:#fff;padding:30px 34px;box-shadow:0 2px 8px rgba(0,0,0,.15)}"
          "h2{margin:0 0 18px;font-weight:normal;color:#1d2a3a}label{display:block;font-size:13px;margin:12px 0 4px}"
          "input[type=text],input[type=password]{width:100%;padding:7px;box-sizing:border-box;border:1px solid #bbb}"
          ".btn{margin-top:20px;width:100%;padding:9px;background:#0067b8;color:#fff;border:0;font-size:14px}"
          ".err{color:#c00;font-size:13px;margin-top:12px}.ft{font-size:11px;color:#888;margin-top:22px}</style>")


def site_zyxel_usg(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    if lp in ("/", "/weblogin.cgi", "/login", "/ext-js/index.html"):
        msg = "<div class=\"err\">Incorrect username or password.</div>" if err else ""
        body = (f"<div id=\"top\">ZYXEL &nbsp; {ctx.persona['title']}</div><div id=\"box\"><h2>Login</h2>"
                "<form method=\"post\" action=\"/weblogin.cgi\" autocomplete=\"off\">"
                "<label>User Name</label><input type=\"text\" name=\"username\" maxlength=\"31\">"
                "<label>Password</label><input type=\"password\" name=\"pwd\" maxlength=\"63\">"
                "<input type=\"hidden\" name=\"mp_idx\" value=\"0\">"
                f"<input class=\"btn\" type=\"submit\" value=\"Login\">{msg}</form>"
                f"<div class=\"ft\">{html.escape(ctx.fill['hostname'])}</div></div>")
        return (401 if err else 200), {"Cache-Control": "no-store"}, page(ctx.persona["title"], body, ZY_CSS)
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
        return 200, {}, login_page("UniFi Network", "UniFi Network", "Sign in with your UniFi account",
                                   "/api/login", "username", "password", err,
                                   "'Lato','Helvetica Neue',Arial,sans-serif", "#f6f6f6", "#006fff",
                                   "Invalid username or password")
    return 404, JSON, '{"meta":{"rc":"error","msg":"api.err.NotFound"},"data":[]}'


def site_unifi_inform(req, ctx, err):
    if req.path.lower().startswith("/inform"):
        return 400, {}, ""
    host = req.headers.get("host", ctx.fill["ip"]).split(":")[0]
    return 302, {"Location": f"https://{host}:8443/manage"}, ""


def site_idrac(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    if lp == "/":
        return 302, {"Location": "/restgui/start.html"}, ""
    if lp in ("/restgui/start.html", "/login.html", "/restgui/index.html"):
        return 200, {}, login_page("iDRAC9 - Login", "iDRAC9", f"{html.escape(ctx.fill['hostname'])} &nbsp; "
                                   f"Service Tag: {ctx.fill['serial']}", "/sysmgmt/2015/bmc/session",
                                   "user", "password", err, "'Open Sans',Arial,sans-serif", "#2c3e50", "#0076ce",
                                   "Incorrect user name or password.")
    if lp == "/sysmgmt/2015/bmc/session":
        return 401, JSON, '{"authResult":1,"forwardUrl":"index.html","errorMsg":""}'
    if lp == "/redfish/v1":
        return 200, JSON, ('{"@odata.id":"/redfish/v1","@odata.type":"#ServiceRoot.v1_14_0.ServiceRoot",'
                           '"Id":"RootService","Name":"Root Service","RedfishVersion":"1.17.0","Vendor":"Dell",'
                           '"Product":"Integrated Dell Remote Access Controller",'
                           '"Systems":{"@odata.id":"/redfish/v1/Systems"}}')
    if lp.startswith("/redfish/"):
        return 401, {"WWW-Authenticate": 'Basic realm="RedfishService"', **JSON}, \
            '{"error":{"code":"Base.1.12.GeneralError","message":"Unable to authenticate."}}'
    return 404, {}, page("404 Not Found", "<h1>Not Found</h1>")


def site_ilo(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    if lp in ("/", "/index.html", "/html/login.html"):
        return 200, {}, login_page("iLO 5", "iLO 5", f"{html.escape(ctx.fill['hostname'])} &nbsp; "
                                   f"Serial: {ctx.fill['serial']} &nbsp; iLO 5 2.81", "/json/login_session",
                                   "user_login", "password", err, "Arial,Helvetica,sans-serif", "#425563",
                                   "#01a982", "Login failed.")
    if lp == "/json/login_session":
        return 403, JSON, '{"message":"JS_ERR_LOST_SESSION","details":null}'
    if lp == "/redfish/v1":
        return 200, JSON, ('{"@odata.id":"/redfish/v1/","@odata.type":"#ServiceRoot.v1_10_0.ServiceRoot",'
                           '"Id":"RootService","Name":"HPE RESTful Root Service","RedfishVersion":"1.6.0",'
                           '"Vendor":"HPE","Product":"ProLiant DL360 Gen10","Systems":{"@odata.id":"/redfish/v1/Systems/"}}')
    if lp.startswith("/redfish/"):
        return 401, {"WWW-Authenticate": 'Basic realm="iLO"', **JSON}, \
            '{"error":{"code":"iLO.0.10.ExtendedInfo","message":"See @Message.ExtendedInfo"}}'
    return 404, {}, page("404 Not Found", "<h1>Not Found</h1>")


def site_cisco_ios(req, ctx, err):
    # IOS HTTP server: everything sits behind Basic auth (captured by _extract_creds)
    return 401, {"WWW-Authenticate": 'Basic realm="level_15_access"'}, \
        page("401 Unauthorized", "<h1>Unauthorized</h1><p>Authorization required.</p>")


def site_jweb(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    if lp in ("/", "/index.php", "/login.php"):
        return 200, {}, login_page("Log In - Juniper Web Device Manager", "J-Web",
                                   f"{html.escape(ctx.fill['hostname'])} &nbsp; {ctx.persona['title']}",
                                   "/index.php", "username", "password", err, "Arial,Helvetica,sans-serif",
                                   "#e6e6e6", "#5a6670", "Authentication failed")
    if lp.startswith("/webauth_operation.php") or lp.startswith("/about.php"):
        return 200, {}, ""
    return 404, {}, page("404 Not Found", "<h1>Not Found</h1>")


SYNO_FAIL = '{"error":{"code":400},"success":false}'     # "No such account or incorrect password"


def site_synology_dsm(req, ctx, err):
    lp = (req.path.rstrip("/") or "/").lower()
    host = html.escape(ctx.fill["hostname"])
    if lp in ("/", "/index.cgi", "/webman/index.cgi", "/signin"):
        # the login page carries the SYNO.* script names that scanners and Shodan key on
        head = ("<script>window.SYNO=window.SYNO||{};SYNO.SDS=SYNO.SDS||{};"
                f"SYNO.SDS.Session={{hostname:\"{host}\",version:\"72806\",fullversion:\"72806\","
                "isSecureCookie:false};</script>"
                "<script src=\"/webman/sds.js?v=1725526909\"></script>"
                "<!-- SYNO.Core.Desktop.SessionData -->")
        body = login_page(f"{host} - Synology NAS", host, "Synology DiskStation &nbsp; DSM 7.2",
                          "/webapi/entry.cgi", "account", "passwd", err,
                          "'Fira Sans','Helvetica Neue',Arial,sans-serif", "#eef3f6", "#1d6fd3",
                          "The account or password is invalid. Please try again.")
        return 200, {"X-Frame-Options": "SAMEORIGIN"}, body.replace("</head>", head + "</head>", 1)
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
    user = next((v for k, v in form.items() if any(x in k.lower() for x in USER_KEYS)), None)
    pw = next((v for k, v in form.items() if any(x in k.lower() for x in PASS_KEYS)), None)
    if user is not None or pw is not None:
        found.append((str(user or ""), str(pw or ""), f"{how} {req.path[:60]}"))
    return found


def _json_fields(body: bytes) -> dict:
    """Flatten a JSON login body to {key: scalar} (one level of nesting is enough for real logins)."""
    import json
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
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
        if ctx.svc["type"] == "https":
            hdrs.setdefault("Strict-Transport-Security", "max-age=31536000")
        head = f"HTTP/1.1 {status} {REASON.get(status, 'OK')}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
        await conn.write(head.encode("latin-1", "replace") + b"\r\n" + (b"" if req.method == "HEAD" else body_b))
        if not keep:
            return
