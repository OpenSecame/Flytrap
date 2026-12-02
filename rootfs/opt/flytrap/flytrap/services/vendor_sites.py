"""Web front ends for the 1.1.0 personas: VPN gateways, firewalls, UC servers, backup and mail.

Every page is drawn from scratch in the general look of the product it stands in for: inline CSS only,
no vendor logos, images, stylesheets or scripts copied. Form field names follow what the real login
posts, because that is what credential-stuffing tools and exploit scripts submit.
"""
from __future__ import annotations

import base64
import html
import urllib.parse

from .. import webui
from . import ntlm
from .http import JSON, login_page, page

XML = {"Content-Type": "application/xml; charset=UTF-8"}
NOT_FOUND = ("404 Not Found", "<h1>Not Found</h1><p>The requested URL was not found on this server.</p>")


def _lp(req):
    return (req.path.rstrip("/") or "/").lower()


def _host(ctx):
    return html.escape(ctx.fill["hostname"])


def _nf(status=404):
    return status, {}, page(*NOT_FOUND)


# ------------------------------------------------------------------------------------ Mitel

MSL_ERROR = "Incorrect username or password. Please try again."


def _msl_login(ctx, err):
    # Mitel Standard Linux server-manager (both MiCollab and MBG run on MSL); files live in webui/mitel-mbg
    return webui.render("mitel-mbg", "login.html", fqdn=ctx.fill.get("fqdn", ctx.fill["hostname"]),
                        hostname=ctx.fill["hostname"], back="/server-manager/", error=MSL_ERROR,
                        error_style="display:block" if err else "")


def _msl_resp(ctx, err):
    import secrets
    return 200, {"X-Frame-Options": "SAMEORIGIN", "Cache-Control": "no-cache, no-store, must-revalidate",
                 "Pragma": "no-cache", "Set-Cookie": f"mojolicious={secrets.token_urlsafe(24)}; path=/server-manager; "
                 "secure; HttpOnly"}, _msl_login(ctx, err)


def _micollab_page(title, subtitle, action, ufield, pfield, user_label, err_text, err):
    return webui.render("micollab", "portal.html", title=title, subtitle=subtitle, action=action,
                        user_field=ufield, pass_field=pfield, user_label=user_label, error=err_text,
                        error_style="display:block" if err else "")


def _micollab_hdrs(path):
    import secrets
    return {"X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache", "Expires": "0",
            "Set-Cookie": f"JSESSIONID={secrets.token_hex(16).upper()}; Path={path}; Secure; HttpOnly"}


def site_micollab(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/portal/"}, ""
    if lp in ("/portal", "/ucs/micollab", "/portal/login", "/portal/j_security_check"):
        return (200 if req.method == "GET" else 401), _micollab_hdrs("/portal"), _micollab_page(
            "MiCollab End User Portal", "End User Portal", "/portal/j_security_check", "j_username", "j_password",
            "Login ID", "Invalid login ID or password.", err)
    if lp in ("/awv", "/awv/login", "/awv/index.html"):
        return 200, _micollab_hdrs("/awv"), _micollab_page(
            "MiCollab Audio, Web and Video Conferencing", "Audio, Web and Video Conferencing", "/awv/login",
            "username", "password", "User name", "Invalid user name or password.", err)
    if lp.startswith("/server-manager"):
        return _msl_resp(ctx, err)
    if "reconcilewizard" in lp or lp.startswith("/npm-pwg") or lp.startswith("/npm-admin"):
        return 200, {"Content-Type": "text/plain"}, ""
    return _nf()


def site_mitel_mbg(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/server-manager/"}, ""
    if lp.startswith("/server-manager"):
        return _msl_resp(ctx, err)
    return _nf()


# ---------------------------------------------------------------------------------- Citrix

NS_ERR = "Incorrect credentials. Try again."
NS_COOKIE_CLEAR = "expires=Wednesday, 09-Nov-1999 23:12:40 GMT"


def site_netscaler(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/logon/LogonPoint/index.html"}, ""
    if lp in ("/logon/logonpoint/index.html", "/vpn/index.html", "/logon/logonpoint/tmindex.html",
              "/logon/logonpoint"):
        if lp == "/logon/logonpoint":
            return 302, {"Location": "/logon/LogonPoint/index.html"}, ""
        body = webui.render("netscaler", "index.html", error_style="display:block" if err else "")
        return 200, {"X-Frame-Options": "SAMEORIGIN", "X-XSS-Protection": "1; mode=block",
                     "X-Content-Type-Options": "nosniff", "Cache-Control": "no-cache, no-store, must-revalidate",
                     "Pragma": "no-cache",
                     "Set-Cookie": f"NSC_TEMP=xyz;Path=/;{NS_COOKIE_CLEAR}\r\n"
                                   f"Set-Cookie: NSC_PERS=xyz;Path=/;{NS_COOKIE_CLEAR}\r\n"
                                   "Set-Cookie: pwcount=0;Path=/;Secure;HttpOnly"}, body
    if lp == "/cgi/login" and req.method == "POST" \
            and "x-requested-with" not in req.headers \
            and "form-urlencoded" in req.headers.get("content-type", ""):
        # a browser form post: the classic gateway bounces back to the logon page with an error cookie
        return 302, {"Location": "/logon/LogonPoint/index.html",
                     "Set-Cookie": "NSC_VPNERR=4001;Path=/;Secure"}, ""
    if lp in ("/cgi/login", "/p/u/doauthentication.do", "/nf/auth/doauthentication.do"):
        return 200, {}, ("<?xml version=\"1.0\" encoding=\"UTF-8\"?><AuthenticationStatus><Result>fail</Result>"
                         f"<AuthErrorMessage>{NS_ERR}</AuthErrorMessage></AuthenticationStatus>")
    if lp == "/oauth/idp/.well-known/openid-configuration":
        host = req.headers.get("host", ctx.fill["ip"])[:64]
        return 200, JSON, ('{"issuer":"https://' + html.escape(host) + '","authorization_endpoint":'
                           '"https://' + html.escape(host) + '/oauth/idp/login","response_types_supported":["code"]}')
    if lp.startswith("/gwtest/") or lp.startswith("/vpns/") or "/vpn/../" in req.path:
        return 403, {}, page("403 Forbidden", "<h1>Forbidden</h1>")
    return _nf()


# ------------------------------------------------------------------------------------ Cisco

UCM_CSS_BG, UCM_ACCENT = "#e8ebef", "#049fd9"
UCM_VERSION = "14.0.1.13900-155"
UCM_APPS = {   # url prefix -> (banner title, login box product line)
    "ccmadmin": ("Cisco Unified CM Administration", "Cisco Unified Communications Manager"),
    "ccmservice": ("Cisco Unified Serviceability", "Cisco Unified Serviceability"),
    "cmplatform": ("Cisco Unified Operating System Administration", "Cisco Unified Operating System Administration"),
    "drf": ("Disaster Recovery System", "Disaster Recovery System"),
    "cucreports": ("Cisco Unified Reporting", "Cisco Unified Reporting"),
}
UCM_ERROR = "Authentication failed. Please try again."


def _ucm_hdrs(app=None):
    import secrets
    h = {"X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff", "X-XSS-Protection": "1; mode=block",
         "Content-Security-Policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval'; img-src 'self' data:",
         "Cache-Control": "private", "Expires": "Thu, 01 Jan 1970 00:00:00 GMT"}
    if app:
        h["Set-Cookie"] = f"JSESSIONID={secrets.token_hex(16).upper()}; Path=/{app}; Secure; HttpOnly"
    return h


def site_cucm(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 200, _ucm_hdrs(), webui.render("cucm", "landing.html", version=UCM_VERSION)
    app = lp.strip("/").split("/")[0]
    if app in UCM_APPS:
        if lp == "/" + app:
            return 302, {"Location": f"/{app}/showHome.do"}, ""
        heading, product = UCM_APPS[app]
        sel = {f"sel_{a}": " selected" if a == app else "" for a in ("ccmadmin", "ccmservice", "cmplatform")}
        return 200, _ucm_hdrs(app), webui.render(
            "cucm", "login.html", app=app, heading=heading, product=product, version=UCM_VERSION,
            host=ctx.fill.get("fqdn", ctx.fill["hostname"]), error=UCM_ERROR,
            error_style="display:block" if err else "", **sel)
    if lp.startswith("/ucmuser"):
        return (401 if err else 200), {}, login_page(
            "Self Care Portal", "Self Care Portal", "Cisco Unified Communications", "/ucmuser/j_security_check",
            "j_username", "j_password", err, "Arial,Helvetica,sans-serif", "#f3f3f3", UCM_ACCENT,
            "Invalid user ID or password.")
    if lp.startswith("/axl"):
        return 401, {"WWW-Authenticate": 'Basic realm="Cisco AXL"'}, page("401 Unauthorized", "<h1>Unauthorized</h1>")
    if lp.startswith("/cucm-uds/users") or lp == "/cucm-uds/user":
        return 200, XML, '<?xml version="1.0" encoding="UTF-8"?><users uri="" version="14.0.1" start="0" requestedCount="64" totalCount="0"/>'
    if lp.startswith("/cucm-uds"):
        return 200, XML, ('<?xml version="1.0" encoding="UTF-8"?><versionInformation uri=""><version>14.0.1</version>'
                          '<capabilities><usersResourceAuthEnabled>false</usersResourceAuthEnabled></capabilities>'
                          '</versionInformation>')
    return _nf()


def site_cucm_tftp(req, ctx, err):
    # TFTP-over-HTTP on 6970: phones fetch SEP<mac>.cnf.xml here; attackers harvest them for secrets
    return 404, {}, page("404 Not Found", "<h1>Not Found</h1>")


# ------------------------------------------------------------------------------------ Veeam

VEEAM_ERROR = "Invalid user name or password."


def site_veeam_em(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/login.aspx?ReturnUrl=%2f"}, ""
    if lp in ("/login.aspx", "/em", "/em/login", "/em/index.html"):
        import secrets
        user = req.form().get("username", "")[:64] if err and req.method == "POST" else ""
        body = webui.render("veeam-em", "login.html", error=VEEAM_ERROR, error_style="display:block" if err else "",
                            username=user, viewstate=base64.b64encode(secrets.token_bytes(96)).decode(),
                            eventvalidation=base64.b64encode(secrets.token_bytes(48)).decode())
        sid = "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz012345") for _ in range(24))
        return 200, {"Cache-Control": "private", "X-AspNet-Version": "4.0.30319", "X-Powered-By": "ASP.NET",
                     "X-Frame-Options": "SAMEORIGIN",
                     "Set-Cookie": f"ASP.NET_SessionId={sid}; path=/; secure; HttpOnly; SameSite=Lax"}, body
    if lp.startswith("/api"):
        if lp == "/api":
            return 200, XML, ('<?xml version="1.0" encoding="utf-8"?><EnterpriseManager xmlns="http://www.veeam.com/ent/v1.0">'
                              '<SupportedVersions><SupportedVersion Name="v1_8"/></SupportedVersions></EnterpriseManager>')
        return 401, {"WWW-Authenticate": 'Basic realm="Veeam"', **XML}, \
            '<?xml version="1.0" encoding="utf-8"?><Error StatusCode="401" Message="Unauthorized"/>'
    return _nf()


# ---------------------------------------------------------------------------------- Fortinet

FGT_BG, FGT_ACCENT = "#2b2f33", "#da291c"
FGT_HASH = "a7c3d0f1e2b94b6a8d5c1f0e9b2a6d47"     # FortiOS puts a per-build hash in its GUI asset paths
FGT_HDRS = {"X-Frame-Options": "SAMEORIGIN", "Content-Security-Policy": "frame-ancestors 'self'",
            "X-XSS-Protection": "1; mode=block", "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache"}
# the SSL-VPN portal clears its session cookie with this famous 1984 expiry on every login page
FGT_SVPN_CLEAR = "SVPNCOOKIE=; path=/; expires=Sun, 11 Mar 1984 12:00:00 GMT; secure; httponly;"


def site_fortigate(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/login?redir=%2F"}, ""
    if lp in ("/login", "/ng/login"):
        q = urllib.parse.parse_qs(req.query or "")
        body = webui.render("fortigate", "login.html", hash=FGT_HASH, hostname=ctx.fill["hostname"],
                            model=ctx.persona["title"], redir=q.get("redir", ["/"])[0][:200],
                            error_style="display:block" if err else "")
        return 200, FGT_HDRS, body
    if lp == "/logincheck":
        return 200, {"Content-Type": "text/plain"}, "0"
    if lp in ("/remote/login", "/remote"):
        q = urllib.parse.parse_qs(req.query or "")
        code = q.get("err", [""])[0]
        text = "Error: Session timed out." if code == "sslvpn_login_timeout" else "Error: Permission denied."
        body = webui.render("fortigate", "sslvpn_login.html", realm=q.get("realm", [""])[0][:64], error_text=text,
                            error_style="display:block" if (err or code) else "")
        return 200, {**FGT_HDRS, "Set-Cookie": FGT_SVPN_CLEAR}, body
    if lp == "/remote/logincheck":
        return 200, {"Content-Type": "text/plain"}, "ret=0,redirect=/remote/login?&err=sslvpn_login_permission_denied"
    if lp.startswith("/remote/fgt_lang") or lp == "/remote/info":
        return 200, {"Content-Type": "application/javascript"}, ""
    if lp.startswith("/api/"):
        return 401, JSON, '{"http_method":"GET","status":"error","http_status":401}'
    return _nf()


# -------------------------------------------------------------------------------- Palo Alto

PAN_BG, PAN_ACCENT = "#f4f5f5", "#fa582d"
PAN_HDRS = {"X-Frame-Options": "DENY", "X-XSS-Protection": "1; mode=block;", "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; img-src * data:; "
                                       "style-src 'self' 'unsafe-inline';",
            "Cache-Control": "no-store, no-cache, must-revalidate, post-check=0, pre-check=0", "Pragma": "no-cache"}


def site_globalprotect(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/global-protect/login.esp"}, ""
    if lp in ("/global-protect/login.esp", "/global-protect/portal/portal.esp"):
        server = req.headers.get("host", ctx.fill["ip"]).split(":")[0][:64]
        user = req.form().get("user", "")[:64] if err else ""
        body = webui.render("globalprotect", "login.html", server=server, user=user,
                            error_style="display:block" if err else "")
        return 200, PAN_HDRS, body
    if lp in ("/php/login.php", "/php/logout.php"):
        import secrets
        server = req.headers.get("host", ctx.fill["ip"]).split(":")[0][:64]
        body = webui.render("globalprotect", "admin.html", server=server, model=ctx.persona["title"],
                            hostname=ctx.fill["hostname"], error_style="display:block" if err else "")
        return 200, {**PAN_HDRS, "Expires": "Thu, 19 Nov 1981 08:52:00 GMT",
                     "Set-Cookie": "PHPSESSID=" + secrets.token_hex(16) + "; path=/; secure; HttpOnly"}, body
    if lp in ("/global-protect/prelogin.esp", "/ssl-vpn/prelogin.esp"):
        return 200, XML, ('<?xml version="1.0" encoding="UTF-8" ?><prelogin-response><status>Success</status>'
                          '<ccusername/><autosubmit>false</autosubmit><msg/><newmsg/>'
                          '<authentication-message>Enter login credentials</authentication-message>'
                          '<username-label>Username</username-label><password-label>Password</password-label>'
                          '<panos-version>1</panos-version><region>GB</region></prelogin-response>')
    if lp.startswith("/ssl-vpn/") or lp.startswith("/php/"):
        return 200, XML, '<response status="error"><msg>Invalid session</msg></response>'
    if lp.startswith("/api"):
        return 403, XML, '<response status="error" code="403"><result><msg>Invalid credentials.</msg></result></response>'
    return _nf()


# --------------------------------------------------------------------------------- SonicWall

SNWL_HDRS = {"X-Frame-Options": "SAMEORIGIN", "X-XSS-Protection": "1; mode=block",
             "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin",
             "Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache", "Expires": "-1"}


def site_sonicwall(req, ctx, err):
    lp = _lp(req)
    if lp in ("/", "/auth.html"):
        return 302, {"Location": "/sonicui/7/login/"}, ""
    if lp.startswith("/sonicui"):
        body = webui.render("sonicwall", "login.html", model=ctx.persona["title"], hostname=ctx.fill["hostname"],
                            error_style="display:block" if err else "")
        return 200, SNWL_HDRS, body
    if lp in ("/sslvpnlogin.html", "/cgi-bin/welcome"):
        return 200, SNWL_HDRS, webui.render("sonicwall", "vo.html", error_style="display:block" if err else "")
    if lp == "/cgi-bin/userlogin" and err:      # failed Virtual Office login: back to the form with the error
        return 200, SNWL_HDRS, webui.render("sonicwall", "vo.html", error_style="display:block")
    if lp.startswith("/api/sonicos"):
        return 401, JSON, ('{"status":{"success":false,"info":[{"level":"error","code":"E_UNAUTHORIZED",'
                           '"message":"Not authorized."}]}}')
    if lp.startswith("/cgi-bin/"):
        return 200, {}, ""
    return _nf()


# -------------------------------------------------------------------------------- Exchange

OWA_BUILD = "15.2.1544"
EXCH_AUTH_PATHS = ("/ews", "/microsoft-server-activesync", "/autodiscover/autodiscover.xml", "/mapi", "/rpc",
                   "/oab", "/powershell", "/ecp/proxylogon.ecp")


def _ntlm_names(ctx):
    try:
        from .smb import names_for
        return names_for(ctx)
    except Exception:
        host = ctx.fill["hostname"].split(".")[0]
        return {"nb_domain": "CORP", "nb_computer": host.upper()[:15], "dns_domain": "corp.local",
                "dns_computer": f"{host.lower()}.corp.local"}


def _www_auth(req, ctx):
    """401 headers: a real NTLM CHALLENGE when the client sent a NEGOTIATE (so it sends its user name
    in the AUTHENTICATE that follows), otherwise the usual Exchange offer."""
    scheme, _, val = req.headers.get("authorization", "").partition(" ")
    if scheme.lower() in ("ntlm", "negotiate") and val:
        try:
            tok = base64.b64decode(val.strip() + "==")
        except ValueError:
            tok = b""
        flags = ntlm.negotiate_flags(tok)
        if flags is not None:
            ch = ntlm.challenge(_ntlm_names(ctx), flags)
            if scheme.lower() == "negotiate":
                ch = ntlm.spnego_challenge(ch)
            return {"WWW-Authenticate": f"{scheme} {base64.b64encode(ch).decode()}"}
    realm = req.headers.get("host", ctx.fill["ip"]).split(":")[0][:64]
    return {"WWW-Authenticate": f'Negotiate\r\nWWW-Authenticate: NTLM\r\nWWW-Authenticate: Basic realm="{realm}"'}


def site_exchange(req, ctx, err):
    lp = _lp(req)
    host = req.headers.get("host", ctx.fill["ip"]).split(":")[0][:64]
    owa = {"X-OWA-Version": OWA_BUILD + ".4", "X-FEServer": ctx.fill["hostname"].upper()[:15]}
    if lp == "/":
        return 302, {"Location": "/owa/"}, ""
    if lp in ("/owa", "/exchange", "/exchweb/bin/auth/owalogon.asp"):
        return 302, {"Location": f"/owa/auth/logon.aspx?replaceCurrent=1&url=https%3a%2f%2f{host}%2fowa%2f", **owa}, ""
    if lp == "/owa/auth/logon.aspx":
        q = urllib.parse.parse_qs(req.query or "")
        failed = err or q.get("reason", [""])[0] == "2"
        body = webui.render("exchange", "logon.html", build=OWA_BUILD,
                            destination=q.get("url", [f"https://{host}/owa/"])[0][:200],
                            username="", error_style="display:block" if failed else "")
        return 200, {**owa, "X-Frame-Options": "SAMEORIGIN", "Cache-Control": "no-cache, no-store",
                     "Pragma": "no-cache", "X-Content-Type-Options": "nosniff",
                     "X-AspNet-Version": "4.0.30319", "X-Powered-By": "ASP.NET"}, body
    if lp == "/owa/auth.owa":
        return 302, {"Location": "/owa/auth/logon.aspx?replaceCurrent=1&reason=2&url=", **owa}, ""
    if lp == "/autodiscover/autodiscover.json":
        return 400, JSON, '{"ErrorCode":"InvalidProtocol","ErrorMessage":"The given protocol value is invalid."}'
    if lp.startswith("/ecp") or lp.startswith("/owa/"):
        return 302, {"Location": "/owa/auth/logon.aspx?replaceCurrent=1&url=", **owa}, ""
    if any(lp.startswith(p) for p in EXCH_AUTH_PATHS):
        return 401, {**_www_auth(req, ctx), **owa}, ""
    return 404, owa, page("404 - File or directory not found.", "<h2>404 - File or directory not found.</h2>")


SITES = {
    "micollab": site_micollab,
    "mitel-mbg": site_mitel_mbg,
    "netscaler": site_netscaler,
    "cucm": site_cucm,
    "cucm-tftp": site_cucm_tftp,
    "veeam-em": site_veeam_em,
    "fortigate": site_fortigate,
    "globalprotect": site_globalprotect,
    "sonicwall": site_sonicwall,
    "exchange": site_exchange,
}
