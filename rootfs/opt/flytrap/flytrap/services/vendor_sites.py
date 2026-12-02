"""Web front ends for the 1.1.0 personas: VPN gateways, firewalls, UC servers, backup and mail.

Every page is drawn from scratch in the general look of the product it stands in for: inline CSS only,
no vendor logos, images, stylesheets or scripts copied. Form field names follow what the real login
posts, because that is what credential-stuffing tools and exploit scripts submit.
"""
from __future__ import annotations

import base64
import html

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

def _msl_login(ctx, err):
    return login_page("Mitel Standard Linux", "Server Manager", f"{_host(ctx)} &nbsp; Mitel Standard Linux 11.0",
                      "/server-manager/login", "username", "password", err, "Arial,Helvetica,sans-serif",
                      "#e9edf0", "#00a1e0", "Login incorrect. Please try again.")


def site_micollab(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/portal/"}, ""
    if lp in ("/portal", "/ucs/micollab", "/portal/login", "/portal/j_security_check"):
        return (200 if req.method == "GET" else 401), {}, login_page(
            "MiCollab End User Portal", "MiCollab", f"End User Portal &nbsp; {_host(ctx)}",
            "/portal/j_security_check", "j_username", "j_password", err, "'Segoe UI',Arial,sans-serif",
            "#f2f4f7", "#0a4d8c", "Invalid login ID or password.")
    if lp in ("/awv", "/awv/login", "/awv/index.html"):
        return 200, {}, login_page("MiCollab Audio, Web and Video Conferencing", "Audio, Web and Video",
                                   "MiCollab conferencing &nbsp; sign in", "/awv/login", "username", "password",
                                   err, "'Segoe UI',Arial,sans-serif", "#f2f4f7", "#0a4d8c",
                                   "Invalid user name or password.")
    if lp.startswith("/server-manager"):
        return 200, {}, _msl_login(ctx, err)
    if "reconcilewizard" in lp or lp.startswith("/npm-pwg") or lp.startswith("/npm-admin"):
        return 200, {"Content-Type": "text/plain"}, ""
    return _nf()


def site_mitel_mbg(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/server-manager/"}, ""
    if lp.startswith("/server-manager"):
        return 200, {}, _msl_login(ctx, err)
    return _nf()


# ---------------------------------------------------------------------------------- Citrix

def site_netscaler(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/logon/LogonPoint/index.html"}, ""
    if lp in ("/logon/logonpoint/index.html", "/vpn/index.html", "/logon/logonpoint/tmindex.html"):
        return 200, {"X-Frame-Options": "SAMEORIGIN"}, login_page(
            "NetScaler Gateway", "NetScaler Gateway", "Please log on", "/cgi/login", "login", "passwd", err,
            "'Helvetica Neue',Arial,sans-serif", "#1f2a37", "#2d6b9f", "Incorrect credentials. Try again.")
    if lp in ("/cgi/login", "/p/u/doauthentication.do", "/nf/auth/doauthentication.do"):
        return 200, {}, ("<?xml version=\"1.0\" encoding=\"UTF-8\"?><AuthenticationStatus><Result>fail</Result>"
                         "<AuthErrorMessage>Incorrect credentials. Try again.</AuthErrorMessage></AuthenticationStatus>")
    if lp == "/oauth/idp/.well-known/openid-configuration":
        host = req.headers.get("host", ctx.fill["ip"])[:64]
        return 200, JSON, ('{"issuer":"https://' + html.escape(host) + '","authorization_endpoint":'
                           '"https://' + html.escape(host) + '/oauth/idp/login","response_types_supported":["code"]}')
    if lp.startswith("/gwtest/") or lp.startswith("/vpns/") or "/vpn/../" in req.path:
        return 403, {}, page("403 Forbidden", "<h1>Forbidden</h1>")
    return _nf()


# ------------------------------------------------------------------------------------ Cisco

UCM_CSS_BG, UCM_ACCENT = "#e8ebef", "#049fd9"


def site_cucm(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        body = ("<div style=\"font-family:Arial,sans-serif;padding:40px\"><h1 style=\"font-weight:300\">"
                "Cisco Unified Communications Manager</h1><p>Version 14.0.1.13900-155</p><ul>"
                "<li><a href=\"/ccmadmin/showHome.do\">Cisco Unified Communications Manager</a></li>"
                "<li><a href=\"/ucmuser/\">Cisco Unified Communications Self Care Portal</a></li>"
                "<li><a href=\"/cmplatform/\">Cisco Prime License Manager</a></li></ul></div>")
        return 200, {}, page("Cisco Unified CM Console", body)
    if lp.startswith("/ccmadmin") or lp.startswith("/ccmservice") or lp.startswith("/cmplatform"):
        return (401 if err else 200), {}, login_page(
            "Cisco Unified CM Console", "Cisco Unified CM Administration",
            f"For Cisco Unified Communications Solutions &nbsp; {_host(ctx)}", "/ccmadmin/j_security_check",
            "j_username", "j_password", err, "Arial,Helvetica,sans-serif", UCM_CSS_BG, UCM_ACCENT,
            "Authentication failed. Please try again.")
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

def site_veeam_em(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/login.aspx"}, ""
    if lp in ("/login.aspx", "/em", "/em/login", "/em/index.html"):
        return 200, {}, login_page("Veeam Backup Enterprise Manager", "Veeam Backup Enterprise Manager",
                                   f"{_host(ctx)} &nbsp; version 12.1", "/login.aspx", "username", "password",
                                   err, "Tahoma,'Segoe UI',Arial,sans-serif", "#dfe5ea", "#00b336",
                                   "Login failed: invalid user name or password.")
    if lp.startswith("/api"):
        if lp == "/api":
            return 200, XML, ('<?xml version="1.0" encoding="utf-8"?><EnterpriseManager xmlns="http://www.veeam.com/ent/v1.0">'
                              '<SupportedVersions><SupportedVersion Name="v1_8"/></SupportedVersions></EnterpriseManager>')
        return 401, {"WWW-Authenticate": 'Basic realm="Veeam"', **XML}, \
            '<?xml version="1.0" encoding="utf-8"?><Error StatusCode="401" Message="Unauthorized"/>'
    return _nf()


# ---------------------------------------------------------------------------------- Fortinet

FGT_BG, FGT_ACCENT = "#2b2f33", "#da291c"


def site_fortigate(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/login?redir=%2F"}, ""
    if lp in ("/login", "/ng/login"):
        return 200, {}, login_page("FortiGate", ctx.persona["title"], _host(ctx), "/logincheck", "username",
                                   "secretkey", err, "'Lato',Arial,sans-serif", FGT_BG, FGT_ACCENT,
                                   "Authentication failure")
    if lp == "/logincheck":
        return 200, {"Content-Type": "text/plain"}, "0"
    if lp in ("/remote/login", "/remote"):
        return 200, {}, login_page("SSL VPN", "Please Login", "SSL-VPN Portal", "/remote/logincheck", "username",
                                   "credential", err, "'Lato',Arial,sans-serif", FGT_BG, FGT_ACCENT,
                                   "Error: Permission denied.")
    if lp == "/remote/logincheck":
        return 200, {"Content-Type": "text/plain"}, "ret=0,redirect=/remote/login?&err=sslvpn_login_permission_denied"
    if lp.startswith("/remote/fgt_lang") or lp == "/remote/info":
        return 200, {"Content-Type": "application/javascript"}, ""
    if lp.startswith("/api/"):
        return 401, JSON, '{"http_method":"GET","status":"error","http_status":401}'
    return _nf()


# -------------------------------------------------------------------------------- Palo Alto

PAN_BG, PAN_ACCENT = "#f4f5f5", "#fa582d"


def site_globalprotect(req, ctx, err):
    lp = _lp(req)
    if lp == "/":
        return 302, {"Location": "/global-protect/login.esp"}, ""
    if lp in ("/global-protect/login.esp", "/global-protect/portal/portal.esp"):
        return 200, {}, login_page("GlobalProtect Portal", "GlobalProtect Portal", "", "/global-protect/login.esp",
                                   "user", "passwd", err, "'Helvetica Neue',Arial,sans-serif", PAN_BG, PAN_ACCENT,
                                   "Invalid username or password")
    if lp in ("/php/login.php", "/php/logout.php"):
        return 200, {}, login_page("Login", ctx.persona["title"], _host(ctx), "/php/login.php", "user", "passwd",
                                   err, "'Helvetica Neue',Arial,sans-serif", "#1f2b33", PAN_ACCENT,
                                   "Invalid username or password")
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

def site_sonicwall(req, ctx, err):
    lp = _lp(req)
    if lp in ("/", "/auth.html"):
        return 302, {"Location": "/sonicui/7/login/"}, ""
    if lp.startswith("/sonicui"):
        return 200, {}, login_page(f"{ctx.persona['title']} - Login", "SonicWall", f"{ctx.persona['title']} &nbsp; "
                                   f"{_host(ctx)}", "/api/sonicos/auth", "user", "password", err,
                                   "Roboto,Arial,sans-serif", "#f1f2f4", "#ff791a",
                                   "Incorrect name/password.")
    if lp in ("/sslvpnlogin.html", "/cgi-bin/welcome"):
        return 200, {}, login_page("Virtual Office", "Virtual Office", "SSL VPN", "/cgi-bin/userLogin", "username",
                                   "password", err, "Roboto,Arial,sans-serif", "#f1f2f4", "#ff791a",
                                   "Incorrect name/password.")
    if lp.startswith("/api/sonicos"):
        return 401, JSON, ('{"status":{"success":false,"info":[{"level":"error","code":"E_UNAUTHORIZED",'
                           '"message":"Not authorized."}]}}')
    if lp.startswith("/cgi-bin/"):
        return 200, {}, ""
    return _nf()


# -------------------------------------------------------------------------------- Exchange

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
    owa = {"X-OWA-Version": "15.2.1544.4", "X-FEServer": ctx.fill["hostname"].upper()[:15]}
    if lp == "/":
        return 302, {"Location": "/owa/"}, ""
    if lp in ("/owa", "/exchange", "/exchweb/bin/auth/owalogon.asp"):
        return 302, {"Location": f"/owa/auth/logon.aspx?replaceCurrent=1&url=https%3a%2f%2f{host}%2fowa%2f", **owa}, ""
    if lp == "/owa/auth/logon.aspx":
        body = login_page("Outlook", "Outlook", "", "/owa/auth.owa", "username", "password", err,
                          "'Segoe UI','Segoe UI Web (West European)',Arial,sans-serif", "#ffffff", "#0072c6",
                          "The user name or password you entered isn't correct. Try entering it again.")
        body = body.replace("<label>Username</label>", "<label>Domain\\user name</label>", 1).replace(
            "</form>", "<input type=\"hidden\" name=\"destination\" value=\"\"><input type=\"hidden\" "
                       "name=\"flags\" value=\"4\"><input type=\"hidden\" name=\"forcedownlevel\" value=\"0\"></form>", 1)
        return 200, {**owa, "X-Frame-Options": "SAMEORIGIN"}, body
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
