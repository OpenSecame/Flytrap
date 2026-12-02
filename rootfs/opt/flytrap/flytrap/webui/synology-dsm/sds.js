/* DSM sign-in: account first, then password, then SYNO.API.Auth login over the Web API. */
window.SYNO = window.SYNO || {};
SYNO.SDS = SYNO.SDS || {};
SYNO.SDS.LoginStep = 1;
SYNO.SDS.$ = function (id) { return document.getElementById(id); };
SYNO.SDS.LoginError = function (text) {
    var e = SYNO.SDS.$("login-error");
    e.textContent = text;
    e.style.display = text ? "block" : "none";
};
SYNO.SDS.LoginInit = function () {
    var pw = SYNO.SDS.$("step-password");
    if (pw.style.display === "block") {
        SYNO.SDS.LoginStep = 2;
        SYNO.SDS.$("login_passwd").focus();
    } else {
        pw.style.display = "none";
        SYNO.SDS.$("login_username").focus();
    }
};
SYNO.SDS.LoginSubmit = function () {
    var acc = SYNO.SDS.$("login_username").value;
    if (SYNO.SDS.LoginStep === 1) {
        if (!acc) { SYNO.SDS.LoginError("Enter your account."); return false; }
        SYNO.SDS.LoginError("");
        SYNO.SDS.$("step-password").style.display = "block";
        SYNO.SDS.$("login-btn").setAttribute("aria-label", "Sign In");
        SYNO.SDS.LoginStep = 2;
        SYNO.SDS.$("login_passwd").focus();
        return false;
    }
    var pwd = SYNO.SDS.$("login_passwd").value;
    if (!pwd) { SYNO.SDS.LoginError("Enter your password."); return false; }
    SYNO.SDS.LoginError("");
    var btn = SYNO.SDS.$("login-btn");
    btn.disabled = true;
    var off = -new Date().getTimezoneOffset(), sign = off >= 0 ? "+" : "-";
    off = Math.abs(off);
    var tz = sign + ("0" + Math.floor(off / 60)).slice(-2) + ":" + ("0" + off % 60).slice(-2);
    var p = {
        api: "SYNO.API.Auth", version: "7", method: "login", session: "webui",
        tabid: String(Math.floor(Math.random() * 65535)), enable_syno_token: "yes",
        account: acc, passwd: pwd, logintype: "local", otp_code: "", enable_device_token: "no",
        rememberme: SYNO.SDS.$("login_rememberme").checked ? "1" : "0", timezone: tz, client: "browser"
    };
    var body = [];
    for (var k in p) { if (p.hasOwnProperty(k)) { body.push(encodeURIComponent(k) + "=" + encodeURIComponent(p[k])); } }
    var xhr = new XMLHttpRequest();
    xhr.open("POST", "/webapi/entry.cgi?api=SYNO.API.Auth", true);
    xhr.setRequestHeader("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
    xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest");
    xhr.onreadystatechange = function () {
        if (xhr.readyState !== 4) { return; }
        btn.disabled = false;
        var r = {};
        try { r = JSON.parse(xhr.responseText); } catch (e) { }
        if (r.success) { window.location.reload(); return; }
        SYNO.SDS.$("login_passwd").value = "";
        var code = r.error ? r.error.code : 0;
        if (code === 407) { SYNO.SDS.LoginError("Your IP address has been blocked because it has reached the maximum number of failed login attempts allowed within a specific time period. Please contact the system administrator."); }
        else if (code === 402) { SYNO.SDS.LoginError("Permission denied."); }
        else { SYNO.SDS.LoginError("The account or password is invalid. Please try again."); }
    };
    xhr.send(body.join("&"));
    return false;
};
