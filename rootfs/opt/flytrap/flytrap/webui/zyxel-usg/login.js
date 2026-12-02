var g_sslvpn = 0;
function init() {
    var u = document.getElementById("username");
    try { if (u.value === "") { u.focus(); } else { document.getElementById("pwd").focus(); } } catch (e) { }
    if (/[?&]err=/.test(window.location.search)) { document.getElementById("login_err").style.display = "block"; }
}
function doLogin() {
    var f = document.weblogin;
    if (f.username.value === "") { f.username.focus(); return false; }
    f.mp_idx.value = g_sslvpn ? "1" : "0";
    return true;
}
function goSslVpn() {
    g_sslvpn = 1;
    if (doLogin()) { document.weblogin.submit(); }
}
