function loginFocus() {
    var u = document.getElementById("username"), p = document.getElementById("password");
    try { if (u.value) { p.focus(); } else { u.focus(); } } catch (e) { }
    var f = document.getElementById("loginForm");
    f.onsubmit = function () {
        if (!u.value) { u.focus(); return false; }
        return true;
    };
}
