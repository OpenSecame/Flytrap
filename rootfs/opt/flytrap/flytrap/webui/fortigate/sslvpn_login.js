(function () {
    "use strict";
    var ERRORS = {
        sslvpn_login_permission_denied: "Error: Permission denied.",
        sslvpn_login_unknown_user: "Error: Permission denied.",
        sslvpn_login_timeout: "Error: Session timed out."
    };
    function $(id) { return document.getElementById(id); }
    function enc(v) { return encodeURIComponent(v); }
    function showError(text) { var e = $("err_str"); e.textContent = text; e.style.display = "block"; }
    function try_login(ev) {
        ev.preventDefault();
        var u = $("username").value, p = $("credential").value, b = $("login_button");
        if (!u) { $("username").focus(); return; }
        b.disabled = true;
        var x = new XMLHttpRequest();
        x.open("POST", "/remote/logincheck", true);
        x.setRequestHeader("Content-Type", "application/x-www-form-urlencoded");
        x.onreadystatechange = function () {
            if (x.readyState !== 4) { return; }
            b.disabled = false;
            var t = x.responseText || "", m = /redirect=([^,]*)/.exec(t);
            if (/^ret=1/.test(t) && m) { window.location.href = m[1]; return; }
            var code = /err=([a-z_]+)/.exec(t);
            $("credential").value = "";
            showError(ERRORS[code ? code[1] : ""] || "Error: Permission denied.");
        };
        x.send("ajax=1&username=" + enc(u) + "&realm=" + enc($("realm").value) + "&credential=" + enc(p));
    }
    document.addEventListener("DOMContentLoaded", function () {
        $("login-form").addEventListener("submit", try_login);
        var m = /[?&]err=([a-z_]+)/.exec(window.location.search);
        if (m) { showError(ERRORS[m[1]] || "Error: Permission denied."); }
    });
}());
