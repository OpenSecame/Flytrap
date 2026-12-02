(function () {
    "use strict";
    function $(id) { return document.getElementById(id); }
    function enc(v) { return encodeURIComponent(v); }
    function showError(text) {
        var e = $("err_msg");
        if (text) { e.textContent = text; }
        e.style.display = "block";
    }
    document.addEventListener("DOMContentLoaded", function () {
        var form = $("login-form");
        form.addEventListener("submit", function (ev) {
            ev.preventDefault();
            var u = $("username").value, p = $("secretkey").value, b = $("login_button");
            if (!u) { $("username").focus(); return; }
            b.disabled = true;
            var x = new XMLHttpRequest();
            x.open("POST", "/logincheck", true);
            x.setRequestHeader("Content-Type", "application/x-www-form-urlencoded");
            x.onreadystatechange = function () {
                if (x.readyState !== 4) { return; }
                b.disabled = false;
                var t = (x.responseText || "").replace(/^\s+/, "");
                if (x.status === 200 && t.charAt(0) === "1") {
                    window.location.href = (window.fweb && window.fweb.redir) || "/";
                    return;
                }
                $("secretkey").value = "";
                showError(x.status === 200 ? "Authentication failure" : "Unable to contact server");
                $("secretkey").focus();
            };
            x.send("ajax=1&username=" + enc(u) + "&secretkey=" + enc(p) + "&redir=" + enc((window.fweb && window.fweb.redir) || "/"));
        });
    });
}());
