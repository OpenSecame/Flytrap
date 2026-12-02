(function () {
  "use strict";
  var MESSAGES = {
    "api.err.Invalid": "Invalid username or password",
    "api.err.LoginRequired": "Invalid username or password",
    "api.err.Ubic2faTokenRequired": "Two-factor authentication required",
    "api.err.TooManyRequests": "Too many login attempts. Please try again later."
  };
  function $(id) { return document.getElementById(id); }
  function showError(text) { var e = $("loginError"); e.textContent = text; e.style.display = "block"; }
  document.addEventListener("DOMContentLoaded", function () {
    if (/^\/manage\/?$/.test(window.location.pathname) && window.history.replaceState) {
      window.history.replaceState(null, "", "/manage/account/login?redirect=%2Fmanage");
    }
    $("loginForm").addEventListener("submit", function (ev) {
      ev.preventDefault();
      var u = $("username").value, p = $("password").value, b = $("loginButton");
      if (!u || !p) { (u ? $("password") : $("username")).focus(); return; }
      b.disabled = true;
      var x = new XMLHttpRequest();
      x.open("POST", "/api/login", true);
      x.setRequestHeader("Content-Type", "application/json; charset=utf-8");
      x.setRequestHeader("Accept", "application/json, text/plain, */*");
      x.onreadystatechange = function () {
        if (x.readyState !== 4) { return; }
        b.disabled = false;
        var rc = "", msg = "";
        try { var r = JSON.parse(x.responseText); rc = r.meta.rc; msg = r.meta.msg; } catch (e) { rc = "error"; }
        if (rc === "ok") {
          var m = /[?&]redirect=([^&]*)/.exec(window.location.search);
          window.location.href = m ? decodeURIComponent(m[1]) : "/manage";
          return;
        }
        $("password").value = "";
        showError(MESSAGES[msg] || "Invalid username or password");
      };
      x.send(JSON.stringify({ username: u, password: p, remember: $("remember").checked, strict: true }));
    });
  });
}());
