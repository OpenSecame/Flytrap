(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  function b64(s) { return window.btoa(unescape(encodeURIComponent(s))); }
  function fail(msg) {
    var e = $("loginError");
    e.textContent = msg;
    e.style.display = "block";
    $("password").value = "";
    $("password").focus();
  }
  document.addEventListener("DOMContentLoaded", function () {
    $("loginForm").addEventListener("submit", function (ev) {
      ev.preventDefault();
      var u = $("userName").value, p = $("password").value, b = $("loginBtn");
      if (!u) { $("userName").focus(); return; }
      b.disabled = true;
      var x = new XMLHttpRequest();
      x.open("POST", "/api/sonicos/auth", true);
      x.setRequestHeader("Authorization", "Basic " + b64(u + ":" + p));
      x.setRequestHeader("Content-Type", "application/json");
      x.setRequestHeader("Accept", "application/json");
      x.onreadystatechange = function () {
        if (x.readyState !== 4) { return; }
        b.disabled = false;
        var ok = false;
        try { ok = JSON.parse(x.responseText).status.success === true; } catch (e) { ok = false; }
        if (ok) { window.location.href = "/sonicui/7/m/Mgmt/dashboard"; return; }
        fail(x.status === 0 ? "Unable to reach the firewall." : "Incorrect name/password.");
      };
      x.send(JSON.stringify({ override: false, snwl: true }));
    });
  });
}());
