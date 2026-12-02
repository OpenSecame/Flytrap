function jweb_login_init() {
  var u = document.getElementById("username"), p = document.getElementById("password");
  if (!u) { return; }
  (u.value ? p : u).focus();
  document.getElementById("loginForm").onsubmit = function () {
    if (!u.value) { u.focus(); return false; }
    document.getElementById("login-submit").disabled = true;
    document.getElementById("login-submit").innerHTML = "Logging in...";
    return true;
  };
}
