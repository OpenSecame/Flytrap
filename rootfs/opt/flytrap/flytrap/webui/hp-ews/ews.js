/* Embedded Web Server: page helpers */
var Ews = Ews || {};
Ews.agentChanged = function (sel) {
  var win = sel.value === "hp_WindowsAuth";
  var u = document.getElementById("UserNameTextBox"), d = document.getElementById("DomainTextBox");
  document.getElementById("UserNameRow").style.display = win ? "" : "none";
  document.getElementById("DomainRow").style.display = win ? "" : "none";
  u.disabled = !win;
  d.disabled = !win;
  (win ? u : document.getElementById("PasswordTextBox")).focus();
};
window.onload = function () {
  var p = document.getElementById("PasswordTextBox");
  if (p) { p.focus(); }
};
