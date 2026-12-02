function setLogonFocus() {
  var f = document.forms["HashForm1"];
  if (f && f.login_username) { f.login_username.focus(); }
}
function checkLogon() {
  var f = document.forms["HashForm1"];
  if (f.login_username.value.length === 0) {
    alert("Please enter a user name.");
    f.login_username.focus();
    return false;
  }
  return true;
}
