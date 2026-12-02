/* Appliance management logon: Basic credentials to the session API, as the management UI does. */
function vamiInit() {
    var u = document.getElementById("username");
    if (u) { u.focus(); }
}
function vamiError(text) {
    var e = document.getElementById("loginError");
    e.textContent = text;
    e.style.display = text ? "block" : "none";
}
function vamiLogin() {
    var user = document.getElementById("username").value;
    var pass = document.getElementById("password").value;
    var btn = document.getElementById("loginButton");
    if (!user || !pass) { vamiError("User name and password are required."); return false; }
    vamiError("");
    btn.disabled = true;
    var xhr = new XMLHttpRequest();
    xhr.open("POST", "/rest/com/vmware/cis/session", true);
    xhr.setRequestHeader("Authorization", "Basic " + window.btoa(unescape(encodeURIComponent(user + ":" + pass))));
    xhr.setRequestHeader("vmware-use-header-authn", "test");
    xhr.setRequestHeader("vmware-api-session-id", "null");
    xhr.setRequestHeader("Content-Type", "application/json");
    xhr.onreadystatechange = function () {
        if (xhr.readyState !== 4) { return; }
        btn.disabled = false;
        document.getElementById("password").value = "";
        if (xhr.status === 200) { window.location.href = "/ui/"; return; }
        if (xhr.status === 401 || xhr.status === 403) { vamiError("Unable to login. Invalid credentials."); }
        else { vamiError("Unable to connect to the server. Please try again later."); }
    };
    xhr.send("");
    return false;
}
