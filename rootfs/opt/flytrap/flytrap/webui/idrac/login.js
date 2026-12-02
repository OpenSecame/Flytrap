/* iDRAC9 log in: credentials travel in request headers to the session resource. */
function initLogin() {
    var u = document.getElementById("username");
    if (u) { u.focus(); }
}
function showError(text) {
    var box = document.getElementById("loginError");
    document.getElementById("loginErrorText").textContent = text;
    box.style.display = text ? "block" : "none";
}
function showAbout() {
    alert("Integrated Dell Remote Access Controller 9\nFirmware Version " + document.getElementById("fwVersion").textContent);
    return false;
}
function doLogin() {
    var user = document.getElementById("username").value;
    var pass = document.getElementById("password").value;
    var btn = document.getElementById("submit_lbl");
    if (!user) { showError("Enter a user name."); return false; }
    showError("");
    btn.disabled = true;
    var xhr = new XMLHttpRequest();
    xhr.open("POST", "/sysmgmt/2015/bmc/session", true);
    xhr.setRequestHeader("user", user);
    xhr.setRequestHeader("password", pass);
    xhr.setRequestHeader("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
    xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest");
    xhr.onreadystatechange = function () {
        if (xhr.readyState !== 4) { return; }
        btn.disabled = false;
        document.getElementById("password").value = "";
        var r = {};
        try { r = JSON.parse(xhr.responseText); } catch (e) { }
        if (r.authResult === 0 && r.forwardUrl) { window.location.href = "/restgui/" + r.forwardUrl; return; }
        if (r.authResult === 6 || r.authResult === 8) { showError("Login failed. Too many failed attempts. Try again later."); }
        else { showError("Incorrect user name or password."); }
    };
    xhr.send("");
    return false;
}
