/* iLO 5 log in: a JSON request to the session resource; the session key comes back as a cookie. */
function loginInit() {
    var u = document.getElementById("username");
    if (u) { u.focus(); }
}
function loginError(text) {
    var e = document.getElementById("loginError");
    e.textContent = text;
    e.style.display = text ? "block" : "none";
}
function langMenu() {
    return false;
}
function doLogin() {
    var user = document.getElementById("username").value;
    var pass = document.getElementById("password").value;
    var btn = document.getElementById("login-form__submit");
    if (!user) { loginError("Please enter a user name."); return false; }
    loginError("");
    btn.disabled = true;
    var xhr = new XMLHttpRequest();
    xhr.open("POST", "/json/login_session", true);
    xhr.setRequestHeader("Content-Type", "application/json");
    xhr.onreadystatechange = function () {
        if (xhr.readyState !== 4) { return; }
        btn.disabled = false;
        document.getElementById("password").value = "";
        var r = {};
        try { r = JSON.parse(xhr.responseText); } catch (e) { }
        if (xhr.status === 200 && r.session_key) { window.location.href = "/index.html"; return; }
        if (r.message === "JS_ERR_LOCKED_OUT") { loginError("Login delayed due to failed login attempts."); }
        else { loginError("Login failed."); }
    };
    xhr.send(JSON.stringify({"method": "login", "user_login": user, "password": pass}));
    return false;
}
