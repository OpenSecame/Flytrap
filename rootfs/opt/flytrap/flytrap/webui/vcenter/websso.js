/* SSO logon: the credentials go to the IdP as a Basic token, posted back to this same SAML URL. */
function onLoad() {
    var u = document.getElementById("username");
    if (u) { u.focus(); }
}
function setError(text) {
    var r = document.getElementById("response");
    r.textContent = text;
    r.style.display = text ? "block" : "none";
}
function busy(on) {
    document.getElementById("submit").disabled = on;
    document.getElementById("progressBar").style.display = on ? "block" : "none";
}
function b64(s) {
    return window.btoa(unescape(encodeURIComponent(s)));
}
function submitentry() {
    var user = document.getElementById("username").value;
    var pass = document.getElementById("password").value;
    if (!user || !pass) { setError("User name and password are required."); return false; }
    setError("");
    busy(true);
    var token = "Basic " + b64(user + ":" + pass);
    var xhr = new XMLHttpRequest();
    xhr.open("POST", window.location.pathname + window.location.search, true);
    xhr.setRequestHeader("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
    xhr.setRequestHeader("CastleAuthorization", token);
    xhr.onreadystatechange = function () {
        if (xhr.readyState !== 4) { return; }
        busy(false);
        document.getElementById("password").value = "";
        if (xhr.status === 200 && xhr.responseText.indexOf("SAMLResponse") >= 0) {
            document.open(); document.write(xhr.responseText); document.close();
        } else if (xhr.status === 401 || xhr.status === 200) {
            setError("Invalid credentials");
        } else {
            setError("Unable to connect to the identity provider. Contact your system administrator.");
        }
    };
    xhr.send("CastleAuthorization=" + encodeURIComponent(token));
    return false;
}
