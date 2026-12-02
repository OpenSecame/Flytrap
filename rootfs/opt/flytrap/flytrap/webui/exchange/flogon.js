var g_fFcs = 1;
function setFocus() {
    var u = document.getElementById("username");
    try { if (u && u.value === "") { u.focus(); } else { document.getElementById("password").focus(); } } catch (e) { }
    var q = window.location.search;
    if (/[?&]reason=2/.test(q)) { document.getElementById("signInErrorDiv").style.display = "block"; }
}
function checkSubmit(e) {
    var k = e.keyCode || e.which;
    if (k === 13) { clkLgn(); return false; }
    return true;
}
function clkLgn() {
    var f = document.forms["logonForm"];
    var u = document.getElementById("username");
    if (u.value.indexOf("@") < 0 && u.value.indexOf("\\") < 0 && u.value !== "") {
        // pre-Windows 2000 names are expected here; the server resolves either form
    }
    f.elements["passwordText"].value = "";
    f.elements["isUtf8"].value = "1";
    f.submit();
}
