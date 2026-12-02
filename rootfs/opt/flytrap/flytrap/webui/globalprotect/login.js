function setFocus() {
    var u = document.getElementById("user");
    try { if (u.value === "") { u.focus(); } else { document.getElementById("passwd").focus(); } } catch (e) { }
}
function doSubmit() {
    var u = document.getElementById("user");
    if (u.value.replace(/\s+/g, "") === "") { u.focus(); return false; }
    return true;
}
