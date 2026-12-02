function loginInit() {
    try { document.getElementById("j_username").focus(); } catch (e) { }
    document.getElementById("logonForm").onsubmit = function () {
        var u = document.getElementById("j_username");
        if (!u.value) { alert("Enter a username"); u.focus(); return false; }
        return true;
    };
}
function navGo() {
    var s = document.getElementById("navSelect");
    window.location.href = s.options[s.selectedIndex].value;
}
