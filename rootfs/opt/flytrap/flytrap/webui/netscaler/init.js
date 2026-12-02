function ctxsInit() {
    var err = CTXS.getCookie("NSC_VPNERR");
    if (err) {
        CTXS.showError(err);
        document.cookie = "NSC_VPNERR=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT";
    }
    var f = document.getElementById("vpnForm"), u = document.getElementById("login"), p = document.getElementById("passwd");
    try { u.focus(); } catch (e) { }
    f.onsubmit = function () {
        if (!u.value) { u.focus(); return false; }
        if (!p.value) { p.focus(); return false; }
        document.getElementById("Log_On").disabled = true;
        document.getElementById("loading").style.display = "block";
        return true;
    };
}
