function mcInit() {
    var u = document.getElementById("j_username"), p = document.getElementById("j_password");
    try {
        var saved = window.localStorage && localStorage.getItem("mc.rememberedLogin");
        if (saved) { u.value = saved; document.getElementById("rememberMe").checked = true; }
    } catch (e) { }
    (u.value ? p : u).focus();
    document.getElementById("loginForm").onsubmit = function () {
        if (!u.value || !p.value) {
            var e = document.getElementById("mc-error");
            e.textContent = "Please enter your login ID and password.";
            e.style.display = "block";
            return false;
        }
        try {
            if (document.getElementById("rememberMe").checked) { localStorage.setItem("mc.rememberedLogin", u.value); }
            else { localStorage.removeItem("mc.rememberedLogin"); }
        } catch (e) { }
        document.getElementById("loginButton").disabled = true;
        return true;
    };
}
