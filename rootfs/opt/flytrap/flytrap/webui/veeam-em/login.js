var Veeam = window.Veeam || {};
Veeam.Login = {
    init: function () {
        var u = document.getElementById("txtUserName"), p = document.getElementById("txtPassword");
        (u.value ? p : u).focus();
        document.getElementById("form1").onsubmit = function () {
            var e = document.getElementById("loginError");
            if (!u.value || !p.value) {
                e.textContent = "Specify user name and password.";
                e.style.display = "block";
                return false;
            }
            document.getElementById("btnLogin").disabled = true;
            return true;
        };
    }
};
