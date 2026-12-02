var CTXS = window.CTXS || {};
CTXS.ErrorCodes = { "4001": "Incorrect credentials. Try again.", "4002": "You do not have permission to log on.",
    "4003": "Cannot connect to server. Try connecting again in a few minutes.", "4007": "Password expired.",
    "4009": "Your account is locked. Contact your help desk." };
CTXS.getCookie = function (n) {
    var m = document.cookie.match(new RegExp("(?:^|;\\s*)" + n + "=([^;]*)"));
    return m ? decodeURIComponent(m[1]) : null;
};
CTXS.showError = function (code) {
    var a = document.getElementById("feedbackArea");
    document.getElementById("feedbackMessage").textContent = CTXS.ErrorCodes[code] || CTXS.ErrorCodes["4001"];
    a.style.display = "block";
};
