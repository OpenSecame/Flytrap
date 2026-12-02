/* Landing page string table: elements carry an ID_VC_* key and are filled from the bundle for the
   browser language. Only English ships with this appliance build. */
var VC_STRINGS = {
    "ID_VC_Welcome": " ",
    "ID_VC_Title": "vSphere",
    "ID_VC_GettingStarted": "Getting Started",
    "ID_VC_LaunchClient": "LAUNCH VSPHERE CLIENT"
};
function localize() {
    try {
        var els = document.querySelectorAll("[data-i18n]");
        for (var i = 0; i < els.length; i++) {
            var k = els[i].getAttribute("data-i18n");
            if (VC_STRINGS.hasOwnProperty(k)) { els[i].textContent = VC_STRINGS[k]; }
        }
        document.title = VC_STRINGS["ID_VC_Welcome"];
    } catch (e) { }
}
