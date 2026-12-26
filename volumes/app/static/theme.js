// Light/dark theme: follows the system until the button is used. Loaded in <head> to avoid a flash.
(function () {
  var root = document.documentElement;
  var media = window.matchMedia("(prefers-color-scheme: dark)");
  function stored() { try { return localStorage.getItem("theme"); } catch (e) { return null; } }
  function apply() { root.dataset.theme = stored() || (media.matches ? "dark" : "light"); }
  apply();
  media.addEventListener("change", apply);
  document.addEventListener("click", function (e) {
    if (!e.target.closest("[data-theme-toggle]")) return;
    var next = root.dataset.theme === "dark" ? "light" : "dark";
    try { localStorage.setItem("theme", next); } catch (err) { /* private mode: this page only */ }
    root.dataset.theme = next;
  });
})();
