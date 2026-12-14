// Apply the saved colour theme before the page paints (loaded in <head>, render-blocking on purpose).
(function () {
  var t = localStorage.getItem("amastan_theme") || "dark";
  document.documentElement.setAttribute("data-theme", t === "light" ? "light" : "dark");
})();
