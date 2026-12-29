"use strict";
(() => {
  const t = localStorage.getItem("wgm.theme");
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
})();
