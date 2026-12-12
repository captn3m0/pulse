// Theme: auto follows the OS; the button cycles auto, light, dark and remembers the choice
(() => {
  const root = document.documentElement;
  const apply = (t) => (t === "auto" ? root.removeAttribute("data-theme") : root.setAttribute("data-theme", t));
  let theme = localStorage.getItem("theme") || "auto";
  apply(theme);
  document.addEventListener("DOMContentLoaded", () => {
    const btn = document.getElementById("theme");
    if (!btn) return;
    btn.hidden = false;
    btn.textContent = `Theme: ${theme}`;
    btn.addEventListener("click", () => {
      theme = { auto: "light", light: "dark", dark: "auto" }[theme];
      localStorage.setItem("theme", theme);
      apply(theme);
      btn.textContent = `Theme: ${theme}`;
    });
  });
})();
