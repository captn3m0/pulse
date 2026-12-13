document.addEventListener("input", (e) => {
  const id = e.target.dataset.filter;
  if (!id) return;
  const q = e.target.value.trim().toLowerCase();
  for (const tr of document.querySelectorAll(`#${id} > tbody > tr, #${id} > li`)) {
    tr.hidden = q !== "" && !tr.textContent.toLowerCase().includes(q);
  }
});
// Mark the visible tab: the one matching the URL hash, else the first.
const markTab = () => {
  for (const tabs of document.querySelectorAll(".tabs")) {
    const links = [...tabs.querySelectorAll("nav a")];
    const cur = links.find((a) => a.hash === location.hash) || links[0];
    for (const a of links) a.toggleAttribute("aria-current", a === cur);
  }
};
addEventListener("hashchange", markTab);
document.addEventListener("DOMContentLoaded", markTab);
