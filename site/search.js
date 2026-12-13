// Home search: loads search.json once and lists matching sites with their signal badges.
(() => {
  const q = document.getElementById("q"), list = document.getElementById("results"), count = document.getElementById("count");
  if (!q) return;
  let data = null;
  const load = () => data || (data = fetch("/search.json").then((r) => r.json()));
  const el = (tag, attrs, text) => {
    const e = document.createElement(tag);
    Object.assign(e, attrs);
    if (text) e.textContent = text;
    return e;
  };
  const render = async () => {
    const terms = q.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    list.replaceChildren();
    if (!terms.length) { count.hidden = false; count.firstChild.textContent = "Type to search. Each site shows a few good signals and every problem."; return; }
    const { s, r } = await load();
    const hits = r.filter(([h, n]) => { const t = (h + " " + n).toLowerCase(); return terms.every((w) => t.includes(w)); });
    count.firstChild.textContent = hits.length > 50 ? `${hits.length} sites, showing 50. Keep typing to narrow.` : `${hits.length} sites`;
    for (const [h, n, b] of hits.slice(0, 50)) {
      const li = el("li"), head = el("div"), sigs = el("div", { className: "sigs" });
      head.append(el("a", { href: `/h/${h}/` }, h));
      if (n) head.append(" ", el("small", {}, n));
      if (b === null) sigs.append(el("span", { className: "sig na" }, "Unreachable"));
      for (const x of b || []) {
        const [i, dyn] = Array.isArray(x) ? x : [x, null];
        const [href, good, why, text] = s[i];
        sigs.append(el("a", { href, className: `sig ${good ? "good" : "bad"}`, title: why }, dyn || text));
      }
      li.append(head, sigs);
      list.append(li);
    }
  };
  q.addEventListener("focus", load, { once: true });
  q.addEventListener("input", render);
  if (q.value) render();
})();
