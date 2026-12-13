// Home search: loads search.json once and lists matching sites with their signal badges.
(() => {
  const q = document.getElementById("q"), list = document.getElementById("results"), count = document.getElementById("count");
  if (!q) return;
  let data = null, gen = 0;
  const hint = count.firstChild.textContent, fill = (k, n) => count.dataset[k].replace("{n}", n);  // copy from text.yml
  const load = () => data || (data = fetch("/search.json").then((r) => r.json()));
  const el = (tag, attrs, text) => {
    const e = document.createElement(tag);
    Object.assign(e, attrs);
    if (text) e.textContent = text;
    return e;
  };
  const render = async () => {
    const terms = q.value.trim().toLowerCase().split(/\s+/).filter(Boolean), mine = ++gen;
    if (!terms.length) { list.replaceChildren(); count.hidden = false; count.firstChild.textContent = hint; return; }
    const { s, r } = await load();
    if (mine !== gen) return;  // a newer keystroke owns the list
    list.replaceChildren();
    const hits = r.filter(([h, n]) => { const t = (h + " " + n).toLowerCase(); return terms.every((w) => t.includes(w)); });
    count.firstChild.textContent = fill(hits.length > 50 ? "many" : "some", hits.length);
    for (const [h, n, b] of hits.slice(0, 50)) {
      const li = el("li"), head = el("div"), sigs = el("div", { className: "sigs" });
      head.append(el("a", { href: `/h/${h}/` }, h));
      if (n) head.append(" ", el("small", {}, n));
      if (b === null) sigs.append(el("span", { className: "sig na" }, list.dataset.unscanned));
      for (const x of b || []) {
        const [i, dyn] = Array.isArray(x) ? x : [x, null];
        const [href, good, why, text] = s[i];
        if (!Array.isArray(dyn)) { sigs.append(el("a", { href, className: `sig ${good ? "good" : "bad"}`, title: why }, dyn || text)); continue; }
        const a = el("a", { href, className: "sig good tiered" });  // [[level, text, title]] segments
        for (const [lv, t, ti] of dyn) a.append(el("span", { className: `t${lv}`, title: ti }, t));
        sigs.append(a);
      }
      li.append(head, sigs);
      list.append(li);
    }
  };
  q.addEventListener("focus", load, { once: true });
  q.addEventListener("input", render);
  if (q.value) render();
})();
