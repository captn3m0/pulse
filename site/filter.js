document.addEventListener("input", (e) => {
  const id = e.target.dataset.filter;
  if (!id) return;
  const q = e.target.value.trim().toLowerCase();
  for (const tr of document.querySelectorAll(`#${id} tbody tr`)) {
    tr.hidden = q !== "" && !tr.textContent.toLowerCase().includes(q);
  }
});
