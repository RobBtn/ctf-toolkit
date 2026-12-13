// ── Finitions communes à toute l'appli ──────────────────────────────────
// 1. Un résultat qui arrive après un clic est ramené sous les yeux (s'il
//    tombe hors de l'écran) et s'illumine brièvement : plus besoin de
//    chercher en bas de page si quelque chose s'est passé.
// 2. Les éléments collés en haut (barre, onglets, sélecteur de fichier
//    stégano) se calent sur leur hauteur réelle, même quand la barre passe
//    sur deux lignes.
// 3. Un clic sur une notification la ferme.
(() => {
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  let lastClickAt = 0;
  document.addEventListener("click", (e) => { if (e.target.closest("button, .tile")) lastClickAt = performance.now(); }, true);

  // 1. résultats
  const seen = new WeakMap();
  function isPlaceholder(t) { return !t || /^(…|\.\.\.|en cours…?|⏳.*)$/i.test(t.trim()); }
  function reveal(el) {
    if (!el.isConnected || el.offsetParent === null) return;
    if (performance.now() - lastClickAt > 20000) return;        // pas un résultat d'action : on ne bouge pas
    el.classList.remove("flash"); void el.offsetWidth; el.classList.add("flash");
    const r = el.getBoundingClientRect();
    const topLimit = (parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--sticky-h")) || 120);
    if (r.top > window.innerHeight - 80 || r.bottom < topLimit) {
      el.scrollIntoView({ behavior: "smooth", block: r.height > window.innerHeight * 0.6 ? "start" : "center" });
    }
  }
  const outObs = new MutationObserver((muts) => {
    const targets = new Set();
    for (const m of muts) {
      const el = (m.target.nodeType === 1 ? m.target : m.target.parentElement)?.closest(".output, .gallery, .bits-result, .pwn-preview");
      if (el) targets.add(el);
    }
    for (const el of targets) {
      const txt = el.textContent;
      const prev = seen.get(el);
      seen.set(el, txt);
      if (isPlaceholder(txt) || txt === prev || el.querySelector(".ic-spin")) continue;
      if (el.matches(".gallery") && !el.children.length) continue;
      if (el.closest("#stego-auto-grid, .lab-thumbs, #pwn-terminal")) continue;  // gérés à part
      if (el.matches(".pwn-preview")) continue;                                  // mis à jour en continu
      reveal(el);
    }
  });
  outObs.observe(document.querySelector("main") || document.body, { childList: true, characterData: true, subtree: true });

  // 2. hauteurs des éléments collés
  const root = document.documentElement;
  function measure() {
    const tb = document.querySelector(".topbar"), tabs = document.querySelector(".tabs"), st = document.querySelector(".stego-top");
    const th = tb ? tb.getBoundingClientRect().height : 0;
    const tah = tabs ? tabs.getBoundingClientRect().height : 0;
    root.style.setProperty("--topbar-h", th + "px");
    root.style.setProperty("--tabs-h", tah + "px");
    if (st && st.offsetParent) root.style.setProperty("--stegotop-h", st.getBoundingClientRect().height + "px");
    root.style.setProperty("--sticky-h", (th + tah + 10) + "px");
  }
  const ro = new ResizeObserver(measure);
  $$(".topbar, .tabs, .stego-top").forEach(el => ro.observe(el));
  window.addEventListener("resize", measure);
  measure();

  // 3. notifications : clic = fermer (sauf sur un bouton ou un lien dedans)
  document.getElementById("toast-container")?.addEventListener("click", (e) => {
    const t = e.target.closest(".toast");
    if (!t || e.target.closest("button, a, code")) return;
    t.classList.add("toast-out");
    setTimeout(() => t.remove(), 220);
  });
})();

// Thème : appliqué tôt par un script en tête d'index.html, changé ici.
(() => {
  const sel = document.getElementById("theme-picker");
  if (!sel) return;
  sel.value = document.documentElement.dataset.theme || "graphite";
  sel.addEventListener("change", () => {
    document.documentElement.dataset.theme = sel.value;
    try { localStorage.setItem("ctftk-theme", sel.value); } catch (e) { /* navigation privée */ }
  });
})();
