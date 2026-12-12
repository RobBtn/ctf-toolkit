// Thèmes façon Monkeytype : beaucoup de palettes, aperçu au survol,
// application instantanée, mémorisées en localStorage. Chaque thème est décrit
// par quelques couleurs clés ; le reste des tokens est dérivé ici.
(() => {
  "use strict";

  // — petites fonctions couleur (hex) —
  const hex = h => { h = h.replace("#", ""); if (h.length === 3) h = h.split("").map(c => c + c).join(""); return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)]; };
  const toHex = rgb => "#" + rgb.map(v => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, "0")).join("");
  const mix = (a, b, t) => { const A = hex(a), B = hex(b); return toHex([0, 1, 2].map(i => A[i] + (B[i] - A[i]) * t)); };
  const lighten = (c, t) => mix(c, "#ffffff", t);
  const darken = (c, t) => mix(c, "#000000", t);
  // luminance relative, pour choisir un texte lisible posé sur une couleur
  const lum = c => { const v = hex(c).map(x => { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); }); return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };

  // spec compacte -> jeu complet de tokens
  function build(s) {
    const ok = s.ok || "#4fd18b", warn = s.warn || "#f2c14e", danger = s.danger || "#ff6b6b";
    return {
      "--bg": s.bg,
      "--ink": darken(s.bg, 0.5),
      "--bg-card": s.surface,
      "--bg-elev": mix(s.surface, s.text, 0.05),
      "--bg-input": mix(s.surface, s.text, 0.08),
      "--bg-input-hover": mix(s.surface, s.text, 0.13),
      "--bg-code": darken(s.bg, 0.35),
      "--border": s.border,
      "--border-strong": mix(s.border, s.text, 0.28),
      "--text": s.text,
      "--text-2": s.sub,
      "--muted": s.muted,
      "--accent": s.accent,
      "--accent-hover": lighten(s.accent, 0.18),
      "--accent-2": s.accent,
      "--accent-3": s.accent3,
      "--accent-3-text": lighten(s.accent3, 0.22),
      "--accent-shadow": darken(s.accent, 0.5),
      "--on-ink": lum(s.accent) > 0.7 ? "#17150f" : "#ffffff",
      "--ok": ok, "--warn": warn, "--danger": danger,
      "--checker-a": mix(s.surface, s.bg, 0.5),
      "--checker-b": s.bg,
      "--frame-bg": "#fbfaf6",
    };
  }

  // Les palettes. Toutes sombres : les encres de catégorie (néon) et le texte
  // posé sur une encre (--on-ink sombre) restent lisibles partout.
  const SPECS = {
    graphite:  { name: "Graphite",     bg: "#1c1c1e", surface: "#2c2c2e", border: "#3a3a3c", text: "#f5f5f7", sub: "#aeaeb2", muted: "#8e8e93", accent: "#0a84ff", accent3: "#64d2ff" },
    slate:     { name: "Ardoise",      bg: "#161a20", surface: "#1e242c", border: "#2c343f", text: "#e8edf4", sub: "#aab6c6", muted: "#78869a", accent: "#3b82f6", accent3: "#22d3ee" },
    carbon:    { name: "Carbone",      bg: "#0d0d0f", surface: "#161618", border: "#282a2d", text: "#ececee", sub: "#a8a8ad", muted: "#79797f", accent: "#0a84ff", accent3: "#5e9eff" },
    cobalt:    { name: "Cobalt",       bg: "#0e1626", surface: "#152037", border: "#243450", text: "#e7edf7", sub: "#afbdd4", muted: "#7988a3", accent: "#2f6fed", accent3: "#4cc2e0" },
    nord:      { name: "Nord",         bg: "#2e3440", surface: "#3b4252", border: "#4c566a", text: "#eceff4", sub: "#d8dee9", muted: "#9aa5b8", accent: "#88c0d0", accent3: "#81a1c1" },
    forest:    { name: "Forêt",        bg: "#141a16", surface: "#1c241f", border: "#2b352e", text: "#e6efe8", sub: "#b6c8bb", muted: "#82978a", accent: "#30d158", accent3: "#9fe0a8" },
    plum:      { name: "Prune",        bg: "#1a1620", surface: "#241d2c", border: "#352b40", text: "#efe9f5", sub: "#c7bcd4", muted: "#938aa0", accent: "#a78bfa", accent3: "#c4b5fd" },
    espresso:  { name: "Espresso",     bg: "#1c1a18", surface: "#272421", border: "#38332e", text: "#f2ece3", sub: "#c4bab0", muted: "#948a7f", accent: "#e0893b", accent3: "#c7a17a" },
    ocean:     { name: "Océan",        bg: "#0d1b24", surface: "#122530", border: "#1f3a49", text: "#ddeaf0", sub: "#aec9d6", muted: "#7a97a5", accent: "#2db7c4", accent3: "#6fd3e0" },
  };

  const THEMES = {};
  for (const k in SPECS) THEMES[k] = { name: SPECS[k].name, tokens: build(SPECS[k]), accent: SPECS[k].accent, accent3: SPECS[k].accent3, bg: SPECS[k].bg };

  const KEY = "ctftk-theme";
  const DEFAULT = "graphite";
  const root = document.documentElement;
  let current = DEFAULT;

  function apply(name) {
    const t = THEMES[name]; if (!t) return;
    for (const prop in t.tokens) root.style.setProperty(prop, t.tokens[prop]);
    root.dataset.theme = name;
  }
  function setCurrent(name) {
    if (!THEMES[name]) name = DEFAULT;
    current = name;
    apply(name);
    try { localStorage.setItem(KEY, name); } catch (e) { /* navigation privée */ }
    const label = document.getElementById("theme-open-name");
    if (label) label.textContent = THEMES[name].name;
    markActive();
  }

  // — modale —
  const modal = document.getElementById("theme-modal");
  const grid = document.getElementById("theme-grid");
  const search = document.getElementById("theme-search");

  // — au chargement —
  let saved = DEFAULT;
  try { saved = localStorage.getItem(KEY) || DEFAULT; } catch (e) { /* */ }
  setCurrent(saved);

  function buildGrid() {
    if (!grid) return;
    grid.innerHTML = Object.keys(THEMES).map(k => {
      const t = THEMES[k];
      return `<button type="button" class="theme-card" data-theme-name="${k}" style="--tc-bg:${t.bg};--tc-a:${t.accent};--tc-a3:${t.accent3}">
        <span class="theme-card-preview"><i class="tc-bg"></i><i class="tc-a"></i><i class="tc-a3"></i></span>
        <span class="theme-card-name">${t.name}</span>
      </button>`;
    }).join("");
    markActive();
  }
  function markActive() {
    if (!grid) return;
    grid.querySelectorAll(".theme-card").forEach(c => c.classList.toggle("is-active", c.dataset.themeName === current));
  }
  function openModal() {
    if (!modal) return;
    buildGrid();
    modal.hidden = false;
    requestAnimationFrame(() => modal.classList.add("open"));
    if (search) { search.value = ""; filter(""); setTimeout(() => search.focus(), 30); }
  }
  function closeModal() {
    if (!modal) return;
    modal.classList.remove("open");
    apply(current); // annule tout aperçu non validé
    setTimeout(() => { modal.hidden = true; }, 180);
  }
  function filter(q) {
    q = q.trim().toLowerCase();
    grid.querySelectorAll(".theme-card").forEach(c => {
      const hit = THEMES[c.dataset.themeName].name.toLowerCase().includes(q) || c.dataset.themeName.includes(q);
      c.style.display = hit ? "" : "none";
    });
  }

  document.getElementById("theme-open")?.addEventListener("click", openModal);
  document.getElementById("theme-close")?.addEventListener("click", closeModal);
  modal?.addEventListener("click", e => { if (e.target === modal) closeModal(); });
  document.addEventListener("keydown", e => { if (e.key === "Escape" && modal && !modal.hidden) closeModal(); });
  search?.addEventListener("input", () => filter(search.value));

  // survol = aperçu, sortie = retour au thème courant, clic = valider
  grid?.addEventListener("pointerover", e => { const c = e.target.closest(".theme-card"); if (c) apply(c.dataset.themeName); });
  grid?.addEventListener("pointerleave", () => apply(current));
  grid?.addEventListener("click", e => { const c = e.target.closest(".theme-card"); if (!c) return; setCurrent(c.dataset.themeName); closeModal(); });
})();
