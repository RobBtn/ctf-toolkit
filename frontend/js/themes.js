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
      "--on-ink": darken(s.bg, 0.55),
      "--ok": ok, "--warn": warn, "--danger": danger,
      "--checker-a": mix(s.surface, s.bg, 0.5),
      "--checker-b": s.bg,
      "--frame-bg": "#fbfaf6",
    };
  }

  // Les palettes. Toutes sombres : les encres de catégorie (néon) et le texte
  // posé sur une encre (--on-ink sombre) restent lisibles partout.
  const SPECS = {
    graphite:   { name: "Graphite & ambre", bg: "#111214", surface: "#17181b", border: "#2c2f34", text: "#ecebe6", sub: "#c2c0b8", muted: "#8e8d87", accent: "#f0a63a", accent3: "#7fa8c9" },
    cobalt:     { name: "Nuit cobalt",      bg: "#0b0f19", surface: "#101624", border: "#222e48", text: "#e6ebf5", sub: "#b4bed2", muted: "#7e8aa3", accent: "#4f8dff", accent3: "#6fd3c4" },
    phosphore:  { name: "Phosphore",        bg: "#0a0e0b", surface: "#0f1511", border: "#213027", text: "#dbeadc", sub: "#a8c2ad", muted: "#74907a", accent: "#72f29c", accent3: "#e6c66a" },
    dracula:    { name: "Dracula",          bg: "#282a36", surface: "#2f3240", border: "#44475a", text: "#f8f8f2", sub: "#d0d0e0", muted: "#9aa0b5", accent: "#ff79c6", accent3: "#8be9fd" },
    nord:       { name: "Nord",             bg: "#2e3440", surface: "#343b4a", border: "#434c5e", text: "#eceff4", sub: "#d8dee9", muted: "#9aa5b8", accent: "#88c0d0", accent3: "#a3be8c" },
    gruvbox:    { name: "Gruvbox",          bg: "#1d2021", surface: "#282828", border: "#3c3836", text: "#ebdbb2", sub: "#d5c4a1", muted: "#a89984", accent: "#fabd2f", accent3: "#83a598" },
    tokyonight: { name: "Tokyo Night",      bg: "#1a1b26", surface: "#1f2335", border: "#2f344d", text: "#c0caf5", sub: "#a9b1d6", muted: "#737aa2", accent: "#7aa2f7", accent3: "#bb9af7" },
    rosepine:   { name: "Rosé Pine",        bg: "#191724", surface: "#1f1d2e", border: "#2a273f", text: "#e0def4", sub: "#c4c0e0", muted: "#908caa", accent: "#ebbcba", accent3: "#9ccfd8" },
    catppuccin: { name: "Catppuccin Mocha", bg: "#1e1e2e", surface: "#24243a", border: "#313244", text: "#cdd6f4", sub: "#bac2de", muted: "#8f95b3", accent: "#cba6f7", accent3: "#89dceb" },
    solarized:  { name: "Solarized Dark",   bg: "#002b36", surface: "#073642", border: "#0f4b58", text: "#eee8d5", sub: "#93a1a1", muted: "#7a8c8c", accent: "#b58900", accent3: "#2aa198" },
    synthwave:  { name: "Synthwave",        bg: "#1a1033", surface: "#241544", border: "#3a2a63", text: "#f6e9ff", sub: "#d7c3f0", muted: "#9a86c0", accent: "#ff4fd8", accent3: "#36e0ff" },
    matrix:     { name: "Matrix",           bg: "#0a0f0a", surface: "#0f160f", border: "#1d2a1d", text: "#c8f7c8", sub: "#9fe09f", muted: "#6fae6f", accent: "#39ff14", accent3: "#8bf58b" },
    carbon:     { name: "Carbone",          bg: "#0f0f10", surface: "#161617", border: "#2a2a2d", text: "#eaeaea", sub: "#bdbdbd", muted: "#8a8a8a", accent: "#ff6b35", accent3: "#59c3c3" },
    aurora:     { name: "Aurora",           bg: "#0b1020", surface: "#111831", border: "#22304f", text: "#e8eefc", sub: "#bcc8e6", muted: "#8390b0", accent: "#64ffda", accent3: "#7c83ff" },
    ember:      { name: "Braise",           bg: "#1a0f0f", surface: "#241515", border: "#3d2222", text: "#f6e7e3", sub: "#e0c3bc", muted: "#b08a84", accent: "#ff5a3c", accent3: "#ffb84d" },
    mint:       { name: "Menthe",           bg: "#0c1613", surface: "#111f1a", border: "#1f362e", text: "#e2f3ec", sub: "#bcd9cf", muted: "#85a79a", accent: "#2dd4a7", accent3: "#7bdff2" },
    grape:      { name: "Raisin",           bg: "#140f1f", surface: "#1d1630", border: "#2f2449", text: "#efe6ff", sub: "#cdbfea", muted: "#9a89b8", accent: "#b06bff", accent3: "#5ad1ff" },
    sepia:      { name: "Sépia",            bg: "#1b1714", surface: "#241f1a", border: "#3a3128", text: "#f1e7d8", sub: "#d6c7b0", muted: "#a8977e", accent: "#d98e32", accent3: "#8fae7a" },
    oceanic:    { name: "Oceanic",          bg: "#0d1b24", surface: "#122530", border: "#1f3a49", text: "#ddeaf0", sub: "#aec9d6", muted: "#7a97a5", accent: "#39c0c8", accent3: "#f2a65a" },
    blood:      { name: "Sang & cendre",    bg: "#120d0e", surface: "#1b1315", border: "#2f2023", text: "#f3e3e5", sub: "#d4b3b7", muted: "#a07d82", accent: "#ff2d55", accent3: "#ffcf5c" },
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
