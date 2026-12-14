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
  // ratio de contraste WCAG entre deux couleurs
  const contrast = (a, b) => { const L1 = lum(a), L2 = lum(b); return (Math.max(L1, L2) + 0.05) / (Math.min(L1, L2) + 0.05); };
  // la plus lisible (noir ou blanc) posée sur une couleur
  const bestOn = c => (contrast("#ffffff", c) >= contrast("#17150f", c) ? "#ffffff" : "#17150f");
  // garantit qu'un texte `fg` atteigne `ratio` de contraste sur `bg` : on le
  // pousse vers le blanc (fond sombre) ou le noir (fond clair) juste ce qu'il
  // faut, sans virer sa teinte plus que nécessaire. Corrige les thèmes où le
  // texte est trop proche du fond (ex: tout dans la même teinte, illisible).
  function ensureReadable(fg, bg, ratio) {
    if (contrast(fg, bg) >= ratio) return fg;
    const target = lum(bg) < 0.4 ? "#ffffff" : "#0a0a0a";
    let out = fg;
    for (let t = 0.08; t <= 1.001; t += 0.08) {
      out = mix(fg, target, t);
      if (contrast(out, bg) >= ratio) return out;
    }
    return target;
  }

  // spec compacte -> jeu complet de tokens
  function build(s) {
    const ok = s.ok || "#4fd18b", warn = s.warn || "#f2c14e", danger = s.danger || "#ff6b6b";
    // Contraste garanti : le texte principal doit ressortir fort du fond des
    // cartes ET du fond général ; les textes secondaires restent lisibles.
    const bgRef = s.surface, bg2 = s.bg;
    const text = ensureReadable(ensureReadable(s.text, bgRef, 8), bg2, 7);
    const sub = ensureReadable(s.sub, bgRef, 4.5);
    const muted = ensureReadable(s.muted, bgRef, 3.1);
    // le bleu/accent « info » sert de couleur de titre et de lien : lisible
    const a3text = ensureReadable(lighten(s.accent3, 0.22), bgRef, 4.5);
    return {
      "--bg": s.bg,
      "--ink": darken(s.bg, 0.5),
      "--bg-card": s.surface,
      "--bg-elev": mix(s.surface, text, 0.05),
      "--bg-input": mix(s.surface, text, 0.08),
      "--bg-input-hover": mix(s.surface, text, 0.13),
      "--bg-code": darken(s.bg, 0.35),
      "--border": s.border,
      "--border-strong": mix(s.border, text, 0.28),
      "--text": text,
      "--text-2": sub,
      "--muted": muted,
      "--accent": s.accent,
      "--accent-hover": lighten(s.accent, 0.18),
      "--accent-2": s.accent,
      "--accent-3": s.accent3,
      "--accent-3-text": a3text,
      "--accent-shadow": darken(s.accent, 0.5),
      "--on-ink": bestOn(s.accent),
      "--ok": ok, "--warn": warn, "--danger": danger,
      "--checker-a": mix(s.surface, s.bg, 0.5),
      "--checker-b": s.bg,
      "--frame-bg": "#fbfaf6",
    };
  }

  // Les palettes. Toutes sombres : les encres de catégorie (néon) et le texte
  // posé sur une encre (--on-ink sombre) restent lisibles partout.
  const SPECS = {
    // — thèmes marquants, un peu hors norme (en tête) —
    oled:      { name: "Full Black (OLED)", bg: "#000000", surface: "#070707", border: "#1e1e1e", text: "#ffffff", sub: "#c4c4c4", muted: "#7c7c7c", accent: "#00e5ff", accent3: "#b388ff" },
    oledlime:  { name: "Full Black · Lime", bg: "#000000", surface: "#070707", border: "#1d1d1d", text: "#ffffff", sub: "#c4c4c4", muted: "#7c7c7c", accent: "#b6ff00", accent3: "#00f5a0", ok: "#b6ff00", warn: "#ffd400", danger: "#ff4d4d" },
    neon:      { name: "Néon",         bg: "#06000c", surface: "#0e0318", border: "#2c0f44", text: "#faf0ff", sub: "#dcc0f0", muted: "#9a72bb", accent: "#f500ff", accent3: "#00f0ff", ok: "#39ff14", warn: "#ffe500", danger: "#ff2a6d" },
    inferno:   { name: "Inferno",      bg: "#0a0300", surface: "#170800", border: "#3c1600", text: "#ffe9d8", sub: "#eab48c", muted: "#a56b44", accent: "#ff4d00", accent3: "#ffb000", ok: "#c8e05a", warn: "#ffb000", danger: "#ff2a2a" },
    graphite:  { name: "Graphite",     bg: "#1c1c1e", surface: "#2c2c2e", border: "#3a3a3c", text: "#f5f5f7", sub: "#aeaeb2", muted: "#8e8e93", accent: "#0a84ff", accent3: "#64d2ff" },
    slate:     { name: "Ardoise",      bg: "#161a20", surface: "#1e242c", border: "#2c343f", text: "#e8edf4", sub: "#aab6c6", muted: "#78869a", accent: "#3b82f6", accent3: "#22d3ee" },
    carbon:    { name: "Carbone",      bg: "#0d0d0f", surface: "#161618", border: "#282a2d", text: "#ececee", sub: "#a8a8ad", muted: "#79797f", accent: "#0a84ff", accent3: "#5e9eff" },
    cobalt:    { name: "Cobalt",       bg: "#0e1626", surface: "#152037", border: "#243450", text: "#e7edf7", sub: "#afbdd4", muted: "#7988a3", accent: "#2f6fed", accent3: "#4cc2e0" },
    nord:      { name: "Nord",         bg: "#2e3440", surface: "#3b4252", border: "#4c566a", text: "#eceff4", sub: "#d8dee9", muted: "#9aa5b8", accent: "#88c0d0", accent3: "#81a1c1" },
    forest:    { name: "Forêt",        bg: "#141a16", surface: "#1c241f", border: "#2b352e", text: "#e6efe8", sub: "#b6c8bb", muted: "#82978a", accent: "#30d158", accent3: "#9fe0a8" },
    plum:      { name: "Prune",        bg: "#1a1620", surface: "#241d2c", border: "#352b40", text: "#efe9f5", sub: "#c7bcd4", muted: "#938aa0", accent: "#a78bfa", accent3: "#c4b5fd" },
    espresso:  { name: "Espresso",     bg: "#1c1a18", surface: "#272421", border: "#38332e", text: "#f2ece3", sub: "#c4bab0", muted: "#948a7f", accent: "#e0893b", accent3: "#c7a17a" },
    ocean:     { name: "Océan",        bg: "#0d1b24", surface: "#122530", border: "#1f3a49", text: "#ddeaf0", sub: "#aec9d6", muted: "#7a97a5", accent: "#2db7c4", accent3: "#6fd3e0" },
    // — palettes d'éditeurs connues —
    dracula:   { name: "Dracula",      bg: "#21222c", surface: "#282a36", border: "#44475a", text: "#f8f8f2", sub: "#c9cbd8", muted: "#8a8fb0", accent: "#bd93f9", accent3: "#8be9fd", ok: "#50fa7b", warn: "#f1fa8c", danger: "#ff5555" },
    gruvbox:   { name: "Gruvbox",      bg: "#1d2021", surface: "#282828", border: "#3c3836", text: "#ebdbb2", sub: "#d5c4a1", muted: "#a89984", accent: "#fe8019", accent3: "#83a598", ok: "#b8bb26", warn: "#fabd2f", danger: "#fb4934" },
    solarized: { name: "Solarized",    bg: "#002b36", surface: "#073642", border: "#0f4a57", text: "#eee8d5", sub: "#b9c3c3", muted: "#839496", accent: "#268bd2", accent3: "#2aa198", ok: "#859900", warn: "#b58900", danger: "#dc322f" },
    tokyo:     { name: "Tokyo Night",  bg: "#16161e", surface: "#1a1b26", border: "#292e42", text: "#c0caf5", sub: "#a9b1d6", muted: "#737aa2", accent: "#7aa2f7", accent3: "#7dcfff", ok: "#9ece6a", warn: "#e0af68", danger: "#f7768e" },
    mocha:     { name: "Catppuccin Mocha", bg: "#11111b", surface: "#1e1e2e", border: "#313244", text: "#cdd6f4", sub: "#bac2de", muted: "#7f849c", accent: "#cba6f7", accent3: "#89dceb", ok: "#a6e3a1", warn: "#f9e2af", danger: "#f38ba8" },
    macchiato: { name: "Catppuccin Macchiato", bg: "#181926", surface: "#24273a", border: "#363a4f", text: "#cad3f5", sub: "#b8c0e0", muted: "#8087a2", accent: "#f5a97f", accent3: "#8aadf4", ok: "#a6da95", warn: "#eed49f", danger: "#ed8796" },
    onedark:   { name: "One Dark",     bg: "#21252b", surface: "#282c34", border: "#3e4451", text: "#dcdfe4", sub: "#abb2bf", muted: "#7f848e", accent: "#61afef", accent3: "#56b6c2", ok: "#98c379", warn: "#e5c07b", danger: "#e06c75" },
    monokai:   { name: "Monokai",      bg: "#1e1f1c", surface: "#272822", border: "#3e3d32", text: "#f8f8f2", sub: "#cfcfc2", muted: "#908f84", accent: "#f92672", accent3: "#66d9ef", ok: "#a6e22e", warn: "#e6db74", danger: "#fd5f5f" },
    rosepine:  { name: "Rosé Pine",    bg: "#191724", surface: "#1f1d2e", border: "#26233a", text: "#e0def4", sub: "#c4c1dc", muted: "#908caa", accent: "#ebbcba", accent3: "#9ccfd8", ok: "#31c48d", warn: "#f6c177", danger: "#eb6f92" },
    rosemoon:  { name: "Rosé Pine Moon", bg: "#232136", surface: "#2a273f", border: "#393552", text: "#e0def4", sub: "#c4c1dc", muted: "#908caa", accent: "#c4a7e7", accent3: "#3e8fb0", ok: "#3fc08a", warn: "#f6c177", danger: "#eb6f92" },
    everforest:{ name: "Everforest",   bg: "#232a2e", surface: "#2d353b", border: "#3d484d", text: "#d3c6aa", sub: "#c0b598", muted: "#859289", accent: "#a7c080", accent3: "#83c092", ok: "#a7c080", warn: "#dbbc7f", danger: "#e67e80" },
    kanagawa:  { name: "Kanagawa",     bg: "#16161d", surface: "#1f1f28", border: "#2a2a37", text: "#dcd7ba", sub: "#c8c093", muted: "#727169", accent: "#7e9cd8", accent3: "#7fb4ca", ok: "#98bb6c", warn: "#e6c384", danger: "#e46876" },
    ayu:       { name: "Ayu Dark",     bg: "#0b0e14", surface: "#11151c", border: "#1f2430", text: "#e6e1cf", sub: "#bfbdb6", muted: "#6c7380", accent: "#ffb454", accent3: "#59c2ff", ok: "#aad94c", warn: "#e6b450", danger: "#f07178" },
    material:  { name: "Material",     bg: "#212121", surface: "#2a2a2a", border: "#3a3a3a", text: "#eeffff", sub: "#b0bec5", muted: "#7e8a91", accent: "#80cbc4", accent3: "#82aaff", ok: "#c3e88d", warn: "#ffcb6b", danger: "#f07178" },
    palenight: { name: "Palenight",    bg: "#232635", surface: "#292d3e", border: "#3a3f58", text: "#d6deeb", sub: "#a6accd", muted: "#7a80a4", accent: "#c792ea", accent3: "#89ddff", ok: "#c3e88d", warn: "#ffcb6b", danger: "#ff5370" },
    nightowl:  { name: "Night Owl",    bg: "#010e1a", surface: "#011627", border: "#1d3b53", text: "#d6deeb", sub: "#b2ccd6", muted: "#637777", accent: "#82aaff", accent3: "#7fdbca", ok: "#addb67", warn: "#ecc48d", danger: "#ef5350" },
    github:    { name: "GitHub Dark",  bg: "#0d1117", surface: "#161b22", border: "#30363d", text: "#e6edf3", sub: "#c9d1d9", muted: "#8b949e", accent: "#2f81f7", accent3: "#56d4dd", ok: "#3fb950", warn: "#d29922", danger: "#f85149" },
    horizon:   { name: "Horizon",      bg: "#1c1e26", surface: "#232530", border: "#2e303e", text: "#e0e0e0", sub: "#cbced0", muted: "#6c6f93", accent: "#e95678", accent3: "#25b0bc", ok: "#29d398", warn: "#fab795", danger: "#f43e5c" },
    oxocarbon: { name: "Oxocarbon",    bg: "#161616", surface: "#262626", border: "#393939", text: "#f2f4f8", sub: "#dde1e6", muted: "#8d8d8d", accent: "#ff7eb6", accent3: "#33b1ff", ok: "#42be65", warn: "#ffe97b", danger: "#ee5396" },
    vesper:    { name: "Vesper",       bg: "#101010", surface: "#161616", border: "#282828", text: "#ffffff", sub: "#c8c8c8", muted: "#7e7e7e", accent: "#ffc799", accent3: "#99ffe4", ok: "#99ffe4", warn: "#ffc799", danger: "#ff8080" },
    moonlight: { name: "Moonlight",    bg: "#191a2a", surface: "#212337", border: "#2f334d", text: "#e4f0fb", sub: "#c8d3f5", muted: "#7a88cf", accent: "#82aaff", accent3: "#86e1fc", ok: "#c3e88d", warn: "#ffc777", danger: "#ff757f" },
    cobalt2:   { name: "Cobalt2",      bg: "#15232d", surface: "#193549", border: "#234e6d", text: "#ffffff", sub: "#cde3f2", muted: "#8aa3b8", accent: "#ffc600", accent3: "#9effff", ok: "#3ad900", warn: "#ffc600", danger: "#ff628c" },
    // — ambiances —
    synthwave: { name: "Synthwave",    bg: "#1a1029", surface: "#241b35", border: "#3a2a55", text: "#f5e9ff", sub: "#d2bfe8", muted: "#9580b3", accent: "#ff2a6d", accent3: "#05d9e8", ok: "#72f1b8", warn: "#fede5d", danger: "#fe4450" },
    cyberpunk: { name: "Cyberpunk",    bg: "#0a0a12", surface: "#12121d", border: "#2a2a3d", text: "#f0f0f5", sub: "#c4c4d4", muted: "#7f7f99", accent: "#fcee0a", accent3: "#00f0ff", ok: "#00ff9f", warn: "#fcee0a", danger: "#ff003c" },
    matrix:    { name: "Matrix",       bg: "#000a03", surface: "#03140a", border: "#0d2a16", text: "#c8ffd4", sub: "#7fe39a", muted: "#3f8f55", accent: "#00ff41", accent3: "#39ff88", ok: "#00ff41", warn: "#d4ff3a", danger: "#ff4141" },
    amber:     { name: "Terminal ambre", bg: "#140c02", surface: "#1e1406", border: "#3a2810", text: "#ffd9a0", sub: "#e8b670", muted: "#a07a44", accent: "#ffb000", accent3: "#ffcc66", ok: "#c8e05a", warn: "#ffb000", danger: "#ff6a3d" },
    hacker:    { name: "Hacker",       bg: "#0b0f0b", surface: "#121812", border: "#223022", text: "#d8f5d8", sub: "#a6d6a6", muted: "#6b946b", accent: "#3ddc84", accent3: "#a3ff73", ok: "#3ddc84", warn: "#e3e35a", danger: "#ff5f5f" },
    blood:     { name: "Rouge sang",   bg: "#140909", surface: "#1f0e0e", border: "#3a1a1a", text: "#f8e4e4", sub: "#d6b3b3", muted: "#9a7474", accent: "#e5383b", accent3: "#ff8a80", ok: "#5fd38d", warn: "#ffb84d", danger: "#ff4d4d" },
    sunset:    { name: "Coucher de soleil", bg: "#1b1018", surface: "#261722", border: "#3b2434", text: "#fbe9ef", sub: "#e0bfcb", muted: "#a07f8c", accent: "#ff7b54", accent3: "#ffb26b", ok: "#7bd389", warn: "#ffd56b", danger: "#ff5470" },
    aurora:    { name: "Aurore",       bg: "#0b1320", surface: "#111c2d", border: "#1e2f47", text: "#e3f2ff", sub: "#b4cde3", muted: "#7590ab", accent: "#5eead4", accent3: "#a78bfa", ok: "#4ade80", warn: "#facc15", danger: "#fb7185" },
    midnight:  { name: "Minuit",       bg: "#05070d", surface: "#0c1018", border: "#1a2130", text: "#e1e7f2", sub: "#a6b0c3", muted: "#6b7489", accent: "#6366f1", accent3: "#38bdf8" },
    lavender:  { name: "Lavande",      bg: "#1b1825", surface: "#252133", border: "#3a3450", text: "#f1ecff", sub: "#cfc6e8", muted: "#968cb3", accent: "#b39dfa", accent3: "#f0abfc" },
    sakura:    { name: "Sakura",       bg: "#1e1519", surface: "#2a1d23", border: "#432f38", text: "#fbe8ef", sub: "#e3c1cf", muted: "#a5838f", accent: "#ff8fb1", accent3: "#ffc2d4", ok: "#8ee3a6" },
    mint:      { name: "Menthe",       bg: "#0f1a18", surface: "#152421", border: "#233a35", text: "#e2f7f1", sub: "#b0d8cc", muted: "#76a196", accent: "#34d399", accent3: "#67e8f9" },
    copper:    { name: "Cuivre",       bg: "#1a1411", surface: "#251c17", border: "#3d2e25", text: "#f5e6dc", sub: "#d5bba9", muted: "#9b8170", accent: "#d97745", accent3: "#e8b07a" },
    ice:       { name: "Glace",        bg: "#0e141b", surface: "#151e28", border: "#24323f", text: "#eaf4fb", sub: "#bcd3e4", muted: "#8199ad", accent: "#7dd3fc", accent3: "#c4b5fd" },
    volcano:   { name: "Volcan",       bg: "#160e0b", surface: "#221510", border: "#3b2419", text: "#fbe6d8", sub: "#ddb69c", muted: "#a07a62", accent: "#ff5a1f", accent3: "#ffb020" },
    deepsea:   { name: "Abysses",      bg: "#04121a", surface: "#081c27", border: "#123244", text: "#d7f0fa", sub: "#9fc8d9", muted: "#628c9e", accent: "#00b4d8", accent3: "#48cae4" },
    royal:     { name: "Royal",        bg: "#12101f", surface: "#1b182e", border: "#2d2849", text: "#eeeaff", sub: "#c4bde6", muted: "#8a83ad", accent: "#f2c94c", accent3: "#8b7cf6" },
    toxic:     { name: "Toxique",      bg: "#0d120a", surface: "#151d10", border: "#26351c", text: "#eef8de", sub: "#c4dca6", muted: "#88a16c", accent: "#b6f400", accent3: "#00f5a0" },
    mono:      { name: "Monochrome",   bg: "#111111", surface: "#1a1a1a", border: "#2e2e2e", text: "#f0f0f0", sub: "#bdbdbd", muted: "#858585", accent: "#e0e0e0", accent3: "#9e9e9e" },
    bubblegum: { name: "Chewing-gum",  bg: "#1c1220", surface: "#281a2e", border: "#432c4d", text: "#fde9ff", sub: "#e3c2ea", muted: "#a585ad", accent: "#ff6ad5", accent3: "#8c6dfd" },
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
