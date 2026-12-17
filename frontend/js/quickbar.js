// ── Bandeau : changer de challenge / recharger / importer un fichier ────
// Dans un fichier à part (chargé après app.js, dont il réutilise state, API,
// setActiveChallenge, refreshChallenge, showToast...) pour ne pas entrer en
// conflit avec le travail en cours sur app.js.
//
// Avant : changer de challenge = 3 écrans plein écran (CTF -> catégorie ->
// challenge), et aucun moyen d'ajouter un fichier à un challenge existant
// (seulement à la création). Maintenant :
//   - « Changer ▾ » (ou Alt+C) : liste de tous les challenges, récents
//     d'abord, avec recherche -- un clic suffit ;
//   - « + Fichier » : depuis l'ordinateur ou les Téléchargements récents,
//     ou glisser-déposer n'importe où sur la page ; le fichier arrive dans
//     files/, l'analyse de base tourne, et il est sélectionné tout de suite
//     dans l'onglet ouvert ;
//   - « ↻ » : relit le challenge sur le disque (fichiers ajoutés depuis le
//     terminal, scans...) sans recharger la page.
(() => {
  const qs = { items: [], filtered: [], sel: 0 };
  const FILE_SELECTS = ["#stego-file", "#forensics-file", "#rev-file", "#osint-file"];

  const pop = (id) => $(id);
  function closePops(except) {
    for (const id of ["#quick-switch", "#import-pop"]) if (id !== except) pop(id).hidden = true;
  }
  function onboardingOpen() { return document.body.classList.contains("onboarding-active"); }

  // ── Sélecteur rapide ────────────────────────────────────────────────
  async function openSwitcher() {
    closePops("#quick-switch");
    pop("#quick-switch").hidden = false;
    $("#qs-search").value = "";
    $("#qs-search").focus();
    $("#qs-list").innerHTML = `<li class="qs-empty">Chargement…</li>`;
    try { qs.items = await API.get("/api/ctfs/_index"); } catch (e) { qs.items = []; }
    renderSwitcher();
  }
  function isCurrent(it) { return it.ctf === state.ctf && it.cat === state.cat && it.chall === state.chall; }
  function renderSwitcher() {
    const terms = $("#qs-search").value.toLowerCase().split(/\s+/).filter(Boolean);
    qs.filtered = qs.items.filter(it => {
      const hay = `${it.chall} ${it.ctf} ${it.cat}`.toLowerCase();
      return terms.every(t => hay.includes(t));
    });
    // le challenge actif n'est pas proposé en premier : on veut en CHANGER
    const curIdx = qs.filtered.findIndex(isCurrent);
    qs.sel = (curIdx === 0 && qs.filtered.length > 1 && !terms.length) ? 1 : 0;
    const el = $("#qs-list");
    if (!qs.filtered.length) {
      el.innerHTML = `<li class="qs-empty">${qs.items.length ? "Aucun challenge ne correspond." : "Aucun challenge pour l'instant : crée le premier."}</li>`;
      return;
    }
    el.innerHTML = qs.filtered.map((it, i) => `
      <li data-i="${i}" class="${i === qs.sel ? "is-sel" : ""}${isCurrent(it) ? " is-current" : ""}">
        <span class="qs-name">${it.solved ? `<span class="qs-solved" title="flag : ${escapeHtml(it.flag || "")}">✓</span> ` : ""}${escapeHtml(it.chall)}</span>
        <span class="qs-meta">${escapeHtml(it.ctf)} / ${escapeHtml(it.cat)} · ${fmtTime(it.mtime)}</span>
      </li>`).join("");
    el.querySelectorAll("li[data-i]").forEach(li => li.addEventListener("click", () => pick(+li.dataset.i)));
  }
  function moveSel(delta) {
    if (!qs.filtered.length) return;
    qs.sel = (qs.sel + delta + qs.filtered.length) % qs.filtered.length;
    $$("#qs-list li[data-i]").forEach(li => li.classList.toggle("is-sel", +li.dataset.i === qs.sel));
    $(`#qs-list li[data-i="${qs.sel}"]`)?.scrollIntoView({ block: "nearest" });
  }
  async function pick(i) {
    const it = qs.filtered[i];
    if (!it) return;
    closePops();
    if (isCurrent(it)) return;
    await setActiveChallenge(it.ctf, it.cat, it.chall);
    switchTab(TAB_BY_CATEGORY[(it.cat || "").toLowerCase()] || "dashboard");
    toastChallenge("Challenge ouvert :");
  }
  $("#qs-search").addEventListener("input", renderSwitcher);
  $("#qs-search").addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); moveSel(1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); moveSel(-1); }
    else if (e.key === "Enter") { e.preventDefault(); pick(qs.sel); }
  });
  $("#btn-change-chall").addEventListener("click", (e) => {
    e.stopPropagation();
    if (!pop("#quick-switch").hidden) { closePops(); return; }
    openSwitcher();
  });
  $("#qs-new").addEventListener("click", () => { closePops(); startOnboarding(); $("#ob-btn-new").click(); });
  $("#qs-start").addEventListener("click", () => { closePops(); startOnboarding(); });

  // ── Recharger le challenge depuis le disque ─────────────────────────
  $("#btn-reload-chall").addEventListener("click", async () => {
    if (!requireChallenge()) return;
    const before = new Set((state.detail?.files || []).map(f => f.path));
    await refreshChallenge();
    const fresh = (state.detail?.files || []).filter(f => !before.has(f.path)).map(f => f.path);
    showToast(fresh.length ? `Rechargé : ${fresh.length} nouveau(x) fichier(s)<br><span class="muted">${fresh.map(escapeHtml).join(", ")}</span>`
                           : "Challenge rechargé depuis le disque", 3000, "ok");
  });

  // ── Importer un fichier dans le challenge actif ─────────────────────
  async function openImport() {
    if (!requireChallenge()) return;
    closePops("#import-pop");
    pop("#import-pop").hidden = false;
    $("#ip-chall").textContent = state.chall;
    await loadDownloads();
  }
  async function loadDownloads() {
    const el = $("#ip-downloads");
    el.innerHTML = `<li class="qs-empty">Chargement…</li>`;
    let d;
    try { d = await API.get("/api/ctfs/downloads/recent?limit=15"); } catch (e) { el.innerHTML = `<li class="qs-empty">Téléchargements illisibles.</li>`; return; }
    $("#ip-downloads-label").textContent = `Récents dans ${d.dir}`;
    if (!d.files.length) { el.innerHTML = `<li class="qs-empty">(aucun fichier)</li>`; return; }
    el.innerHTML = d.files.map((f, i) => `
      <li data-i="${i}" title="Ajouter ce fichier au challenge">
        <span class="qs-name">${escapeHtml(f.name)}</span>
        <span class="qs-meta">${fmtSize(f.size)} · ${fmtTime(f.mtime)}</span>
      </li>`).join("");
    el.querySelectorAll("li[data-i]").forEach(li => li.addEventListener("click", async () => {
      const f = d.files[+li.dataset.i];
      closePops();
      await importFromDownloads([f.name]);
    }));
  }
  function challPath() { return `/api/ctfs/${enc(state.ctf)}/${enc(state.cat)}/${enc(state.chall)}`; }
  async function importLocalFiles(files) {
    if (!requireChallenge() || !files.length) return;
    const fd = new FormData();
    for (const f of files) fd.append("files", f);
    showToast(`Import de ${files.length} fichier(s) + analyse…`, 2500);
    const r = await API.postForm(challPath(), fd);
    await afterImport(r.added || [...files].map(f => f.name));
  }
  async function importFromDownloads(names) {
    if (!requireChallenge()) return;
    showToast(`Import + analyse…`, 2500);
    const r = await API.post(`${challPath()}/import-from-downloads`, { filenames: names });
    await afterImport(r.added || names);
  }
  // Recharge le challenge et sélectionne le nouveau fichier partout ; dans
  // l'onglet ouvert, le sélecteur reçoit aussi « change » pour que l'aperçu
  // suive, comme si on l'avait choisi à la main.
  async function afterImport(added) {
    await refreshChallenge();
    const paths = (state.detail?.files || []).map(f => f.path);
    const target = added.map(a => paths.find(p => p === a) || paths.find(p => p.endsWith("/" + a))).find(Boolean);
    if (target) {
      const activeView = $(".view.active");
      for (const sel of FILE_SELECTS) {
        const el = $(sel);
        if (!el || ![...el.options].some(o => o.value === target)) continue;
        el.value = target;
        if (activeView && activeView.contains(el)) el.dispatchEvent(new Event("change", { bubbles: true }));
      }
    }
    showToast(`Ajouté à <b>${escapeHtml(state.chall)}</b> : ${added.map(escapeHtml).join(", ")}${target ? "<br><span class=\"muted\">sélectionné dans l'onglet ouvert</span>" : ""}`, 4000, "ok");
  }
  $("#btn-import-file").addEventListener("click", (e) => {
    e.stopPropagation();
    if (!pop("#import-pop").hidden) { closePops(); return; }
    openImport();
  });
  $("#ip-pick").addEventListener("click", () => $("#ip-file-input").click());
  $("#ip-file-input").addEventListener("change", async (e) => {
    const files = [...e.target.files];
    e.target.value = "";
    closePops();
    await importLocalFiles(files);
  });
  $("#ip-refresh").addEventListener("click", loadDownloads);

  // ── Glisser-déposer n'importe où ────────────────────────────────────
  let dragDepth = 0;
  const hasFiles = (e) => e.dataTransfer && [...e.dataTransfer.types].includes("Files");
  // Une zone de dépôt native (input type=file) garde son comportement.
  const nativeTarget = (e) => e.target && e.target.closest && e.target.closest("input[type=file]");
  window.addEventListener("dragenter", (e) => {
    if (!hasFiles(e) || onboardingOpen() || nativeTarget(e)) return;
    dragDepth++;
    if (state.chall) { $("#drop-chall").textContent = state.chall; $("#drop-overlay").hidden = false; }
  });
  window.addEventListener("dragleave", () => {
    if (dragDepth > 0 && --dragDepth === 0) $("#drop-overlay").hidden = true;
  });
  window.addEventListener("dragover", (e) => {
    if (hasFiles(e) && !onboardingOpen() && !nativeTarget(e)) e.preventDefault();
  });
  window.addEventListener("drop", async (e) => {
    dragDepth = 0;
    $("#drop-overlay").hidden = true;
    if (!hasFiles(e) || onboardingOpen() || nativeTarget(e)) return;
    e.preventDefault();
    await importLocalFiles([...e.dataTransfer.files]);
  });

  // ── Clavier / clic à l'extérieur ────────────────────────────────────
  window.addEventListener("keydown", (e) => {
    // Alt+C (« Changer ») : Ctrl+K est déjà pris par la recherche d'outils
    if (e.altKey && !e.ctrlKey && !e.metaKey && e.code === "KeyC" && !onboardingOpen()) {
      e.preventDefault();
      if (pop("#quick-switch").hidden) openSwitcher(); else closePops();
    } else if (e.key === "Escape") {
      closePops();
    }
  });
  document.addEventListener("click", (e) => {
    if (e.target.closest(".qs-pop")) return;
    closePops();
  });
})();
