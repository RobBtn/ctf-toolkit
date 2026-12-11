const API = (() => {
  const base = "";

  async function req(method, path, { json, params, formData } = {}) {
    let url = base + path;
    if (params) {
      const qs = new URLSearchParams(
        Object.entries(params).filter(([, v]) => v !== undefined && v !== null)
      );
      url += (url.includes("?") ? "&" : "?") + qs.toString();
    }
    const opts = { method, headers: {} };
    if (formData) {
      opts.body = formData;
    } else if (json !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(json);
    }
    // Hook facultatif pour afficher en direct ce qui part sur le réseau --
    // posé par app.js, utilisé par l'onglet Web pour son flux "en cours".
    const callId = ++API._callSeq;
    API._emit({ id: callId, method, path, url, phase: "start" });
    let res, text;
    try {
      res = await fetch(url, opts);
      text = await res.text();
    } catch (e) {
      API._emit({ id: callId, method, path, url, phase: "error", error: e.message });
      throw e;
    }
    let data;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    if (!res.ok) {
      const detail = (data && data.detail) ? data.detail : res.statusText;
      API._emit({ id: callId, method, path, url, phase: "error", error: detail });
      throw new Error(`${res.status} ${detail}`);
    }
    API._emit({ id: callId, method, path, url, phase: "done" });
    return data;
  }

  return {
    _callSeq: 0,
    onActivity: null,
    // Plusieurs abonnés possibles (flux Web en direct + état des boutons) :
    // API.listen(fn) en ajoute un sans écraser onActivity.
    _listeners: [],
    listen(fn) { this._listeners.push(fn); },
    _emit(ev) {
      if (this.onActivity) { try { this.onActivity(ev); } catch (e) { console.error(e); } }
      for (const fn of this._listeners) { try { fn(ev); } catch (e) { console.error(e); } }
    },
    get: (path, params) => req("GET", path, { params }),
    post: (path, json, params) => req("POST", path, { json, params }),
    put: (path, json) => req("PUT", path, { json }),
    postForm: (path, formData, params) => req("POST", path, { formData, params }),
  };
})();
