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
    const res = await fetch(url, opts);
    const text = await res.text();
    let data;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    if (!res.ok) {
      const detail = (data && data.detail) ? data.detail : res.statusText;
      throw new Error(`${res.status} ${detail}`);
    }
    return data;
  }

  return {
    get: (path, params) => req("GET", path, { params }),
    post: (path, json, params) => req("POST", path, { json, params }),
    put: (path, json) => req("PUT", path, { json }),
    postForm: (path, formData, params) => req("POST", path, { formData, params }),
  };
})();
