// ════════════════════════════════════════════════════════════════════
// Format de flag par CTF (ex. « RM{} », « flag{} ») -- logique pure, sans
// DOM, pour pouvoir la tester avec node. Utilisée par le bouton
// « emballer en flag » d'app.js.
//   wrapFlag("abc", "RM{}")       -> "RM{abc}"
//   wrapFlag("{abc}", "RM{}")     -> "RM{abc}"
//   wrapFlag("RM{abc}", "RM{}")   -> "RM{abc}"   (déjà au format : tel quel)
//   wrapFlag("flag{abc}", "RM{}") -> "RM{abc}"   (autre préfixe : remplacé)
// ════════════════════════════════════════════════════════════════════
(function (root) {
  // « RM », « RM{ », « RM{} », « RM{...} » -> « RM » ; "" si pas de format.
  function flagPrefix(fmt) {
    return String(fmt || "").trim().split("{")[0].trim();
  }
  // Format affichable et stockable : « RM{} » (ou "" si vide).
  function normalizeFlagFormat(fmt) {
    const s = String(fmt || "").trim();
    return s ? flagPrefix(s) + "{}" : "";
  }
  function wrapFlag(text, fmt) {
    let t = String(text == null ? "" : text).trim().replace(/^["'`]+|["'`]+$/g, "").trim();
    if (!t) return "";
    const fmtStr = String(fmt || "").trim();
    if (!fmtStr) return t;                         // pas de format connu : on ne devine pas
    const prefix = flagPrefix(fmtStr);
    const m = t.match(/^([A-Za-z0-9_.\-]{0,32})\{([\s\S]*)\}$/);
    if (m) {
      if (m[1] && m[1].toLowerCase() === prefix.toLowerCase()) return t;  // déjà le bon flag
      return `${prefix}{${m[2]}}`;                 // « {x} » ou autre préfixe
    }
    // morceaux d'accolades orphelins : « RM{abc », « {abc », « abc} »
    if (prefix && t.toLowerCase().startsWith(prefix.toLowerCase() + "{")) t = t.slice(prefix.length + 1);
    t = t.replace(/^\{/, "").replace(/\}$/, "");
    return `${prefix}{${t}}`;
  }
  // Le texte est-il déjà exactement au format du CTF ?
  function isWrappedFlag(text, fmt) {
    const t = String(text || "").trim();
    return !!t && !!String(fmt || "").trim() && wrapFlag(t, fmt) === t;
  }
  const api = { wrapFlag, flagPrefix, normalizeFlagFormat, isWrappedFlag };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else Object.assign(root, api);
})(typeof window !== "undefined" ? window : globalThis);
