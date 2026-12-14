// Tests de wrapFlag (frontend/js/flagfmt.js) -- lancer : node scripts/test_flagfmt.js
const { wrapFlag, normalizeFlagFormat, isWrappedFlag } = require(process.argv[2] || require("path").join(__dirname, "..", "frontend", "js", "flagfmt.js"));
const cases = [
  ["abc", "RM{}", "RM{abc}"], ["abc", "RM{...}", "RM{abc}"], ["abc", "RM", "RM{abc}"],
  ["{abc}", "RM{}", "RM{abc}"], ["RM{abc}", "RM{}", "RM{abc}"], ["rm{abc}", "RM{}", "rm{abc}"],
  ["flag{abc}", "RM{}", "RM{abc}"], ["RM{abc", "RM{}", "RM{abc}"], ["abc}", "RM{}", "RM{abc}"],
  ["  'abc'  ", "flag{}", "flag{abc}"], ["abc", "", "abc"], ["", "RM{}", ""],
  ["a{b}c", "RM{}", "RM{a{b}c}"], ["h3ll0_w0rld", "CTF{}", "CTF{h3ll0_w0rld}"],
];
let bad = 0;
for (const [t, f, want] of cases) { const got = wrapFlag(t, f); if (got !== want) { bad++; console.log("FAIL", JSON.stringify([t, f]), got, "!=", want); } }
if (normalizeFlagFormat("RM{...}") !== "RM{}" || normalizeFlagFormat(" ") !== "") { bad++; console.log("FAIL normalize"); }
if (!isWrappedFlag("RM{x}", "RM{}") || isWrappedFlag("x", "RM{}") || isWrappedFlag("RM{x}", "")) { bad++; console.log("FAIL isWrapped"); }
console.log(bad ? `${bad} échec(s)` : `OK (${cases.length + 2} cas)`); process.exit(bad ? 1 : 0);
