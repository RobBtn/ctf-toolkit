// ════════════════════════════════════════════════════════════════════
// Fond de l'écran d'accueil : une étoffe de soie en 3D qui ondule sur tout
// l'écran, vue en perspective, éclairée aux couleurs du thème.
// La souris soulève l'étoffe et déplace la lumière ; un clic y lance une
// onde. Aucune dépendance : WebGL 1 brut, un seul shader plein écran.
// Rendu à résolution réduite, en pause dès que l'accueil est caché,
// figé si le système demande moins d'animations.
// Décore aussi les tuiles de l'accueil (icône, flèche, reflet au curseur).
// ════════════════════════════════════════════════════════════════════
(function () {
  const host = document.getElementById("onboarding");
  if (!host) return;

  decorateTiles();

  const canvas = document.createElement("canvas");
  canvas.className = "ob-bg";
  canvas.setAttribute("aria-hidden", "true");
  host.prepend(canvas);
  const gl = canvas.getContext("webgl", { antialias: false, alpha: false, powerPreference: "low-power" });
  if (!gl) { canvas.remove(); return; }

  const VS = `attribute vec2 p; void main(){ gl_Position = vec4(p, 0., 1.); }`;
  const FS = `
precision highp float;
#define NCLICK 4
uniform vec2 uRes; uniform float uT; uniform vec2 uM; uniform vec3 uClicks[NCLICK];
uniform vec3 uBg, uA, uB;

// écran -> coordonnées sur le plan de l'étoffe (plan incliné : le haut part au loin)
vec2 plane(vec2 uv){
  float z = 1.25 - uv.y*.62 + uM.y*.05;
  return vec2(uv.x + uM.x*.08, uv.y + .35) / z * 1.7;
}
float H(vec2 p, vec2 mp){
  float t = uT*.11;
  vec2 q = p;
  q += .38*vec2(sin(1.6*q.y + t*1.3), sin(1.25*q.x - t*1.1));
  q += .22*vec2(sin(2.4*q.y - t*.9 + 1.3), sin(2.2*q.x + t*.8 + .4));
  float h = .55*sin(q.x*1.5 + q.y*.75 + t*2.)
          + .38*sin(q.x*.65 - q.y*1.8 - t*1.4)
          + .12*sin(q.x*2.9 + q.y*2.3 + t*1.1);
  vec2 d = p - mp;
  h += .5*exp(-dot(d, d)*1.8);                              // la souris soulève l'étoffe
  float asp = uRes.x / uRes.y;
  for (int i = 0; i < NCLICK; i++){                         // chaque clic garde sa propre onde
    vec2 cp = plane(uClicks[i].xy*vec2(.5*asp, .5));
    float rl = length(p - cp), age = uT - uClicks[i].z;
    h += .16*sin(rl*9. - age*7.)*exp(-abs(rl - age*1.4)*2.5)*exp(-age*.9);
  }
  return h*.42;
}
void main(){
  vec2 uv = (gl_FragCoord.xy - .5*uRes) / uRes.y;
  vec2 p = plane(uv);
  float asp = uRes.x / uRes.y;
  vec2 mp = plane(uM*vec2(.5*asp, .5));

  float e = .012;
  float h  = H(p, mp);
  float hx = H(p + vec2(e, 0.), mp) - H(p - vec2(e, 0.), mp);
  float hy = H(p + vec2(0., e), mp) - H(p - vec2(0., e), mp);
  vec3 n = normalize(vec3(-hx/(2.*e), -hy/(2.*e), 1.));

  vec3 V = vec3(0., -.35, 1.);
  V = normalize(V);
  vec3 L = normalize(vec3(uM.x*1.3 - .25, uM.y*.9 + .75, .85));
  float dif = dot(n, L)*.5 + .5;
  float spec = pow(max(dot(n, normalize(L + V)), 0.), 70.);
  float sheen = pow(1. - max(dot(n, V), 0.), 2.2);

  // soie : les creux gardent le fond, les crêtes prennent l'encre du thème
  float crest = smoothstep(-.12, .3, h);
  vec3 ink = mix(uA, uB, .5 + .5*sin(p.x*.55 + p.y*.35 + uT*.05));
  vec3 col = uBg*.85;
  col += ink*pow(dif, 2.2)*(.3 + .5*crest);
  col += uB*sheen*.22;
  col += mix(vec3(1.), ink, .45)*spec*.55;

  // profondeur : brume vers l'horizon, calme derrière le texte
  col = mix(col, uBg, smoothstep(-.05, .75, uv.y)*.55);
  col = mix(col, uBg*.9, .42*exp(-2.2*length(uv*vec2(.55, 1.25))));
  col *= 1. - .22*dot(uv*.8, uv*.8);
  col += (fract(sin(dot(gl_FragCoord.xy, vec2(12.9898, 78.233)))*43758.5453) - .5)/160.;
  gl_FragColor = vec4(col, 1.);
}`;

  function sh(type, src) {
    const s = gl.createShader(type);
    gl.shaderSource(s, src); gl.compileShader(s);
    if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) { console.warn("ob-bg:", gl.getShaderInfoLog(s)); return null; }
    return s;
  }
  const vs = sh(gl.VERTEX_SHADER, VS), fs = sh(gl.FRAGMENT_SHADER, FS);
  if (!vs || !fs) { canvas.remove(); return; }
  const prog = gl.createProgram();
  gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) { canvas.remove(); return; }
  gl.useProgram(prog);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  const loc = gl.getAttribLocation(prog, "p");
  gl.enableVertexAttribArray(loc);
  gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
  const U = {};
  for (const n of ["uRes", "uT", "uM", "uBg", "uA", "uB"]) U[n] = gl.getUniformLocation(prog, n);
  U.uClicks = gl.getUniformLocation(prog, "uClicks[0]");

  // couleurs du thème courant (relues quand le thème change)
  function rgb(v) {
    const probe = document.createElement("i");
    probe.style.color = v; document.body.appendChild(probe);
    const m = getComputedStyle(probe).color.match(/[\d.]+/g) || [0, 0, 0];
    probe.remove();
    return [m[0] / 255, m[1] / 255, m[2] / 255];
  }
  function readTheme() {
    const cs = getComputedStyle(document.documentElement);
    const get = (k, d) => (cs.getPropertyValue(k).trim() || d);
    gl.uniform3fv(U.uBg, rgb(get("--bg", "#0a0a0e")));
    gl.uniform3fv(U.uA, rgb(get("--accent", "#ff2f6e")));
    gl.uniform3fv(U.uB, rgb(get("--accent-3", "#4d6bff")));
  }
  readTheme();
  new MutationObserver(() => requestAnimationFrame(readTheme))
    .observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme", "style"] });

  // résolution réduite (plafonnée) : l'étoffe est douce, le GPU respire
  function resize() {
    const scale = Math.min(0.6, 1100 / Math.max(innerWidth, 1));
    const w = Math.max(1, Math.round(innerWidth * scale)), h = Math.max(1, Math.round(innerHeight * scale));
    if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
    gl.viewport(0, 0, w, h);
    gl.uniform2f(U.uRes, w, h);
  }
  addEventListener("resize", resize);
  resize();

  // souris lissée (-1..1) ; clic = onde qui part de ce point
  const m = { x: 0, y: -.2, tx: 0, ty: -.2 };
  // Plusieurs ondes de clic en parallèle : recliquer n'annule plus l'onde
  // en cours, chaque clic finit son animation (tourniquet de NCLICK slots).
  const NCLICK = 4;
  const clicks = new Float32Array(NCLICK * 3);
  for (let i = 0; i < NCLICK; i++) clicks[i * 3 + 2] = -1000;
  let clickSlot = 0;
  const norm = (e) => [(e.clientX / innerWidth) * 2 - 1, -((e.clientY / innerHeight) * 2 - 1)];
  addEventListener("pointermove", (e) => {
    [m.tx, m.ty] = norm(e);
    host.style.setProperty("--ob-mx", `${e.clientX}px`);
    host.style.setProperty("--ob-my", `${e.clientY}px`);
  }, { passive: true });
  addEventListener("pointerdown", (e) => {
    if (!document.body.classList.contains("onboarding-active")) return;
    const [x, y] = norm(e);
    clicks[clickSlot * 3] = x; clicks[clickSlot * 3 + 1] = y; clicks[clickSlot * 3 + 2] = clock;
    clickSlot = (clickSlot + 1) % NCLICK;
    wake();
  }, { passive: true });

  const still = matchMedia("(prefers-reduced-motion: reduce)");
  const visible = () => document.body.classList.contains("onboarding-active") && !document.hidden;
  let raf = 0, last = performance.now(), clock = 20;
  function frame(now) {
    raf = 0;
    if (!visible()) return;
    const dt = Math.min(0.05, (now - last) / 1000); last = now;
    if (!still.matches) clock += dt;
    const k = 1 - Math.pow(0.004, dt);               // lissage indépendant du framerate
    m.x += (m.tx - m.x) * k; m.y += (m.ty - m.y) * k;
    gl.uniform1f(U.uT, clock);
    gl.uniform2f(U.uM, m.x, m.y);
    gl.uniform3fv(U.uClicks, clicks);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    raf = requestAnimationFrame(frame);
  }
  function wake() { if (!raf && visible()) { last = performance.now(); raf = requestAnimationFrame(frame); } }
  new MutationObserver(wake).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  document.addEventListener("visibilitychange", wake);
  wake();

  // ── Tuiles : icône, flèche, reflet et inclinaison qui suivent le curseur ──
  function decorateTiles() {
    const ICONS = { "ob-btn-continue": "play", "ob-btn-quick": "zap", "ob-btn-new": "plus", "ob-btn-resume": "rotate-cw" };
    const svg = (n) => `<svg class="ic" aria-hidden="true"><use href="#i-${n}"></use></svg>`;
    const apply = () => {
      host.querySelectorAll("button.tile:not([data-deco])").forEach((t) => {
        t.dataset.deco = "1";
        // la tuile « Création rapide » porte déjà son icône dans le titre : on la déplace
        t.querySelector(".tile-title > .ic")?.remove();
        const icon = ICONS[t.id];
        if (icon) t.insertAdjacentHTML("afterbegin", `<span class="tile-ic">${svg(icon)}</span>`);
        t.insertAdjacentHTML("beforeend", `<span class="tile-go">${svg("arrow-right")}</span><span class="tile-shine"></span>`);
      });
    };
    apply();
    new MutationObserver(apply).observe(host, { childList: true, subtree: true });

    host.addEventListener("pointermove", (e) => {
      const t = e.target.closest("button.tile");
      if (!t) return;
      const r = t.getBoundingClientRect();
      const x = (e.clientX - r.left) / r.width, y = (e.clientY - r.top) / r.height;
      t.style.setProperty("--tx", `${x * 100}%`);
      t.style.setProperty("--ty", `${y * 100}%`);
      t.style.setProperty("--rx", `${(0.5 - y) * 6}deg`);
      t.style.setProperty("--ry", `${(x - 0.5) * 8}deg`);
    }, { passive: true });
    host.addEventListener("pointerout", (e) => {
      const t = e.target.closest("button.tile");
      if (t && !t.contains(e.relatedTarget)) { t.style.removeProperty("--rx"); t.style.removeProperty("--ry"); }
    });
  }
})();
