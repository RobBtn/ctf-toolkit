// ════════════════════════════════════════════════════════════════════
// Fond de l'écran d'accueil : des gouttes liquides en 3D (raymarching de
// sphères fondues les unes dans les autres), irisées aux couleurs du thème.
// Elles dérivent lentement ; la souris incline la caméra, attire une
// goutte et déplace la lumière. Aucune dépendance : WebGL 1 brut.
// Rendu à résolution réduite et en pause dès que l'accueil est caché.
// ════════════════════════════════════════════════════════════════════
(function () {
  const host = document.getElementById("onboarding");
  if (!host) return;
  const canvas = document.createElement("canvas");
  canvas.className = "ob-bg";
  canvas.setAttribute("aria-hidden", "true");
  host.prepend(canvas);
  const gl = canvas.getContext("webgl", { antialias: false, alpha: false, powerPreference: "low-power" });
  if (!gl) { canvas.remove(); return; }

  const VS = `attribute vec2 p; void main(){ gl_Position = vec4(p, 0., 1.); }`;
  const FS = `
precision highp float;
uniform vec2 uRes; uniform float uT; uniform vec2 uM; uniform float uPress;
uniform vec3 uBg, uA, uB;

float smin(float a, float b, float k){ float h = clamp(.5 + .5*(b-a)/k, 0., 1.); return mix(b, a, h) - k*h*(1.-h); }
float map(vec3 p){
  float t = uT;
  float d = 1e3;
  for (int i = 0; i < 6; i++){
    float f = float(i);
    vec3 c = vec3(sin(t*.23 + f*1.7)*2.3, cos(t*.19 + f*2.3)*1.25, sin(t*.17 + f*.9)*1.1 - 1.4);
    float r = .5 + .14*sin(t*.4 + f*1.3);
    d = smin(d, length(p - c) - r, 1.1);
  }
  vec3 mc = vec3(uM.x*2.6, uM.y*1.5, -.2);
  d = smin(d, length(p - mc) - (.3 + .14*uPress), 1.1);
  d += .035*sin(p.x*3.5 + t*.8)*sin(p.y*3.1 - t*.6)*sin(p.z*3.7 + t*.5);
  return d;
}
vec3 nrm(vec3 p){
  vec2 e = vec2(.002, -.002);
  return normalize(e.xyy*map(p + e.xyy) + e.yyx*map(p + e.yyx) + e.yxy*map(p + e.yxy) + e.xxx*map(p + e.xxx));
}
void main(){
  vec2 uv = (gl_FragCoord.xy - .5*uRes) / uRes.y;
  vec3 ro = vec3(uM.x*.55, uM.y*.35, 5.2);
  vec3 ta = vec3(uM.x*.15, uM.y*.1, 0.);
  vec3 fw = normalize(ta - ro), rt = normalize(cross(fw, vec3(0., 1., 0.))), up = cross(rt, fw);
  vec3 rd = normalize(uv.x*rt + uv.y*up + 1.7*fw);

  // fond : dégradé doux + halo qui suit la souris
  vec2 mu = uM*vec2(.5*uRes.x/uRes.y, .5);
  vec3 col = uBg*(1. - .35*length(uv)) + uA*.10*exp(-2.6*length(uv - mu)) + uB*.06*exp(-1.6*length(uv + mu*.6 + vec2(.3, .2)));

  float t = 0., hit = 0.;
  for (int i = 0; i < 72; i++){
    vec3 p = ro + rd*t;
    float d = map(p);
    if (d < .002){ hit = 1.; break; }
    t += d*.9;
    if (t > 12.) break;
  }
  if (hit > .5){
    vec3 p = ro + rd*t, n = nrm(p);
    vec3 l = normalize(vec3(uM.x*2. + .6, uM.y*1.5 + 1.2, 2.4));
    float dif = max(dot(n, l), 0.);
    float fr = pow(1. - max(dot(n, -rd), 0.), 3.);
    float sp = pow(max(dot(reflect(-l, n), -rd), 0.), 48.);
    float ir = .5 + .5*sin(n.y*2.4 + n.x*1.8 + p.z*1.2 + uT*.25);
    vec3 base = mix(mix(uA, uB, ir), vec3(dot(mix(uA, uB, ir), vec3(.33))), .25);
    vec3 s = base*(.10 + .42*dif) + fr*mix(uB, vec3(1.), .4)*.6 + sp*.45;
    s = mix(s, uBg, .30);                                  // teinte feutrée
    s *= 1. - .35*exp(-3.*length(uv*vec2(.75, 1.6)));      // plus calme derrière le texte
    col = mix(col, s, exp(-.04*t*t*.2));
  }
  // vignette + grain très léger (évite les bandes de dégradé)
  col *= 1. - .28*dot(uv*.9, uv*.9);
  col += (fract(sin(dot(gl_FragCoord.xy, vec2(12.9898, 78.233)))*43758.5453) - .5)/180.;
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
  for (const n of ["uRes", "uT", "uM", "uPress", "uBg", "uA", "uB"]) U[n] = gl.getUniformLocation(prog, n);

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

  // résolution réduite : le flou naturel du rendu va bien au sujet, et le GPU respire
  const SCALE = 0.5;
  function resize() {
    const w = Math.max(1, Math.round(innerWidth * SCALE)), h = Math.max(1, Math.round(innerHeight * SCALE));
    if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
    gl.viewport(0, 0, w, h);
    gl.uniform2f(U.uRes, w, h);
  }
  addEventListener("resize", resize);
  resize();

  // souris lissée (-1..1), pression du clic qui gonfle la goutte suivie
  const m = { x: 0, y: 0, tx: 0, ty: 0, p: 0, tp: 0 };
  addEventListener("pointermove", (e) => {
    m.tx = (e.clientX / innerWidth) * 2 - 1;
    m.ty = -((e.clientY / innerHeight) * 2 - 1);
    host.style.setProperty("--ob-mx", `${e.clientX}px`);
    host.style.setProperty("--ob-my", `${e.clientY}px`);
  }, { passive: true });
  addEventListener("pointerdown", () => { m.tp = 1; }, { passive: true });
  addEventListener("pointerup", () => { m.tp = 0; }, { passive: true });

  const still = matchMedia("(prefers-reduced-motion: reduce)");
  const visible = () => document.body.classList.contains("onboarding-active") && !document.hidden;
  let raf = 0, last = performance.now(), clock = 8;
  function frame(now) {
    raf = 0;
    if (!visible()) return;
    const dt = Math.min(0.05, (now - last) / 1000); last = now;
    if (!still.matches) clock += dt;
    const k = 1 - Math.pow(0.0015, dt);              // lissage indépendant du framerate
    m.x += (m.tx - m.x) * k; m.y += (m.ty - m.y) * k; m.p += (m.tp - m.p) * k;
    gl.uniform1f(U.uT, clock);
    gl.uniform2f(U.uM, m.x, m.y);
    gl.uniform1f(U.uPress, m.p);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    raf = requestAnimationFrame(frame);
  }
  function wake() { if (!raf && visible()) { last = performance.now(); raf = requestAnimationFrame(frame); } }
  new MutationObserver(wake).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  document.addEventListener("visibilitychange", wake);
  wake();

  // tuiles : inclinaison 3D et reflet qui suivent le curseur
  host.addEventListener("pointermove", (e) => {
    const t = e.target.closest("button.tile");
    if (!t) return;
    const r = t.getBoundingClientRect();
    const x = (e.clientX - r.left) / r.width, y = (e.clientY - r.top) / r.height;
    t.style.setProperty("--tx", `${x * 100}%`);
    t.style.setProperty("--ty", `${y * 100}%`);
    t.style.setProperty("--rx", `${(0.5 - y) * 7}deg`);
    t.style.setProperty("--ry", `${(x - 0.5) * 9}deg`);
  }, { passive: true });
  host.addEventListener("pointerout", (e) => {
    const t = e.target.closest("button.tile");
    if (t && !t.contains(e.relatedTarget)) { t.style.removeProperty("--rx"); t.style.removeProperty("--ry"); }
  });
})();
