// ════════════════════════════════════════════════════════════════════
// Fond liquide de la barre du haut ET de la rangée d'onglets : la MÊME
// étoffe de soie que l'accueil (ob-bg.js), pour que bandeau + onglets
// forment un seul ensemble et non deux bandes séparées. La rangée d'onglets
// reçoit la même onde, mais assombrie (uDim) pour garder les libellés bien
// lisibles. La souris soulève l'étoffe ; un clic y lance des ondes qui ne se
// coupent plus (4 slots). Couleurs du thème, résolution réduite, figé si le
// système demande moins d'animations. WebGL 1 brut. Aucune dépendance.
// ════════════════════════════════════════════════════════════════════
(function () {
  const VS = `attribute vec2 p; void main(){ gl_Position = vec4(p, 0., 1.); }`;
  const FS = `
precision highp float;
#define NCLICK 4
uniform vec2 uRes; uniform float uT; uniform vec2 uM; uniform vec3 uClicks[NCLICK];
uniform vec3 uBg, uA, uB; uniform float uDim;

// écran -> coordonnées sur le plan de l'étoffe. Barre large et basse :
// perspective presque plate (sinon le haut recule et l'étoffe s'étire en
// longues stries horizontales), et on compresse x / dilate y pour que la
// faible hauteur porte quand même de vraies ondulations verticales.
vec2 plane(vec2 uv){
  float z = 1.05 - uv.y*.12 + uM.y*.03;
  return vec2(uv.x*.42 + uM.x*.08, uv.y*2.2 + .35) / z * 1.7;
}
float H(vec2 p, vec2 mp){
  float t = uT*.09;                                        // plus lent, plus calme
  vec2 q = p;
  q += .2*vec2(sin(1.3*q.y + t*1.1), sin(1.1*q.x - t));    // un seul pli de distorsion (moins froissé)
  float h = .55*sin(q.x*1.1 + q.y*1.3 + t*1.7)
          + .32*sin(q.x*.7 - q.y*1.9 - t*1.2);             // deux ondes douces, plus d'harmonique fine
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

  vec3 V = normalize(vec3(0., -.35, 1.));
  vec3 L = normalize(vec3(uM.x*1.3 - .25, uM.y*.9 + .75, .85));
  float dif = dot(n, L)*.5 + .5;
  float spec = pow(max(dot(n, normalize(L + V)), 0.), 70.);
  float sheen = pow(1. - max(dot(n, V), 0.), 2.2);

  // soie : les creux gardent le fond, les crêtes prennent l'encre du thème
  float crest = smoothstep(-.12, .3, h);
  vec3 ink = mix(uA, uB, .5 + .5*sin(p.x*.55 + p.y*.35 + uT*.05));
  vec3 col = uBg*.85;
  col += ink*pow(dif, 2.)*(.24 + .5*crest)
         *mix(1., .6, smoothstep(.45, .85, dot(ink, vec3(.299, .587, .114))));  // encre nettement plus présente
  col += uB*sheen*.22;
  col += mix(vec3(1.), ink, .45)*spec*.5;
  // ruban d'aurore : une bande de lumière colorée qui ondule le long de la
  // barre et dérive lentement d'une teinte d'accent à l'autre
  float ry = uv.y - .16*sin(uv.x*1.7 + uT*.32) - .06*sin(uv.x*4.3 - uT*.55) - .05*h;
  float rib = exp(-ry*ry*28.);
  vec3 ribCol = mix(uA, uB, .5 + .5*sin(uv.x*1.3 - uT*.21));
  // accents pâles (Monochrome, Nord…) : on tempère, sinon le ruban éblouit
  float pale = smoothstep(.45, .85, dot(ribCol, vec3(.299, .587, .114)));
  float ribK = mix(1., .45, pale);
  col += ribCol*rib*(.30 + .18*sin(uv.x*3.1 + uT*.4))*ribK;
  col += ribCol*exp(-ry*ry*220.)*.22*ribK;                // cœur fin et brillant du ruban
  col *= 1. - .18*uv.y*uv.y;
  col += (fract(sin(dot(gl_FragCoord.xy, vec2(12.9898, 78.233)))*43758.5453) - .5)/160.;
  gl_FragColor = vec4(col*uDim, 1.);
}
`;

  function makeLiquid(host, className, dim) {
    if (!host) return;
    const canvas = document.createElement("canvas");
    canvas.className = className;
    canvas.setAttribute("aria-hidden", "true");
    host.prepend(canvas);
    const gl = canvas.getContext("webgl", { antialias: false, alpha: true, powerPreference: "low-power" });
    if (!gl) { canvas.remove(); return; }

    function sh(type, src) {
      const s = gl.createShader(type);
      gl.shaderSource(s, src); gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) { console.warn(className + ":", gl.getShaderInfoLog(s)); return null; }
      return s;
    }
    const vs = sh(gl.VERTEX_SHADER, VS), fs = sh(gl.FRAGMENT_SHADER, FS);
    if (!vs || !fs) { canvas.remove(); return; }
    const prog = gl.createProgram();
    gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) { console.warn(className, gl.getProgramInfoLog(prog)); canvas.remove(); return; }
    gl.useProgram(prog);
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    const loc = gl.getAttribLocation(prog, "p");
    gl.enableVertexAttribArray(loc);
    gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
    const U = {};
    for (const n of ["uRes", "uT", "uM", "uBg", "uA", "uB", "uDim"]) U[n] = gl.getUniformLocation(prog, n);
    U.uClicks = gl.getUniformLocation(prog, "uClicks[0]");
    gl.uniform1f(U.uDim, dim);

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
      gl.uniform3fv(U.uBg, rgb(get("--bg-card", get("--bg", "#0a0a0e"))));
      gl.uniform3fv(U.uA, rgb(get("--accent", "#ff2f6e")));
      gl.uniform3fv(U.uB, rgb(get("--accent-3", "#4d6bff")));
    }
    readTheme();
    new MutationObserver(() => requestAnimationFrame(readTheme))
      .observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme", "style"] });

    function resize() {
      const r = host.getBoundingClientRect();
      const scale = 0.6;
      const w = Math.max(1, Math.round(r.width * scale)), h = Math.max(1, Math.round(r.height * scale));
      if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
      gl.viewport(0, 0, w, h);
      gl.uniform2f(U.uRes, w, h);
    }
    new ResizeObserver(resize).observe(host);
    addEventListener("resize", resize);
    resize();

    const m = { x: 0, y: -.2, tx: 0, ty: -.2 };
    const NCLICK = 4;
    const clicks = new Float32Array(NCLICK * 3);
    for (let i = 0; i < NCLICK; i++) clicks[i * 3 + 2] = -1000;
    let clickSlot = 0;
    function normInBar(e) {
      const r = host.getBoundingClientRect();
      return [((e.clientX - r.left) / Math.max(1, r.width)) * 2 - 1,
              -(((e.clientY - r.top) / Math.max(1, r.height)) * 2 - 1)];
    }
    host.addEventListener("pointermove", (e) => { [m.tx, m.ty] = normInBar(e); }, { passive: true });
    host.addEventListener("pointerleave", () => { m.tx = 0; m.ty = -.2; }, { passive: true });
    host.addEventListener("pointerdown", (e) => {
      const [x, y] = normInBar(e);
      clicks[clickSlot * 3] = x; clicks[clickSlot * 3 + 1] = y; clicks[clickSlot * 3 + 2] = clock;
      clickSlot = (clickSlot + 1) % NCLICK;
      wake();
    }, { passive: true });

    const still = matchMedia("(prefers-reduced-motion: reduce)");
    const visible = () => !document.hidden;
    let raf = 0, last = performance.now(), clock = 20;
    function frame(now) {
      raf = 0;
      if (!visible()) return;
      const dt = Math.min(0.05, (now - last) / 1000); last = now;
      if (!still.matches) clock += dt;
      const k = 1 - Math.pow(0.004, dt);
      m.x += (m.tx - m.x) * k; m.y += (m.ty - m.y) * k;
      gl.uniform1f(U.uT, clock);
      gl.uniform2f(U.uM, m.x, m.y);
      gl.uniform3fv(U.uClicks, clicks);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
      if (!still.matches) raf = requestAnimationFrame(frame);
    }
    function wake() { if (!raf && visible()) { last = performance.now(); raf = requestAnimationFrame(frame); } }
    new MutationObserver(wake).observe(document.body, { attributes: true, attributeFilter: ["class"] });
    document.addEventListener("visibilitychange", wake);
    still.addEventListener?.("change", () => { gl.drawArrays(gl.TRIANGLES, 0, 3); wake(); });
    wake();
    gl.drawArrays(gl.TRIANGLES, 0, 3);
  }

  makeLiquid(document.querySelector(".topbar"), "topbar-bg", 1.0);
  makeLiquid(document.querySelector("nav.tabs"), "tabs-bg", 0.72);  // onglets : même étoffe, un peu assombrie
})();
