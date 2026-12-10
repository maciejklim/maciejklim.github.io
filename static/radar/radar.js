"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const KEY_STACK = "radar.stack";
  const KEY_FEED = "radar.feed";
  const KEY_ALERTED = "radar.alerted";
  const KEY_NOTIFY = "radar.notify";
  const FEED_TTL = 15 * 60 * 1000; // rebuild from sources every 15 minutes
  const STALE_MIN = 60;

  // Guessed MSP stack. Edit it on the page; it lives only in localStorage.
  const DEFAULT_STACK = [
    // Microsoft
    "windows", "windows server", "exchange", "iis", "sharepoint", "active directory",
    "microsoft office", "outlook", ".net", "sql server", "microsoft 365", "entra", "hyper-v",
    // Browsers and desktop apps
    "edge", "chrome", "firefox", "adobe acrobat",
    // Firewalls, VPN and edge devices
    "fortinet", "fortigate", "fortios", "forticlient", "sonicwall", "watchguard", "sophos",
    "cisco asa", "meraki", "ubiquiti", "unifi", "palo alto", "globalprotect", "ivanti",
    "citrix", "netscaler", "zyxel", "barracuda",
    // RMM, PSA and remote access
    "n-able", "n-central", "connectwise", "screenconnect", "kaseya", "datto", "autotask",
    "ninjaone", "syncro", "atera", "teamviewer", "anydesk", "splashtop",
    // Security, identity and email
    "sentinelone", "crowdstrike", "bitdefender", "webroot", "huntress", "connectsecure",
    "dnsfilter", "mimecast", "proofpoint", "lastpass", "okta", "duo",
    // Backup, storage and virtualization
    "veeam", "vmware", "esxi", "vcenter", "proxmox", "synology", "qnap",
    // Other common MSP and SMB apps
    "solarwinds", "3cx", "papercut", "moveit",
  ];
  // Added after v1. Merged once into a stack already saved in a browser, so new defaults
  // reach existing users without re-adding anything they removed from the v1 list.
  const STACK_V2_ADDED = [
    "hyper-v", "sophos", "palo alto", "globalprotect", "ivanti", "citrix", "netscaler", "zyxel",
    "barracuda", "n-able", "n-central", "kaseya", "datto", "autotask", "ninjaone", "atera",
    "anydesk", "splashtop", "sentinelone", "crowdstrike", "bitdefender", "webroot", "huntress",
    "connectsecure", "dnsfilter", "mimecast", "proofpoint", "lastpass", "okta", "duo", "qnap",
    "solarwinds", "3cx", "papercut", "moveit",
  ];

  // --- storage --------------------------------------------------------------
  const load = (k, fallback) => {
    try { const v = JSON.parse(localStorage.getItem(k)); return v ?? fallback; } catch { return fallback; }
  };
  const save = (k, v) => localStorage.setItem(k, JSON.stringify(v));

  let stack = load(KEY_STACK, DEFAULT_STACK);
  if (load("radar.stackVersion", 1) < 2) {
    if (localStorage.getItem(KEY_STACK)) {
      stack = [...stack, ...STACK_V2_ADDED.filter((k) => !stack.includes(k))];
      save(KEY_STACK, stack);
    }
    save("radar.stackVersion", 2);
  }
  // The patched list was removed; drop what older versions saved so nothing stays hidden.
  localStorage.removeItem("radar.patched");
  localStorage.removeItem("radar.showPatched");
  let feed = null;
  let baseTitle = "Threat Radar";

  // --- dom helper (all feed text goes through textContent) -----------------
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "href") { if (/^https?:\/\//i.test(v)) el.href = v; }
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v);
    }
    for (const kid of kids.flat()) {
      if (kid == null || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  // --- clock, date, patch tuesday ------------------------------------------
  const pad = (n) => String(n).padStart(2, "0");

  function tick() {
    const now = new Date();
    $("hm").textContent = now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    $("sec").textContent = pad(now.getSeconds());
    const day = now.toLocaleDateString([], { weekday: "long" });
    const rest = now.toLocaleDateString([], { month: "long", day: "numeric", year: "numeric" });
    if ($("date").dataset.v !== day + rest) {
      $("date").dataset.v = day + rest;
      $("date").replaceChildren(h("span", { class: "weekday" }, day), ` ${rest}`);
    }
    $("utc").textContent = `UTC ${pad(now.getUTCHours())}:${pad(now.getUTCMinutes())}`;
    if (now.getSeconds() === 0) { drawMoon(now); renderStatus(); }
  }

  // --- moon -----------------------------------------------------------------
  const SYNODIC = 29.530588853;
  const NEW_MOON_REF = Date.UTC(2000, 0, 6, 18, 14);
  const PHASES = [
    [1.84566, "New moon"], [5.53699, "Waxing crescent"], [9.22831, "First quarter"],
    [12.91963, "Waxing gibbous"], [16.61096, "Full moon"], [20.30228, "Waning gibbous"],
    [23.99361, "Last quarter"], [27.68493, "Waning crescent"], [SYNODIC, "New moon"],
  ];
  const SVG = "http://www.w3.org/2000/svg";
  const s = (tag, attrs) => {
    const el = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    return el;
  };

  // The moon is painted pixel by pixel: a surface map (real maria in their real
  // places, bright ray craters, a few hundred small craters as height bumps), lit by
  // the sun from today's phase angle. Lunar soil scatters light the Lommel-Seeliger
  // way, which is why a full moon looks flat-bright instead of like a shaded ball.
  // Craters near the terminator cast shadows because their slopes face away from the sun.
  const MOON_MAX_PX = 256;
  const KEY_MOON = "radar.moon", MOON_V = 2; // bump MOON_V when the painting changes
  let moonMap = null; // { N, albedo, height, dark } on an N x N grid, built once per size

  function moonSurface(N) {
    if (moonMap?.N === N) return moonMap;
    const f = N / 256; // features are sized for a 256 px moon; scale them to this one
    const albedo = new Float32Array(N * N), height = new Float32Array(N * N), dark = new Float32Array(N * N);
    let seed = 1969;
    const rnd = () => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t ^= t + Math.imul(t ^ (t >>> 7), 61 | t); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
    // smooth value noise for blotchy edges and grain
    const G = 64, grid = Float32Array.from({ length: G * G }, rnd);
    const vn = (x, y) => {
      const xi = Math.floor(x), yi = Math.floor(y), xf = x - xi, yf = y - yi;
      const at = (a, b) => grid[(((b % G) + G) % G) * G + (((a % G) + G) % G)];
      const u = xf * xf * (3 - 2 * xf), v = yf * yf * (3 - 2 * yf);
      return (at(xi, yi) * (1 - u) + at(xi + 1, yi) * u) * (1 - v) + (at(xi, yi + 1) * (1 - u) + at(xi + 1, yi + 1) * u) * v;
    };
    const fbm = (x, y) => vn(x, y) * 0.5 + vn(x * 2.1, y * 2.1) * 0.27 + vn(x * 4.3, y * 4.3) * 0.15 + vn(x * 8.7, y * 8.7) * 0.08;
    // maria: [x, y, radius x, radius y] in disc units (-1..1), as seen from the northern hemisphere
    const MARIA = [
      [-0.30, -0.40, 0.33, 0.27], [0.17, -0.36, 0.19, 0.17], [0.33, -0.08, 0.23, 0.20], [0.68, -0.28, 0.13, 0.12],
      [0.57, 0.14, 0.13, 0.19], [0.36, 0.30, 0.10, 0.10], [-0.62, -0.02, 0.31, 0.50], [-0.20, 0.36, 0.21, 0.15],
      [-0.52, 0.40, 0.12, 0.10], [-0.08, -0.70, 0.42, 0.08], [-0.03, -0.22, 0.11, 0.08], [-0.32, 0.06, 0.17, 0.15],
      [-0.10, 0.15, 0.13, 0.12],
    ];
    const smooth = (a, b, x) => { const t = Math.min(1, Math.max(0, (x - a) / (b - a))); return t * t * (3 - 2 * t); };
    for (let j = 0; j < N; j++) for (let i = 0; i < N; i++) {
      const x = (i + 0.5) / N * 2 - 1, y = (j + 0.5) / N * 2 - 1;
      // warp the coordinates so mare shores come out ragged, not oval
      const wx = x + (fbm(x * 2.3 + 11, y * 2.3 + 5) - 0.5) * 0.34, wy = y + (fbm(x * 2.3 + 3, y * 2.3 + 17) - 0.5) * 0.34;
      const wob = (fbm(x * 6 + 7, y * 6 + 3) - 0.5) * 0.5;
      let mare = 0;
      for (const [mx, my, rx, ry] of MARIA) {
        const d = Math.hypot((wx - mx) / rx, (wy - my) / ry) + wob;
        mare = Math.max(mare, 1 - smooth(0.5, 1.25, d));
      }
      const grain = fbm(x * 9, y * 9) - 0.5, fine = fbm(x * 26 + 40, y * 26) - 0.5, speck = vn(x * 70, y * 70) - 0.5;
      const south = smooth(-0.1, 0.8, y) * 0.04; // southern highlands brighter
      dark[j * N + i] = mare;
      albedo[j * N + i] = 0.8 - 0.4 * mare * (0.8 + (fbm(x * 5, y * 5 + 9) - 0.5) * 0.7) + grain * 0.1 + fine * 0.07 + speck * 0.04 + south;
    }
    // a crater: bowl, raised rim, and a lighter or darker floor
    const crater = (cx, cy, R, depth, tint) => {
      const x0 = Math.max(0, Math.floor(cx - R * 1.8)), x1 = Math.min(N - 1, Math.ceil(cx + R * 1.8));
      const y0 = Math.max(0, Math.floor(cy - R * 1.8)), y1 = Math.min(N - 1, Math.ceil(cy + R * 1.8));
      for (let j = y0; j <= y1; j++) for (let i = x0; i <= x1; i++) {
        const d = Math.hypot(i - cx, j - cy) / R;
        let hh = 0;
        if (d < 1) hh -= depth * (1 - d * d);
        hh += depth * 0.45 * Math.exp(-(((d - 1) / 0.28) ** 2));
        height[j * N + i] += hh;
        if (tint && d < 1.15) albedo[j * N + i] += tint * (1 - smooth(0.6, 1.15, d));
      }
    };
    // small craters: many tiny, few large; fewer on the smooth maria
    for (let k = 0; k < 900; k++) {
      const cx = rnd() * N, cy = rnd() * N;
      const R = 0.8 + Math.pow(rnd(), 4) * 7.5;
      const a = albedo[(cy | 0) * N + (cx | 0)];
      if (a < 0.6 && rnd() < 0.8) continue;
      crater(cx, cy, R * f, R * f * 0.35, R < 2.5 && rnd() < 0.3 ? 0.06 : 0); // a few small fresh ones are bright
    }
    // named bright craters, with Tycho's rays streaking across the south
    const P = (u) => ((u + 1) / 2) * N;
    crater(P(-0.13), P(0.64), 5.5 * f, 3.2 * f, 0.22);   // Tycho
    crater(P(-0.31), P(-0.12), 5 * f, 2.8 * f, 0.16);    // Copernicus
    crater(P(-0.53), P(-0.08), 2.6 * f, 1.4 * f, 0.18);  // Kepler
    crater(P(-0.69), P(-0.30), 2.2 * f, 1.2 * f, 0.3);   // Aristarchus
    crater(P(-0.03), P(0.03), 4.5 * f, 1.2 * f, 0.0);    // Ptolemaeus
    crater(P(0.36), P(-0.71), 3 * f, 1.4 * f, 0.04);     // Aristoteles
    const tx = P(-0.13), ty = P(0.64);
    const rays = Array.from({ length: 22 }, () => [rnd() * Math.PI * 2, 0.03 + rnd() * 0.05, 0.25 + rnd() * 0.75]);
    for (let j = 0; j < N; j++) for (let i = 0; i < N; i++) {
      const dx = i - tx, dy = j - ty, dist = Math.hypot(dx, dy) / N;
      if (dist < 0.02) continue;
      const ang = Math.atan2(dy, dx);
      let ray = 0;
      for (const [ra, w, len] of rays) {
        const da = Math.atan2(Math.sin(ang - ra), Math.cos(ang - ra));
        ray += Math.exp(-((da / w) ** 2)) * Math.exp(-dist / (0.35 * len));
      }
      albedo[j * N + i] += Math.min(0.08, ray * 0.04 * (0.4 + fbm(i / (9 * f), j / (9 * f))));
    }
    moonMap = { N, albedo, height, dark };
    return moonMap;
  }

  // Shade the surface for phase p (0 new, 0.25 first quarter, 0.5 full, 0.75 last quarter).
  function moonImage(p, N) {
    const { albedo, height, dark } = moonSurface(N);
    const phase = 2 * Math.PI * p;
    const Lx = Math.sin(phase), Lz = -Math.cos(phase); // sun direction; viewer looks along +z
    const c = document.createElement("canvas");
    c.width = c.height = N;
    const ctx = c.getContext("2d"), img = ctx.createImageData(N, N), px = img.data;
    const R = N / 2 - 1;
    for (let j = 0; j < N; j++) for (let i = 0; i < N; i++) {
      const x = (i + 0.5 - N / 2) / R, y = (j + 0.5 - N / 2) / R, rr = x * x + y * y;
      const o = (j * N + i) * 4;
      if (rr >= 1) continue;
      const z = Math.sqrt(1 - rr);
      // crater slopes tilt the surface normal
      const k = j * N + i;
      const gx = (height[k + (i < N - 1 ? 1 : 0)] - height[k - (i > 0 ? 1 : 0)]) * 0.22;
      const gy = (height[k + (j < N - 1 ? N : 0)] - height[k - (j > 0 ? N : 0)]) * 0.22;
      let nx = x - gx * z, ny = y - gy * z, nz = z;
      const nl = Math.hypot(nx, ny, nz); nx /= nl; ny /= nl; nz /= nl;
      const mu0 = nx * Lx + nz * Lz, mu = Math.max(0.05, nz);
      const sphereLit = x * Lx + z * Lz; // smooth terminator from the bare sphere
      let lit = mu0 > 0 ? (2 * mu0) / (mu0 + mu) : 0;
      lit *= Math.min(1, Math.max(0, (sphereLit + 0.02) / 0.08));
      const a = Math.min(1, Math.max(0.15, albedo[k]));
      let v = a * lit * 0.96;
      const earthshine = a * 0.018 * (1 - Math.min(1, Math.max(0, sphereLit * 8)));
      const edge = Math.min(1, (1 - Math.sqrt(rr)) * R); // anti-aliased rim
      const g = (t) => Math.round(255 * Math.pow(Math.min(1, t), 1 / 1.25));
      const m = dark[k]; // maria lean slightly cool, highlands slightly warm
      px[o] = g(v * (1.0 - 0.03 * m) + earthshine * 0.85);
      px[o + 1] = g(v * (0.985 - 0.01 * m) + earthshine * 0.92);
      px[o + 2] = g(v * (0.93 + 0.03 * m) + earthshine * 1.15);
      px[o + 3] = Math.round(255 * edge);
    }
    ctx.putImageData(img, 0, 0);
    // WebP is a fraction of PNG's size; browsers that can't encode it return PNG
    return c.toDataURL("image/webp", 0.9);
  }

  function drawMoon(now) {
    const age = (((now - NEW_MOON_REF) / 864e5) % SYNODIC + SYNODIC) % SYNODIC;
    const p = age / SYNODIC;
    const illum = (1 - Math.cos(2 * Math.PI * p)) / 2;
    const name = PHASES.find(([limit]) => age < limit)[1];
    // the phase moves about 0.03% a minute: repaint only when it visibly changes
    const step = Math.round(p * 2000);
    const svg = $("moon");
    // Paint at the size it's shown (CSS pixels x screen density), never bigger.
    // Hidden (phones): don't paint at all.
    const shown = svg.getBoundingClientRect().width * (168 / 200) * (devicePixelRatio || 1);
    if (!shown) return;
    const N = Math.min(MOON_MAX_PX, Math.max(48, Math.ceil(shown)));
    const key = `${step}:${N}`;
    if (svg.dataset.key !== key) {
      svg.dataset.key = key;
      // Painting the surface takes a few hundred ms (more on phones), so keep the
      // last painting and reuse it until the phase visibly moves (about every 20 min).
      const cached = load(KEY_MOON, null);
      const url = cached?.v === MOON_V && cached.key === key ? cached.url : moonImage(p, N);
      if (url !== cached?.url) save(KEY_MOON, { v: MOON_V, key, url });
      svg.replaceChildren(s("image", { href: url, x: 16, y: 16, width: 168, height: 168 }));
    }
    svg.setAttribute("aria-label", `${name}, ${Math.round(illum * 100)}% lit`);
  }

  // --- matching -------------------------------------------------------------
  const esc = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  let matchers = [];
  function buildMatchers() {
    matchers = stack.filter(Boolean).map((kw) => ({
      kw,
      re: new RegExp(`(^|[^a-z0-9])${esc(kw.toLowerCase())}($|[^a-z0-9])`, "i"),
    }));
  }
  const matchText = (text) => matchers.filter((m) => m.re.test(text)).map((m) => m.kw).slice(0, 3).join(", ");
  // Headlines only count toward a stack match when the record names no product.
  const real = (x) => (x && !/^n\/?a$/i.test(x.trim()) ? x : "");
  const itemText = (i) => [i.nickname, real(i.vendor), real(i.product), ...(i.products || []).map(real), i.title,
    ...(real(i.vendor) || real(i.product) ? [] : i.news.map((n) => n.title))].join(" | ");
  const vendorProduct = (i) => (i.product && i.vendor && i.product.toLowerCase().startsWith(i.vendor.toLowerCase())
    ? i.product : [i.vendor, i.product].map(real).filter(Boolean).join(" "));

  // --- render ---------------------------------------------------------------
  const ago = (iso) => {
    const min = Math.round((Date.now() - new Date(iso)) / 6e4);
    if (min < 60) return `${min}m ago`;
    if (min < 2880) return `${Math.round(min / 60)}h ago`;
    const days = Math.round(min / 1440);
    if (days < 60) return `${days}d ago`;
    if (days < 730) return `${Math.round(days / 30.4)} months ago`;
    return `${Math.round(days / 365.25)} years ago`;
  };
  // NIST NVD page when NVD has the CVE (found via NVD, or published 24h+ ago, since NVD
  // imports new CVEs within hours); otherwise the CVE.org record.
  const linkFor = (i) => (i.nvd || Date.now() - new Date(i.published || 0) > 864e5
    ? `https://nvd.nist.gov/vuln/detail/${i.id}`
    : `https://www.cve.org/CVERecord?id=${i.id}`);

  // Tags: the few facts that decide urgency. Order matters: most decisive first.
  function tags(i, max = 6) {
    const out = [];
    const n = new Set(i.news.map((x) => x.source)).size;
    if (i.exploitation === "confirmed") out.push(["bad", "Exploited", i.kev ? `CISA confirms attackers are using it. Patch by ${i.kev.due}.` : "CISA confirms attackers are using it."]);
    else if (i.exploitation === "reported") out.push(["bad", "Exploitation reported", "News reports say attackers are using it. Not yet confirmed by CISA."]);
    else if (i.exploitation === "poc") out.push(["warn", "Public PoC", "Public proof-of-concept exploit code exists."]);
    if (i.cvss != null) out.push([i.cvss >= 9 ? "warn" : "", `CVSS ${i.cvss.toFixed(1)}`, "Severity score from 0 to 10. 9+ is critical."]);
    if (i.epss != null) out.push([i.epss >= 0.1 ? "warn" : "", `EPSS ${i.epss < 0.01 ? "<1" : Math.round(i.epss * 100)}%`, "Predicted chance attackers exploit it in the next 30 days."]);
    if (n) out.push(["", `${n} outlet${n > 1 ? "s" : ""}`, `Covered by ${n} news site${n > 1 ? "s" : ""}: ${[...new Set(i.news.map((x) => x.source))].join(", ")}.`]);
    return out.slice(0, max).map(([c, t, tip]) => h("span", { class: `tag ${c}`, title: tip }, t));
  }

  // "Microsoft .NET Framework Code Injection" -> ".NET Framework Code Injection"
  function stripVendor(i) {
    const v = real(i.vendor);
    let t = i.title || i.id;
    if (v && t.toLowerCase().startsWith(v.toLowerCase() + " ")) t = t.slice(v.length + 1);
    return t;
  }
  const headline = (i) => i.nickname || stripVendor(i);

  // What an attacker gets, in plain words, from the title, description and headlines.
  const IMPACTS = [
    [/remote code execution|\brce\b|code injection|command injection|arbitrary code|deserializ/i, "remote code execution"],
    [/auth(entication)? bypass|missing authori[sz]ation|incorrect authori[sz]ation|improper authentication/i, "auth bypass"],
    [/privilege|elevation/i, "privilege escalation"],
    [/sql injection/i, "SQL injection"],
    [/path traversal|directory traversal|file (write|upload)/i, "file access"],
    [/cross[- ]site scripting|\bxss\b/i, "cross-site scripting"],
    [/spoofing/i, "spoofing"],
    [/information disclosure|leak|exposure of sensitive/i, "information disclosure"],
    [/denial of service|\bdos\b/i, "denial of service"],
  ];
  function impact(i) {
    // The bug's own title wins, then its description, then headlines (which can mention other bugs).
    const first = (t) => IMPACTS.find(([re]) => re.test(t || ""))?.[1];
    const what = first(i.title) || first(i.summary) || first(i.news.map((n) => n.title).join(" "));
    // CVSS vector: network-reachable, no privileges, no user interaction.
    const unauth = /AV:N/.test(i.vector || "") && /PR:N/.test(i.vector || "") && /UI:N/.test(i.vector || "");
    if (!what) return unauth ? "Unauthenticated, remote" : "";
    const phrase = unauth ? `Unauthenticated ${what}` : what;
    return phrase[0].toUpperCase() + phrase.slice(1);
  }

  // Stack apps the headlines and description say are hit, e.g. IIS, SharePoint, Exchange
  // for NemesIIS, where the CVE record only names .NET Framework.
  function hits(i) {
    const own = `${headline(i)} ${vendorProduct(i)}`.toLowerCase();
    const text = [(i.summary || "").slice(0, 320), ...i.news.map((n) => n.title)].join(" | "); // the opening names the product
    const found = new Map();
    for (const m of matchers) {
      const r = m.re.exec(text);
      if (!r || m.re.test(own)) continue; // already named in the title or product
      const name = text.substr(r.index + r[1].length, m.kw.length);
      if (![...found.keys()].some((k) => k.includes(m.kw) || m.kw.includes(k))) found.set(m.kw, name);
    }
    return [...found.values()].slice(0, 4);
  }

  function subtext(i) {
    const h = hits(i);
    return [impact(i), vendorProduct(i), h.length ? `hits ${h.join(", ")}` : ""].filter(Boolean).join(" · ");
  }

  // Score ring: filled to the score, colored by band.
  const scoreColor = (s) => (s >= 90 ? "#ff3b4f" : s >= 75 ? "#ff7a45" : s >= 55 ? "#ffb547" : "#7d8aa6");
  function ring(score, size) {
    const el = h("span", { class: `ring ${size}`, title: `Patch urgency ${score} of 100` }, h("b", {}, score));
    el.style.setProperty("--s", score);
    el.style.setProperty("--c", scoreColor(score));
    return el;
  }

  function card(i) {
    return h("article", { class: `card ${i.tier}`, "data-id": i.id },
      h("h3", {}, headline(i)),
      h("div", { class: "side" },
        ring(i.score, "lg"),
        h("span", { class: "tier-label" }, i.tier === "P1" ? "PATCH NOW" : "THIS WEEK"),
      ),
      h("div", { class: "sub" }, subtext(i),
        h("span", { class: "id" }, i.id)),
      h("div", { class: "tags" }, tags(i)),
    );
  }

  function line(i) {
    return h("li", { class: i.tier, "data-id": i.id },
      ring(i.score, "sm"),
      h("div", { class: "t" },
        h("div", { class: "lt" }, headline(i)),
        h("div", { class: "lm" },
          impact(i) ? h("span", {}, impact(i)) : null,
          h("span", { class: "nowrap id" }, i.id),
          tags(i, 3))),
    );
  }

  function row(i) {
    return h("li", { "data-id": i.id, class: "has-detail" },
      h("span", { class: `s ${i.tier}` }, i.score),
      h("span", { class: "id" }, i.id),
      h("span", { class: "t" }, i.nickname ? `${i.nickname} · ${stripVendor(i)}` : stripVendor(i)),
      h("span", { class: "v" }, i.exploitation === "confirmed" ? "Exploited" : i.cvss != null ? `CVSS ${i.cvss}` : ""),
    );
  }

  // Hide whatever doesn't fit its column and offer it behind "+N more" (More panel).
  function fitColumn(col, selector, btn) {
    const items = [...col.querySelectorAll(selector)];
    items.forEach((el) => (el.hidden = false));
    btn.hidden = true;
    const limit = col.getBoundingClientRect().bottom - 4;
    let hidden = 0;
    for (let k = items.length - 1; k >= 0; k--) {
      const last = items.filter((el) => !el.hidden).pop();
      const bottom = Math.max(last?.getBoundingClientRect().bottom || 0, btn.hidden ? 0 : btn.getBoundingClientRect().bottom);
      if (bottom <= limit) break;
      items[k].hidden = true;
      btn.hidden = false;
      btn.textContent = `+${++hidden} more`;
    }
  }
  function fit() {
    fitColumn(document.querySelector(".col-main"), ".card", $("overflow"));
    fitColumn(document.querySelector(".col-minor"), ".lines li", $("overflow-minor"));
  }
  addEventListener("resize", () => feed && fit());

  const TOP_N = 5;
  const MINOR_N = 12;
  let view = { now: [], week: [], later: [], outside: [], sigs: [] };

  function render() {
    if (!feed) return;
    buildMatchers();
    const visible = feed.items;
    view = { now: [], week: [], later: [], outside: [], sigs: [] };
    for (const i of visible) {
      if (!matchText(itemText(i))) view.outside.push(i);
      else view[{ P1: "now", P2: "week", P3: "later" }[i.tier]].push(i);
    }
    view.sigs = (feed.signals || []).map((sg) => [sg, matchText(`${sg.title} ${sg.text}`)]).filter(([, kw]) => kw);

    // Top 5 in large type (P1 first, then P2, each by score); the rest as small lines.
    const ranked = [...view.now, ...view.week];
    $("now").replaceChildren(...(ranked.length
      ? ranked.slice(0, TOP_N).map(card)
      : [h("div", { class: "empty" }, h("strong", {}, "Nothing to patch."), " Go do something proactive.")]));
    // Right column: the rest of P1/P2, then next-cycle items on your stack.
    // Capped so it stays a glance, not a list; everything else is in More.
    const minor = [...ranked.slice(TOP_N), ...view.later.filter((i) => i.title !== i.id)].slice(0, MINOR_N);
    $("week-list").replaceChildren(...minor.map(line));
    fit();

    baseTitle = view.now.length ? `(${view.now.length}) P1 · Threat Radar` : "Threat Radar";
    if (!titleTimer) document.title = baseTitle;
    renderStatus();
  }

  // Filter buttons: show one section at a time, or all of them.
  let moreFilter = "all";
  $("m-chips").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-f]");
    if (!b) return;
    moreFilter = b.dataset.f;
    renderMore();
  });
  function renderMore() {
    const counts = { now: view.now.length + view.week.length, sig: view.sigs.length, later: view.later.length, out: view.outside.length };
    $("m-chips").hidden = false;
    for (const b of $("m-chips").querySelectorAll("button")) {
      const f = b.dataset.f;
      b.setAttribute("aria-pressed", String(f === moreFilter));
      b.hidden = f !== "all" && !counts[f];
      const label = { all: "All", now: "Patch now", sig: "Early signals", later: "Next cycle", out: "Outside your stack" }[f];
      b.replaceChildren(label, f === "all" ? "" : h("span", { class: "n" }, counts[f]));
    }
    if (moreFilter !== "all" && !counts[moreFilter]) moreFilter = "all";
    const show = (f) => (moreFilter === "all" || moreFilter === f) && counts[f] > 0;
    $("m-now-wrap").hidden = !show("now");
    $("m-now").replaceChildren(...[...view.now, ...view.week].map(row));
    $("m-sig-wrap").hidden = !show("sig");
    $("m-sig").replaceChildren(...view.sigs.map(([sg, kw]) => h("li", {},
      h("a", { href: sg.url, target: "_blank", rel: "noopener" }, `⚡ ${sg.title}`),
      h("span", { class: "v" }, `${sg.source} · ${ago(sg.date)} · ${kw}`))));
    $("m-later-wrap").hidden = !show("later");
    $("m-later").replaceChildren(...view.later.map(row));
    $("m-out-wrap").hidden = !show("out");
    $("m-out-h").textContent = `Outside your stack (${view.outside.length})`;
    $("m-out").replaceChildren(...view.outside.map(row));
  }
  // --- search: every CVE in the feed, in or out of your stack, any tier ---
  const searchText = (i) => [i.id, i.nickname, i.title, i.vendor, i.product, ...(i.products || []),
    i.summary, impact(i), ...i.news.map((n) => n.title)].filter(Boolean).join(" ").toLowerCase();
  function runSearch() {
    const q = $("m-q").value.trim().toLowerCase();
    const on = !!q && !!feed;
    $("m-res-wrap").hidden = !on;
    for (const id of ["m-now-wrap", "m-sig-wrap", "m-later-wrap", "m-out-wrap", "m-chips"]) {
      if (on) $(id).hidden = true; // searching covers every section
    }
    if (!on) { $("m-glob-wrap").hidden = true; clearTimeout(globTimer); globSeq++; renderMore(); return; }
    scheduleGlobal($("m-q").value.trim());
    const terms = q.split(/\s+/);
    const hits = feed.items.filter((i) => { const t = searchText(i); return terms.every((w) => t.includes(w)); })
      .sort((a, b) => b.score - a.score);
    // News of attacks that don't name a CVE yet (early signals) are searchable too.
    const sigs = (feed.signals || []).filter((sg) => {
      const t = `${sg.title} ${sg.text || ""} ${sg.source}`.toLowerCase();
      return terms.every((w) => t.includes(w));
    });
    $("m-res-h").replaceChildren(`On your radar (${hits.length + sigs.length})`);
    $("m-res").replaceChildren(
      ...sigs.map((sg) => h("li", { class: "sig" },
        h("a", { href: sg.url, target: "_blank", rel: "noopener" }, `⚡ ${sg.title}`),
        h("span", { class: "v" }, `news, no CVE yet · ${sg.source} · ${ago(sg.date)}`))),
      ...hits.slice(0, 200).map(row),
      ...(hits.length + sigs.length ? [] : [h("li", { class: "empty" }, `Nothing on your radar matches “${$("m-q").value.trim()}”.`)]));
  }

  // Global search on NVD, below the local results. Runs once typing pauses (or on
  // Enter), at most two NVD requests per search, and holds off the stack sweep for a
  // moment so the two together stay inside NVD's 5-requests-per-30-seconds limit.
  let globTimer = 0, globSeq = 0, lastNvdSearch = 0;
  const globCache = new Map(), globalHits = new Map();
  function scheduleGlobal(q, now = false) {
    clearTimeout(globTimer);
    const wrap = $("m-glob-wrap");
    if (q.length < 3) { wrap.hidden = true; globSeq++; return; }
    wrap.hidden = false;
    if (globCache.has(q)) { showGlobal(q, globCache.get(q)); return; }
    globNote("Searching every CVE on NVD…");
    $("m-glob").replaceChildren();
    globTimer = setTimeout(() => runGlobal(q), now ? 0 : 900);
  }
  async function runGlobal(q) {
    const seq = ++globSeq;
    lastNvdSearch = Date.now();
    try {
      const res = await window.RadarFeed.lookup(q);
      globCache.set(q, res);
      if (seq === globSeq) showGlobal(q, res);
    } catch {
      if (seq === globSeq) globNote("NVD is busy right now. Press Enter to try again in a few seconds.");
    }
  }
  // Next 20 older matches: one more NVD request, appended to the list.
  async function showOlder(q, btn) {
    const res = globCache.get(q);
    if (!res) return;
    btn.disabled = true;
    btn.textContent = "Loading…";
    try {
      const older = await window.RadarFeed.lookup(q, res.items.length);
      res.items = [...res.items, ...older.items.filter((i) => !res.items.some((x) => x.id === i.id))];
      if ($("m-q").value.trim() === q) showGlobal(q, res);
    } catch {
      btn.disabled = false;
      btn.textContent = "NVD is busy. Try again";
    }
  }
  const globNote = (t) => $("m-glob-h").replaceChildren("All CVEs on NVD ", h("span", { class: "hint" }, t));
  function showGlobal(q, { total, items }) {
    for (const i of items) globalHits.set(i.id, i);
    const mine = new Map((feed?.items || []).map((i) => [i.id, i]));
    globNote(!total ? "no matches"
      : total > items.length ? `${total.toLocaleString()} matches, newest ${items.length} shown` : `${total} ${total === 1 ? "match" : "matches"}`);
    const more = total > items.length
      ? h("li", { class: "more-row" }, h("button", { type: "button", class: "link-btn", onclick: (e) => showOlder(q, e.currentTarget) }, "Show 20 more"))
      : null;
    $("m-glob").replaceChildren(...items.map((i) => row(mine.get(i.id) || i)), more,
      ...(total ? [] : [h("li", { class: "empty" }, `No CVE on NVD mentions “${q}”.`)]));
  }
  $("m-q").addEventListener("input", runSearch);
  $("m-q").addEventListener("keydown", (e) => {
    if (e.key === "Escape" && $("m-q").value) { e.preventDefault(); $("m-q").value = ""; runSearch(); }
    if (e.key === "Enter") { e.preventDefault(); globCache.delete($("m-q").value.trim()); scheduleGlobal($("m-q").value.trim(), true); }
  });

  const openMore = (query) => {
    $("m-q").value = typeof query === "string" ? query : "";
    renderMore();
    runSearch();
    if (!$("more").open) $("more").showModal();
    if (typeof query === "string") { $("m-q").focus(); $("m-q").select(); }
  };
  $("open-search").addEventListener("click", () => openMore(""));
  // "/" opens search from anywhere on the page, like most sites.
  document.addEventListener("keydown", (e) => {
    if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
    if (/^(INPUT|TEXTAREA)$/.test(document.activeElement?.tagName)) return;
    e.preventDefault();
    openMore("");
  });
  $("overflow").addEventListener("click", () => openMore());
  $("overflow-minor").addEventListener("click", () => openMore());
  $("close-more").addEventListener("click", () => $("more").close());

  function renderStatus() {
    const st = $("status");
    if (!feed) return;
    const min = (Date.now() - new Date(feed.generated)) / 6e4;
    const sw = window.RadarFeed.sweepProgress(stack);
    st.textContent = (building ? "updating from sources… · " : "") +
      `feed updated ${ago(feed.generated)} · ${feed.items.length} CVEs tracked` +
      (sw.done < sw.total ? ` · checking your stack, ${sw.done} of ${sw.total}` : "") +
      (feed.errors?.length ? ` · source errors: ${feed.errors.join("; ")}` : "");
    st.classList.toggle("stale", min > STALE_MIN || !!feed.errors?.length);
  }

  // --- feed: built in the browser (feed.js), cached so the page paints instantly ---
  let building = false;
  let sweepDirty = false;
  async function refresh(force = false, light = false) {
    if (building) return;
    if (!force && feed && Date.now() - new Date(feed.generated) < FEED_TTL) return;
    building = true;
    renderStatus();
    try {
      const next = await window.RadarFeed.build(feed, { light });
      if (!next.items.length && feed) {
        // Never swap a good feed for an empty one: that would read as "nothing urgent".
        feed.errors = [...next.errors, "no fresh data, showing last feed"];
      } else {
        feed = next;
        save(KEY_FEED, feed);
      }
    } catch (e) {
      if (feed) feed.errors = [`refresh failed: ${e.message}`];
    } finally {
      building = false;
    }
    render();
    checkAlerts();
    termLine("SYNC", `feed rebuilt: ${feed?.items.length || 0} CVEs tracked${feed?.errors?.length ? ` · ${feed.errors.length} source errors` : ""}`, "dim");
  }

  // --- alerts: pop up anything new on your stack ------------------------------
  const EXPLOIT_WORDS = /exploited|exploitation|zero[- ]day|0[- ]day|under attack|in the wild/i;
  let alerted = load(KEY_ALERTED, null); // { key: timestamp }, null until first run
  const hiddenNew = [];

  function reason(i) {
    if (i.kev) return `Exploited, patch by ${i.kev.due}`;
    if (i.exploitation === "confirmed") return "Exploitation confirmed by CISA";
    if (i.exploitation === "reported") return "Exploitation reported in the news";
    const n = new Set(i.news.map((x) => x.source)).size;
    return [i.cvss != null ? `CVSS ${i.cvss.toFixed(1)}` : null, n ? `${n} outlet${n > 1 ? "s" : ""}` : null].filter(Boolean).join(" · ");
  }

  function findings() {
    buildMatchers();
    const out = [];
    for (const i of feed.items) {
      if (i.tier !== "P1") continue;
      const kw = matchText(itemText(i));
      if (kw) out.push({ key: `${i.id}:${i.tier}`, tier: i.tier, id: i.id, title: headline(i), reason: reason(i), kw, escalated: !!alerted?.[`${i.id}:P2`] });
    }
    for (const sg of feed.signals || []) {
      if (!EXPLOIT_WORDS.test(sg.title)) continue; // only signals that say it's being exploited
      const kw = matchText(`${sg.title} ${sg.text}`);
      if (kw) out.push({ key: `sig:${sg.url}`, tier: "SIG", title: sg.title, reason: `${sg.source} · no CVE yet`, kw, url: sg.url });
    }
    return out;
  }

  // Mark everything current as seen without popping (first visit, or after a stack edit).
  function seedAlerts() {
    alerted = alerted || {};
    for (const f of findings()) alerted[f.key] ||= Date.now();
    save(KEY_ALERTED, alerted);
  }

  function checkAlerts() {
    if (!feed) return;
    if (alerted === null) {
      seedAlerts();
      toast({ tier: "INFO", title: "Watching your stack", reason: "New patch-now items will pop up here.", key: "info" });
      return;
    }
    for (const i of feed.items) if (i.tier === "P2") alerted[`${i.id}:P2`] ||= Date.now();
    const fresh = findings().filter((f) => !alerted[f.key]);
    for (const f of fresh) alerted[f.key] = Date.now();
    const cutoff = Date.now() - 45 * 864e5;
    for (const [k, t] of Object.entries(alerted)) if (t < cutoff) delete alerted[k];
    save(KEY_ALERTED, alerted);

    fresh.slice(0, 2).forEach(toast);
    if (fresh.length > 2) toast({ tier: "INFO", title: `+${fresh.length - 2} more new findings`, reason: "Open More to see them.", key: "more" });
    fresh.forEach(notifyDesktop);
    if (fresh.length && document.hidden) { hiddenNew.push(...fresh); flagTitle(); }
  }

  // Clicking an alert opens the full story: what it is, why it's urgent, where the fix is.
  function showFinding(f) {
    if (f.url) {
      const sg = (feed?.signals || []).find((x) => x.url === f.url);
      showSignal(sg || { title: f.title, url: f.url, source: "", date: new Date().toISOString(), text: f.reason });
      return;
    }
    const i = feed?.items.find((x) => x.id === f.id);
    if (i) showDetail(i); else openMore(f.id); // dropped out of the feed: fall back to search
  }

  // Date-only values ("2026-12-12", CISA due dates) are calendar days: don't shift them by time zone.
  const fmtDate = (iso) => {
    if (!iso) return "unknown";
    const d = /^\d{4}-\d{2}-\d{2}$/.test(iso) ? new Date(...iso.split("-").map((x, k) => +x - (k === 1 ? 1 : 0))) : new Date(iso);
    return d.toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" });
  };
  function exploitLine(i) {
    if (i.exploitation === "confirmed") return i.kev ? `Yes. CISA confirms attacks; patch by ${fmtDate(i.kev.due)}.` : "Yes. CISA confirms attacks.";
    if (i.exploitation === "reported") return "Reported in the news, not yet confirmed by CISA.";
    if (i.exploitation === "poc") return "Public proof-of-concept code exists. No confirmed attacks yet.";
    return "No known attacks yet.";
  }
  const ext = (href, text, cls = "") => h("a", { href, target: "_blank", rel: "noopener", class: cls }, text);

  // Share: on phones the system share sheet; on desktop, copy the link.
  const SHARE_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="18" cy="5" r="2.6"/><circle cx="6" cy="12" r="2.6"/><circle cx="18" cy="19" r="2.6"/><path d="M8.3 10.8l7.4-4.4M8.3 13.2l7.4 4.4"/></svg>';
  function shareBtn(target) {
    const btn = h("button", { type: "button", class: "ghost icon-btn share-btn", title: "Share a link to this", "aria-label": "Share" });
    btn.insertAdjacentHTML("afterbegin", SHARE_ICON);
    const label = h("span", { class: "share-done", "aria-live": "polite" });
    btn.append(label);
    btn.addEventListener("click", async () => {
      if (navigator.share && matchMedia("(pointer: coarse)").matches) {
        try { await navigator.share(target); } catch { /* closed the share sheet */ }
        return;
      }
      try {
        await navigator.clipboard.writeText(target.url);
        label.textContent = "Link copied";
      } catch {
        label.textContent = "Couldn't copy";
      }
      btn.classList.add("done");
      clearTimeout(btn.t);
      btn.t = setTimeout(() => { btn.classList.remove("done"); label.textContent = ""; }, 1800);
    });
    return btn;
  }
  // A shared link is the radar page with the CVE ID after "#".
  const shareUrl = (id) => `${location.origin}${location.pathname}#${id}`;

  function openDetail(share, ...kids) {
    const d = $("detail");
    d.replaceChildren(
      h("div", { class: "detail-tools" },
        share ? shareBtn(share) : null,
        h("button", { type: "button", class: "ghost", "aria-label": "Close", onclick: () => d.close() }, "Close")),
      ...kids.filter(Boolean)); // sections with nothing to show are passed as null
    if (!d.open) d.showModal();
    d.scrollTop = 0;
  }

  // CVSS vector parts, explained in plain language on hover (CVSS 3.x and 4.0).
  const CIA = (verb) => ({ H: `High: attacker can ${verb} all data`, L: `Low: attacker can ${verb} some data`, N: "None" });
  const CVSS_PARTS = {
    AV: ["Attack Vector", { N: "Network: exploitable remotely over the network", A: "Adjacent: attacker must be on the same local network", L: "Local: needs local access, or a user opening a file", P: "Physical: needs hands on the device" }],
    AC: ["Attack Complexity", { L: "Low: works reliably, no special conditions", H: "High: only works under conditions the attacker can't control" }],
    AT: ["Attack Requirements", { N: "None: no special setup on the target", P: "Present: the target must be in a specific state or setup" }],
    PR: ["Privileges Required", { N: "None: no login needed", L: "Low: needs a basic user account", H: "High: needs admin-level access" }],
    UI: ["User Interaction", { N: "None: nobody has to click anything", R: "Required: a user must act (open a file, click a link)", P: "Passive: a user only has to do something normal, like view a page", A: "Active: a user must deliberately do something" }],
    S: ["Scope", { U: "Unchanged: impact stays inside the vulnerable component", C: "Changed: can reach beyond it, such as from an app into the host" }],
    C: ["Confidentiality", CIA("read")],
    I: ["Integrity", CIA("change")],
    A: ["Availability", { H: "High: attacker can take it down completely", L: "Low: attacker can degrade it", N: "None" }],
    VC: ["Confidentiality (this system)", CIA("read")],
    VI: ["Integrity (this system)", CIA("change")],
    VA: ["Availability (this system)", { H: "High: can take it down completely", L: "Low: can degrade it", N: "None" }],
    SC: ["Confidentiality (other systems)", CIA("read")],
    SI: ["Integrity (other systems)", CIA("change")],
    SA: ["Availability (other systems)", { H: "High: can take them down", L: "Low: can degrade them", N: "None" }],
    E: ["Exploit Maturity", { X: "Not defined", U: "Unproven / unreported: no known exploit code", P: "Proof of concept: demo exploit code exists", F: "Functional: working exploit code exists", H: "High: reliable exploit widely available", A: "Attacked: exploitation reported in the wild" }],
    RL: ["Remediation Level", { X: "Not defined", O: "Official fix: the vendor has released a patch", T: "Temporary fix: an interim hotfix exists", W: "Workaround: an unofficial mitigation exists", U: "Unavailable: no fix yet" }],
    RC: ["Report Confidence", { X: "Not defined", U: "Unknown: reports conflict", R: "Reasonable: details are credible but not fully confirmed", C: "Confirmed: the vendor acknowledges the bug" }],
  };
  // One hover card for the whole Severity row, NVD style: score, rating, then every
  // vector part with its full name and a plain-language meaning.
  // CVSS 3.x subscores, computed from the vector the same way NVD does.
  function subscores(vec) {
    if (!/^CVSS:3/.test(vec || "")) return null;
    const m = Object.fromEntries(vec.split("/").slice(1).map((p) => p.split(":")));
    const changed = m.S === "C";
    const W = {
      AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: { L: 0.77, H: 0.44 },
      PR: { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }, UI: { N: 0.85, R: 0.62 },
      CIA: { H: 0.56, L: 0.22, N: 0 },
    };
    const w = (k, t = k) => W[t][m[k]];
    if ([w("AV"), w("AC"), w("PR"), w("UI"), w("C", "CIA"), w("I", "CIA"), w("A", "CIA")].some((x) => x == null)) return null;
    const iss = 1 - (1 - w("C", "CIA")) * (1 - w("I", "CIA")) * (1 - w("A", "CIA"));
    const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
    const expl = 8.22 * w("AV") * w("AC") * w("PR") * w("UI");
    const up = (x) => Math.ceil(Math.round(x * 100000) / 10000) / 10;
    return { impact: Math.max(0, up(impact)), expl: up(expl) };
  }
  const rating = (x) => (x >= 9 ? "Critical" : x >= 7 ? "High" : x >= 4 ? "Medium" : x > 0 ? "Low" : "None");
  function severity(i) {
    if (i.cvss == null) return "not scored yet";
    const ver = i.vector?.match(/^CVSS:([\d.]+)/)?.[1];
    const parts = i.vector ? i.vector.replace(/^CVSS:[\d.]+\//, "").split("/") : [];
    const card = h("div", { class: "hovercard", role: "tooltip" },
      h("div", { class: "hc-head" }, `CVSS ${ver || ""} severity and metrics`),
      h("div", { class: "hc-sub" }, "Scored by the CVE's publisher, usually the vendor."),
      (() => {
        const sub = subscores(i.vector);
        const rows = [["Base score", `${i.cvss.toFixed(1)} ${rating(i.cvss).toUpperCase()}`]];
        if (sub) rows.push(["Impact score", `${sub.impact.toFixed(1)}`, "how much damage, 0–6"], ["Exploitability score", `${sub.expl.toFixed(1)}`, "how easy to attack, 0–3.9"]);
        return h("dl", { class: "hc-grid hc-scores" }, ...rows.flatMap(([k, v, why]) =>
          [h("dt", {}, k), h("dd", {}, h("b", {}, v), why ? h("span", { class: "hc-why" }, ` · ${why}`) : "")]));
      })(),
      parts.length ? h("dl", { class: "hc-grid" }, ...parts.flatMap((part) => {
        const [m, v] = part.split(":");
        const def = CVSS_PARTS[m];
        const [val, ...why] = (def?.[1][v] || v).split(": ");
        return [h("dt", {}, def ? `${def[0]} (${m})` : m),
          h("dd", {}, h("b", {}, val.toUpperCase()), why.length ? h("span", { class: "hc-why" }, ` · ${why.join(": ")}`) : "")];
      })) : null);
    const row = h("span", { class: "sev" }, `CVSS ${i.cvss.toFixed(1)}`, parts.length ? ` · ${parts.join("/")}` : "");
    const show = () => {
      const d = $("detail");
      d.append(card);
      const r = row.getBoundingClientRect();
      const w = Math.min(460, innerWidth - 24);
      card.style.width = `${w}px`;
      card.style.left = `${Math.max(12, Math.min(r.left, innerWidth - w - 12))}px`;
      const below = r.bottom + 8, hgt = card.offsetHeight;
      card.style.top = `${below + hgt < innerHeight - 8 ? below : Math.max(8, r.top - hgt - 8)}px`;
    };
    row.addEventListener("mouseenter", show);
    row.addEventListener("mouseleave", () => card.remove());
    return row;
  }

  // Long descriptions show their first ~300 characters and a Read more button.
  const SUMMARY_SHORT = 300;
  function summaryBlock(text) {
    if (!text) return null;
    if (text.length <= SUMMARY_SHORT + 40) return h("p", { class: "detail-summary" }, text);
    const short = text.slice(0, SUMMARY_SHORT).replace(/\s\S*$/, "") + "…";
    const body = h("span", {}, short);
    // One way: once the full text is showing, the button goes away.
    const btn = h("button", { type: "button", class: "link-btn" }, "Read more");
    btn.addEventListener("click", () => { body.textContent = text; btn.remove(); });
    return h("p", { class: "detail-summary" }, body, " ", btn);
  }

  function showDetail(i) {
    const facts = [
      ["CVE", ext(linkFor(i), i.id, "id")],
      ["Affects", vendorProduct(i) || "not stated yet"],
      ["Impact", impact(i) || "see description"],
      ["Exploited", exploitLine(i)],
      ["Severity", severity(i)],
      ["EPSS", i.epss != null ? `${i.epss < 0.01 ? "<1" : Math.round(i.epss * 100)}% chance of exploitation in the next 30 days` : "not scored yet"],
      ["Published", i.published ? `${fmtDate(i.published)} · ${ago(i.published)}` : fmtDate(i.published)],
    ];
    openDetail({ title: `${i.title} (${i.id})`, text: `${i.title} (${i.id})`, url: shareUrl(i.id) },
      h("div", { class: `detail-head ${i.tier}` },
        ring(i.score, "lg"),
        h("div", {},
          h("div", { class: "tier-label" }, i.tier === "P1" ? "PATCH NOW" : i.tier === "P2" ? "THIS WEEK" : "NEXT CYCLE"),
          h("h2", {}, headline(i)))),
      h("div", { class: "tags" }, tags(i)),
      summaryBlock(i.summary),
      h("dl", { class: "facts" }, ...facts.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
      timeline(i),
      h("div", { class: "detail-actions" },
        i.fix ? ext(i.fix, "Patch / advisory ↗", "primary btn") : null,
        ext(linkFor(i), "CVE details ↗", "ghost btn")),
      i.news.length ? h("h3", { class: "section-h" }, `In the news (${i.news.length})`) : null,
      i.news.length ? h("ul", { class: "rows sig" }, ...i.news.map((n) => h("li", {},
        ext(n.url, n.title), h("span", { class: "v" }, `${n.source} · ${ago(n.date)}`)))) : null,
    );
  }

  // When it was disclosed, first reported exploited, confirmed by CISA, due, and first seen here.
  // "First attack report" is the earliest headline in the last 7 days saying it's exploited;
  // the true first exploitation date is rarely public.
  const fmtWhen = (iso) => (/^\d{4}-\d{2}-\d{2}$/.test(iso) ? fmtDate(iso)
    : `${fmtDate(iso)}, ${new Date(iso).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`);
  function timeline(i) {
    const ev = [];
    if (i.published) ev.push([i.published, "Disclosed", "CVE published"]);
    if (i.first_attack) ev.push([i.first_attack.date, "First attack report", ext(i.first_attack.url, i.first_attack.source)]);
    if (i.kev?.added) ev.push([i.kev.added, "CISA confirms exploitation", "added to its known-exploited list"]);
    if (i.kev?.due) ev.push([i.kev.due, "Patch deadline", "CISA due date for US agencies"]);
    if (!ev.length) return null;
    const key = (d) => (/^\d{4}-\d{2}-\d{2}$/.test(d) ? `${d}T12:00` : d); // date-only: midday, local
    ev.sort((a, b) => new Date(key(a[0])) - new Date(key(b[0])));
    const future = (d) => new Date(key(d)) > Date.now();
    return h("div", {},
      h("h3", { class: "section-h" }, "Timeline"),
      h("ol", { class: "timeline" }, ...ev.map(([d, what, note]) => h("li", { class: future(d) ? "future" : "" },
        h("span", { class: "when" }, fmtWhen(d)),
        h("span", { class: "what" }, what),
        h("span", { class: "note" }, note,
          !/^\d{4}-\d{2}-\d{2}$/.test(d) && !future(d) ? ` · ${ago(d)}` : "",
          /^\d{4}-\d{2}-\d{2}$/.test(d) && future(d) ? ` · in ${Math.ceil((new Date(key(d)) - Date.now()) / 864e5)}d` : "")))));
  }

  // Click anywhere on an item (except its links and buttons) to open its details.
  // Selecting text to copy doesn't count as a click.
  document.addEventListener("click", (e) => {
    const el = e.target.closest(".card[data-id], .lines li[data-id], .rows li[data-id]");
    if (!el || e.target.closest("a, button") || String(getSelection()).trim()) return;
    const i = feed?.items.find((x) => x.id === el.dataset.id) || globalHits.get(el.dataset.id);
    if (i) showDetail(i);
  });

  // Click outside a panel (on the dimmed backdrop) to close it. Not the Stack
  // editor: an accidental click there would throw away unsaved edits.
  for (const id of ["detail", "more"]) {
    const d = $(id);
    d.addEventListener("click", (e) => {
      if (e.target !== d) return; // clicks inside land on child elements
      const r = d.getBoundingClientRect();
      const inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
      if (!inside) d.close();
    });
  }

  function showSignal(sg) {
    openDetail(sg.url ? { title: sg.title, text: sg.title, url: sg.url } : null,
      h("div", { class: "detail-head SIG" },
        h("div", {},
          h("div", { class: "tier-label" }, "EARLY SIGNAL · NO CVE YET"),
          h("h2", {}, sg.title))),
      sg.text ? h("p", { class: "detail-summary" }, sg.text) : null,
      h("dl", { class: "facts" },
        h("dt", {}, "Source"), h("dd", {}, [sg.source, ago(sg.date)].filter(Boolean).join(" · "))),
      h("div", { class: "detail-actions" }, ext(sg.url, "Read the article ↗", "primary btn")),
    );
  }

  function toast(f) {
    const label = { P1: f.escalated ? "ESCALATED · PATCH NOW" : "NEW · PATCH NOW", SIG: "EARLY SIGNAL", INFO: "" }[f.tier];
    const close = (e) => { e?.stopPropagation(); el.classList.add("out"); setTimeout(() => el.remove(), 250); };
    const el = h("div", { class: `toast ${f.tier}`, role: "alert", onclick: () => { showFinding(f); if (f.tier !== "INFO") close(); } },
      h("button", { type: "button", class: "x", "aria-label": "Dismiss", onclick: close }, "×"),
      label ? h("div", { class: "toast-label" }, label, f.kw ? h("span", {}, ` · ${f.kw}`) : null) : null,
      h("div", { class: "toast-title" }, f.title),
      h("div", { class: "toast-reason" }, f.reason),
    );
    $("toasts").append(el);
    if (f.tier === "INFO") setTimeout(close, 8000); // info fades; real findings stay until you act
  }

  function notifyDesktop(f) {
    if (!load(KEY_NOTIFY, true) || !("Notification" in window) || Notification.permission !== "granted") return;
    if (!document.hidden) return; // the on-page popup covers it
    const n = new Notification(`${f.tier === "SIG" ? "Early signal" : f.tier}: ${f.title}`, { body: `${f.reason} · your stack: ${f.kw}`, tag: f.key });
    n.onclick = () => { window.focus(); showFinding(f); n.close(); };
  }

  let titleTimer = null;
  function flagTitle() {
    if (titleTimer) return;
    let on = false;
    titleTimer = setInterval(() => {
      on = !on;
      document.title = on ? `⚠ ${hiddenNew.length} new · Threat Radar` : baseTitle;
    }, 1200);
  }
  document.addEventListener("visibilitychange", () => {
    if (document.hidden || !titleTimer) return;
    clearInterval(titleTimer);
    titleTimer = null;
    hiddenNew.length = 0;
    document.title = baseTitle;
  });

  // Desktop alerts are on by default; the browser still asks the user once.
  // Phone browsers can't show page notifications (Android needs a service worker,
  // iOS only allows them for installed apps), so don't offer them there.
  const notifySupported = "Notification" in window && !matchMedia("(pointer: coarse)").matches;
  function renderNotifyBtn() {
    const btn = $("notify");
    const wanted = load(KEY_NOTIFY, true);
    const perm = notifySupported ? Notification.permission : "denied";
    const on = wanted && perm === "granted";
    btn.textContent = perm === "denied" && wanted ? "Desktop alerts: blocked" : `Desktop alerts: ${on ? "on" : "off"}`;
    btn.title = perm === "denied" && wanted
      ? "Your browser blocks notifications for this site. Allow them in the site settings (padlock icon in the address bar)."
      : on ? "Click to turn desktop alerts off." : "Click to turn desktop alerts on.";
    btn.classList.toggle("on", on);
  }
  async function askNotify() {
    if (!notifySupported || Notification.permission !== "default" || !load(KEY_NOTIFY, true)) return;
    try { await Notification.requestPermission(); } catch { /* browser refused to prompt */ }
    renderNotifyBtn();
  }
  $("notify").addEventListener("click", async () => {
    if (!notifySupported) return;
    if (load(KEY_NOTIFY, true) && Notification.permission === "granted") save(KEY_NOTIFY, false);
    else { save(KEY_NOTIFY, true); await askNotify(); }
    renderNotifyBtn();
  });
  // Browsers hide or block permission prompts that aren't tied to a click (Edge shows only a
  // bell icon), so offer a button instead, once, until the browser has an answer.
  if (notifySupported && Notification.permission === "default" && load(KEY_NOTIFY, true)) {
    const close = () => { el.classList.add("out"); setTimeout(() => el.remove(), 250); };
    const el = h("div", { class: "toast ASK", role: "dialog", "aria-label": "Turn on desktop alerts" },
      h("span", {}, "Show alerts for new CVEs"),
      h("button", { type: "button", class: "primary", onclick: async () => { close(); await askNotify(); } }, "Turn on"),
      h("button", { type: "button", class: "x", "aria-label": "Not now", title: "Not now", onclick: close }, "×"),
    );
    $("toasts").append(el);
  }
  $("refresh").addEventListener("click", () => {
    const btn = $("refresh");
    btn.classList.add("spin");
    Promise.resolve(refresh(true)).finally(() => btn.classList.remove("spin"));
  });

  // --- settings -------------------------------------------------------------
  const dlg = $("settings");
  $("open-settings").addEventListener("click", () => {
    $("stack").value = stack.join("\n");
    dlg.showModal();
  });
  $("save").addEventListener("click", () => {
    stack = $("stack").value.split("\n").map((l) => l.trim().toLowerCase()).filter(Boolean);
    save(KEY_STACK, stack);
    dlg.close();
    render();
    seedAlerts(); // a stack edit should not flood you with popups for old items
  });
  $("cancel").addEventListener("click", () => dlg.close());

  // --- style: Night (default) or Terminal ------------------------------------
  // Terminal: green phosphor on black, scanlines, and a live log tail in the footer
  // (feed events replayed line by line, plus real sweep and sync events). Desktop
  // only: the button sits in the footer, which phones don't show.
  const KEY_STYLE = "radar.style";
  const SKY = {
    night: { line: "110,231,255", packet: "255,181,71", red: "255,93,93", fw: "255,140,110", star: "220,230,255", fill: "rgba(8,12,24,0.92)", linkA: 0.11 },
    term: { line: "51,255,102", packet: "180,255,120", red: "255,70,70", fw: "255,176,0", star: "120,255,160", fill: "rgba(0,8,2,0.94)", linkA: 0.14 },
  };
  let skyPal = SKY.night;
  let termOn = false;
  function applyStyle(style) {
    termOn = style === "term";
    document.body.classList.toggle("term", termOn);
    skyPal = SKY[termOn ? "term" : "night"];
    $("style-btn").textContent = termOn ? "☾ Night" : ">_ Terminal";
    if (termOn) termBoot();
  }
  $("style-btn").addEventListener("click", () => {
    const next = termOn ? "night" : "term";
    save(KEY_STYLE, next);
    applyStyle(next);
  });

  // The log tail: newest line at the bottom, older ones scroll up and out.
  const TERM_KEEP = 30;
  const cell = (t, n) => String(t ?? "").slice(0, n).padEnd(n);
  const clockNow = () => new Date().toLocaleTimeString([], { hour12: false });
  function termLine(tag, text, cls = "") {
    if (!termOn) return;
    const box = $("termlog");
    box.append(h("span", { class: `tl ${cls}` }, h("i", {}, clockNow()), " ", h("b", {}, cell(tag, 6)), text));
    while (box.childElementCount > TERM_KEEP) box.firstElementChild.remove();
  }
  let termBooted = false;
  function termBoot() {
    if (termBooted) return;
    termBooted = true;
    termLine("SYS", "threat-radar :: tty1 :: session start", "dim");
    termLine("SYS", `stack loaded: ${stack.length} keywords (local only, never sent)`, "dim");
    if (feed) termLine("SYNC", `feed cached: ${feed.items.length} CVEs, ${feed.signals?.length || 0} early signals`, "dim");
  }
  // Replay the feed: about one event every 2 s, highest urgency first, round and round.
  let replayAt = 0;
  function replayLine() {
    if (!termOn || !feed?.items.length) return;
    const pool = [...feed.items.slice(0, 60), ...(feed.signals || []).slice(0, 10).map((sg) => ({ sig: sg }))];
    const e = pool[replayAt++ % pool.length];
    if (e.sig) return termLine("SIGNAL", `⚡ ${e.sig.source} › ${e.sig.title.slice(0, 90)}`, "P2");
    const who = cell(real(vendorProduct(e)) || e.nickname || e.title, 22);
    const kind = Math.random();
    if (e.kev && kind < 0.35) return termLine("KEV", `${cell(e.id, 16)} ${who} exploited · patch by ${e.kev.due || "?"}`, "P1");
    if (e.news.length && kind < 0.6) {
      const n = e.news[(Math.random() * e.news.length) | 0];
      return termLine("INTEL", `${cell(e.id, 16)} ${n.source} › ${n.title.slice(0, 80)}`, e.tier);
    }
    termLine("NVD", `${cell(e.id, 16)} ${who} cvss=${cell(e.cvss ?? "--", 4)} epss=${cell(e.epss != null ? `${Math.round(e.epss * 100)}%` : "--", 4)} ${cell(`[${e.tier}]`, 5)} score=${e.score}`, e.tier);
  }
  setInterval(() => { if (Math.random() < 0.75) replayLine(); }, 1500);
  // Real events from the background: firewall drops (throttled), sweeps, syncs.
  let lastDropLog = 0;
  function onFirewallDrop() {
    if (!termOn || Date.now() - lastDropLog < 6000) return;
    lastDropLog = Date.now();
    const oct = () => (Math.random() * 255) | 0;
    termLine("FW", `DROP in=wan src=${20 + ((Math.random() * 180) | 0)}.${oct()}.${oct()}.${oct()} dst=10.0.${(Math.random() * 9) | 0}.${oct()} proto=TCP dpt=${[22, 443, 3389, 445, 8443][(Math.random() * 5) | 0]}`, "P1");
  }
  let lastSweptKey = "";
  function logSweep() {
    if (!termOn) return;
    const kw = load("radar.sweep", {});
    const [key, e] = Object.entries(kw).sort((a, b) => b[1].at - a[1].at)[0] || [];
    if (!key || key === lastSweptKey) return;
    lastSweptKey = key;
    termLine("SWEEP", `nvd keyword="${key}" → ${e.ids.length} critical/exploited in 14d`, e.ids.length ? "P2" : "dim");
  }

  // --- background: a live network map ----------------------------------------
  // Routers, switches and firewalls in fixed spots, wired into one network.
  // Packets hop across several devices; each device blinks as one passes.
  // Some packets are hostile (red): a firewall on their path drops them.
  function sky() {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const c = $("sky"), ctx = c.getContext("2d");
    let w, hgt, dpr, stars, nodes, adj, packets = [], drops = [], last = 0;


    function init() {
      dpr = Math.min(devicePixelRatio || 1, 2);
      w = c.width = innerWidth * dpr;
      hgt = c.height = innerHeight * dpr;
      const area = innerWidth * innerHeight;
      stars = Array.from({ length: Math.round(area / 6000) }, () => ({
        x: Math.random() * w, y: Math.random() * hgt,
        r: Math.random() * 0.9 * dpr + 0.2, a: Math.random() * 0.35 + 0.08, t: Math.random() * 6.28,
      }));
      // Spread devices out: random spots, but never crowded.
      const want = Math.max(12, Math.round(area / 36000)), gap = 105 * dpr;
      nodes = [];
      for (let tries = 0; nodes.length < want && tries < want * 60; tries++) {
        const x = 30 * dpr + Math.random() * (w - 60 * dpr), y = 30 * dpr + Math.random() * (hgt - 60 * dpr);
        if (nodes.every((n) => Math.hypot(n.x - x, n.y - y) > gap)) nodes.push({ x, y, hit: -1e9 });
      }
      for (const n of nodes) {
        const r = Math.random();
        n.type = r < 0.16 ? "fw" : r < 0.46 ? "router" : "switch";
      }
      // Wire them: a spanning tree (everything reachable) plus a few short extra links.
      adj = nodes.map(() => new Set());
      const link = (a, b) => { adj[a].add(b); adj[b].add(a); };
      const inTree = new Set([0]);
      while (inTree.size < nodes.length) {
        let best = null;
        for (const a of inTree) for (let b = 0; b < nodes.length; b++) {
          if (inTree.has(b)) continue;
          const d = Math.hypot(nodes[a].x - nodes[b].x, nodes[a].y - nodes[b].y);
          if (!best || d < best[2]) best = [a, b, d];
        }
        link(best[0], best[1]); inTree.add(best[1]);
      }
      nodes.forEach((n, a) => {
        if (adj[a].size >= 3 || Math.random() < 0.5) return;
        const near = nodes.map((m, b) => [b, Math.hypot(m.x - n.x, m.y - n.y)])
          .filter(([b, d]) => b !== a && !adj[a].has(b) && d < 220 * dpr).sort((p, q) => p[1] - q[1]);
        if (near[0]) link(a, near[0][0]);
      });
      packets = []; drops = [];
    }

    // Network-diagram symbols, drawn small and faint.
    function arrow(x1, y1, x2, y2, s) {
      const ang = Math.atan2(y2 - y1, x2 - x1), hd = s * 0.38;
      ctx.moveTo(x1, y1); ctx.lineTo(x2, y2);
      ctx.moveTo(x2, y2); ctx.lineTo(x2 - hd * Math.cos(ang - 0.6), y2 - hd * Math.sin(ang - 0.6));
      ctx.moveTo(x2, y2); ctx.lineTo(x2 - hd * Math.cos(ang + 0.6), y2 - hd * Math.sin(ang + 0.6));
    }
    function device(n, now) {
      const s = 8 * dpr, glow = Math.max(0, 1 - (now - n.hit) / 700);
      const col = n.type === "fw" ? skyPal.fw : skyPal.line;
      const alpha = 0.3 + 0.55 * glow;
      if (glow > 0) {
        ctx.fillStyle = `rgba(${col},${0.12 * glow})`;
        ctx.beginPath(); ctx.arc(n.x, n.y, s * 2.4, 0, 6.28); ctx.fill();
      }
      ctx.fillStyle = skyPal.fill;
      ctx.strokeStyle = `rgba(${col},${alpha})`;
      ctx.lineWidth = dpr;
      ctx.beginPath();
      if (n.type === "router") {
        // circle with arrows: two in, two out
        ctx.arc(n.x, n.y, s, 0, 6.28); ctx.fill(); ctx.stroke();
        ctx.beginPath();
        const k = s * 0.32, e = s * 0.78;
        arrow(n.x, n.y - k, n.x, n.y - e, s); arrow(n.x, n.y + k, n.x, n.y + e, s);
        arrow(n.x - e, n.y, n.x - k, n.y, s); arrow(n.x + e, n.y, n.x + k, n.y, s);
        ctx.stroke();
      } else if (n.type === "switch") {
        // box with opposing arrows
        const bw = s * 2.3, bh = s * 1.3;
        ctx.roundRect(n.x - bw / 2, n.y - bh / 2, bw, bh, 2 * dpr); ctx.fill(); ctx.stroke();
        ctx.beginPath();
        arrow(n.x - bw * 0.3, n.y - bh * 0.2, n.x + bw * 0.3, n.y - bh * 0.2, s * 0.9);
        arrow(n.x + bw * 0.3, n.y + bh * 0.2, n.x - bw * 0.3, n.y + bh * 0.2, s * 0.9);
        ctx.stroke();
      } else {
        // brick wall
        const bw = s * 2.1, bh = s * 1.6, x0 = n.x - bw / 2, y0 = n.y - bh / 2;
        ctx.rect(x0, y0, bw, bh); ctx.fill(); ctx.stroke();
        ctx.beginPath();
        for (let r = 1; r < 3; r++) { ctx.moveTo(x0, y0 + (bh * r) / 3); ctx.lineTo(x0 + bw, y0 + (bh * r) / 3); }
        for (let r = 0; r < 3; r++) {
          const off = r % 2 ? bw / 4 : bw / 2;
          for (let x = x0 + off; x < x0 + bw - 1; x += bw / 2) { ctx.moveTo(x, y0 + (bh * r) / 3); ctx.lineTo(x, y0 + (bh * (r + 1)) / 3); }
        }
        ctx.stroke();
      }
    }

    // A packet walks 2–6 hops from a random device, never straight back.
    function spawn() {
      const start = (Math.random() * nodes.length) | 0;
      const path = [start];
      const hops = 2 + ((Math.random() * 5) | 0);
      for (let k = 0; k < hops; k++) {
        const cur = path[path.length - 1], prev = path[path.length - 2];
        const next = [...adj[cur]].filter((b) => b !== prev);
        if (!next.length) break;
        path.push(next[(Math.random() * next.length) | 0]);
      }
      if (path.length < 2) return;
      packets.push({ path, leg: 0, p: 0, bad: Math.random() < 0.18 });
      nodes[start].hit = performance.now();
    }

    function frame(now) {
      const dt = Math.min(64, now - (last || now)); last = now;
      ctx.clearRect(0, 0, w, hgt);
      for (const st of stars) {
        ctx.fillStyle = `rgba(${skyPal.star},${st.a * (0.75 + 0.25 * Math.sin(now / 1400 + st.t))})`;
        ctx.fillRect(st.x, st.y, st.r, st.r);
      }
      // links
      ctx.lineWidth = dpr * 0.7;
      ctx.strokeStyle = `rgba(${skyPal.line},${skyPal.linkA})`;
      ctx.beginPath();
      adj.forEach((set, a) => set.forEach((b) => {
        if (b < a) return;
        ctx.moveTo(nodes[a].x, nodes[a].y); ctx.lineTo(nodes[b].x, nodes[b].y);
      }));
      ctx.stroke();

      if (Math.random() < 0.025 && packets.length < 7) spawn();
      const speed = 0.085 * dpr * dt; // px per frame
      packets = packets.filter((pk) => {
        const a = nodes[pk.path[pk.leg]], b = nodes[pk.path[pk.leg + 1]];
        pk.p += speed / Math.max(1, Math.hypot(b.x - a.x, b.y - a.y));
        if (pk.p < 1) return true;
        b.hit = now;
        if (pk.bad && b.type === "fw") { drops.push({ x: b.x, y: b.y, t: now }); onFirewallDrop(); return false; }
        pk.leg++; pk.p = 0;
        return pk.leg < pk.path.length - 1;
      });
      for (const pk of packets) {
        const a = nodes[pk.path[pk.leg]], b = nodes[pk.path[pk.leg + 1]];
        const x = a.x + (b.x - a.x) * pk.p, y = a.y + (b.y - a.y) * pk.p;
        const len = Math.hypot(b.x - a.x, b.y - a.y) || 1, tail = Math.min(pk.p * len, 22 * dpr);
        const tx = x - ((b.x - a.x) / len) * tail, ty = y - ((b.y - a.y) / len) * tail;
        const col = pk.bad ? skyPal.red : skyPal.packet;
        const g = ctx.createLinearGradient(tx, ty, x, y);
        g.addColorStop(0, `rgba(${col},0)`); g.addColorStop(1, `rgba(${col},0.7)`);
        ctx.strokeStyle = g; ctx.lineWidth = 1.6 * dpr;
        ctx.beginPath(); ctx.moveTo(tx, ty); ctx.lineTo(x, y); ctx.stroke();
        ctx.fillStyle = `rgba(${col},0.95)`;
        const q = 2.2 * dpr;
        ctx.fillRect(x - q, y - q, q * 2, q * 2);
      }
      for (const n of nodes) device(n, now);
      // blocked at the firewall: a red ring
      drops = drops.filter((d) => now - d.t < 900);
      for (const d of drops) {
        const k = (now - d.t) / 900;
        ctx.strokeStyle = `rgba(${skyPal.red},${0.6 * (1 - k)})`; ctx.lineWidth = 1.4 * dpr;
        ctx.beginPath(); ctx.arc(d.x, d.y, (12 + 16 * k) * dpr, 0, 6.28); ctx.stroke();
      }
      if (!document.hidden) requestAnimationFrame(frame);
    }
    init();
    addEventListener("resize", init);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) { last = 0; requestAnimationFrame(frame); } });
    requestAnimationFrame(frame);
  }

  // --- shared links: /radar/#CVE-2026-12345 opens that CVE's details -----------
  const hashId = () => (decodeURIComponent(location.hash.slice(1)).match(/^CVE-\d{4}-\d{4,}$/i) || [""])[0].toUpperCase();
  let wanted = hashId();
  // final: the feed is as fresh as it gets, so a CVE still missing isn't on this radar.
  function openFromLink(final) {
    if (!wanted) return;
    const i = feed?.items.find((x) => x.id === wanted);
    if (i) { showDetail(i); wanted = ""; return; }
    if (!final) return;
    const id = wanted;
    wanted = "";
    lastNvdSearch = Date.now();
    window.RadarFeed.lookup(id)
      .then((res) => { if (res.items[0]) { globalHits.set(id, res.items[0]); showDetail(res.items[0]); } else notOnRadar(id); })
      .catch(() => notOnRadar(id));
  }
  function notOnRadar(id) {
    openDetail(null,
      h("div", { class: "detail-head" }, h("div", {},
        h("div", { class: "tier-label" }, "SHARED LINK"),
        h("h2", {}, id))),
      h("p", { class: "detail-summary" },
        "NVD couldn't be reached, or has no record of this CVE yet."),
      h("div", { class: "detail-actions" },
        ext(`https://nvd.nist.gov/vuln/detail/${id}`, "CVE details ↗", "btn")));
  }
  addEventListener("hashchange", () => { wanted = hashId(); openFromLink(true); });

  // --- boot -----------------------------------------------------------------
  tick();
  setInterval(tick, 1000);
  // the moon is decoration: paint it after the cards are on screen
  setTimeout(() => drawMoon(new Date()), 0);
  renderNotifyBtn();
  feed = load(KEY_FEED, null);
  applyStyle(load(KEY_STYLE, "night"));
  if (feed) { render(); openFromLink(false); }
  refresh().then(() => openFromLink(true));
  setInterval(() => {
    // cheap check: full rebuild once the feed is 15 min old, light rebuild after a sweep hit
    if (sweepDirty && !building) { sweepDirty = false; refresh(true, true); } else refresh();
  }, 60 * 1000);
  // Stack sweep: one NVD keyword search whenever NVD's rate limit leaves room
  // (feed.js keeps two of its five slots per 30 s free for refreshes and searches).
  // New finds show up within a few seconds instead of at the next minute's check.
  let sweeping = false, lastSweepRender = 0;
  setInterval(async () => {
    if (building || sweeping || document.hidden) return;
    sweeping = true;
    try {
      if (await window.RadarFeed.sweep(stack)) sweepDirty = true;
    } catch { /* NVD busy: try next tick */ }
    sweeping = false;
    logSweep();
    renderStatus();
    if (sweepDirty && !building && Date.now() - lastSweepRender > 20000) {
      lastSweepRender = Date.now();
      sweepDirty = false;
      refresh(true, true);
    }
  }, 4000);
  sky();
})();
