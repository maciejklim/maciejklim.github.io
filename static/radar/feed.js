"use strict";
// Builds the CVE feed in the browser. Every source here sends CORS headers,
// so no server or build step is needed. Your stack never leaves the browser:
// these requests are the same for every visitor.
window.RadarFeed = (() => {
  const DAY = 864e5;
  const KEV_DAYS = 30;
  const NEWS_DAYS = 7;
  const SIGNAL_DAYS = 3;
  const P1_FRESH_DAYS = 14; // older KEV entries drop to P2: they should already be in progress
  const RECORD_TTL = 6 * 3600e3;
  const SWEEP_DAYS = 14;          // stack sweep looks back this far
  const SWEEP_TTL = 30 * 60e3;    // re-check each stack keyword every 30 min
  // Swept first on a fresh browser: remote access, edge devices and RMM tools,
  // where max-severity bugs get exploited fastest.
  const SWEEP_FIRST = ["teamviewer", "anydesk", "screenconnect", "connectwise", "splashtop", "fortinet", "fortigate",
    "fortios", "ivanti", "citrix", "netscaler", "palo alto", "globalprotect", "sonicwall", "cisco", "watchguard",
    "sophos", "n-able", "n-central", "kaseya", "datto", "ninjaone", "syncro", "atera", "vmware", "veeam",
    "exchange", "sharepoint", "windows", "synology", "qnap", "3cx", "moveit", "solarwinds", "f5"];
  const SOURCE_TTL = 15 * 60e3;   // reuse KEV/NVD/news between light rebuilds

  const NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0";
  const CVE_ORG = "https://cveawg.mitre.org/api/cve/";
  const EPSS = "https://api.first.org/data/v1/epss";
  const NEWSROOM = "https://cvefeed.io/rssfeed/newsroom.xml";
  const HN = "https://hn.algolia.com/api/v1/search_by_date";
  const RSS2JSON = "https://api.rss2json.com/v1/api.json?rss_url=";
  const RSS_FEEDS = {
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "Dark Reading": "https://www.darkreading.com/rss.xml",
    "SecurityWeek": "https://www.securityweek.com/feed/",
    "The Register": "https://www.theregister.com/security/headlines.atom",
    "Help Net Security": "https://www.helpnetsecurity.com/feed/",
    "Krebs": "https://krebsonsecurity.com/feed/",
  };
  const HOST_NAMES = {
    "thehackernews.com": "The Hacker News", "darkreading.com": "Dark Reading",
    "bleepingcomputer.com": "BleepingComputer", "securityweek.com": "SecurityWeek",
    "crowdstrike.com": "CrowdStrike", "huntress.com": "Huntress", "rapid7.com": "Rapid7",
    "helpnetsecurity.com": "Help Net Security", "theregister.com": "The Register",
    "news.ycombinator.com": "Hacker News",
  };

  const CVE_RE = /CVE-\d{4}-\d{4,7}/gi;
  const URGENT_RE = /zero[- ]day|0[- ]day|actively exploited|exploited in the wild|under attack|emergency (patch|update)|out[- ]of[- ]band|remote code execution|\bRCE\b|critical (flaw|bug|vulnerability)|mass exploitation|wormable/i;
  const EXPLOITED_RE = /actively exploited|exploited in the wild|under (active )?(attack|exploitation)|in active (attacks?|exploitation|cyberattacks?)|hackers (exploit|target|abuse)|zero[- ]day|0[- ]day|exploitation (attempts|underway|observed)|mass[- ]exploit|exploitation of/i;
  const ROUNDUP_RE = /recap|roundup|week in review|weekly|this week in|patch tuesday|\b\d[\d,]*\+? (security )?(flaws|vulnerabilities|bugs|cves)\b/i;
  const QUOTED_RE = /['"‘’“”]([A-Za-z0-9][\w.-]{2,24}(?: [A-Z][\w-]{1,15})?)['"‘’“”]/g;
  const LEAD_RE = /^([A-Za-z0-9-]{4,20}):\s/;
  const COINED_RE = /[a-z][A-Z]|[A-Za-z]\d|\d[A-Za-z]/;

  // --- helpers --------------------------------------------------------------
  async function get(url, type = "json", ms = 25000) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), ms);
    try {
      const r = await fetch(url, { signal: ctl.signal, referrerPolicy: "no-referrer" });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return type === "json" ? await r.json() : await r.text();
    } finally {
      clearTimeout(timer);
    }
  }

  const text = (html) => {
    const t = new DOMParser().parseFromString(html || "", "text/html").body.textContent || "";
    return t.replace(/\s+/g, " ").trim();
  };
  const clip = (t, n) => (!t || t.length <= n ? t || "" : t.slice(0, n - 1).replace(/\s\S*$/, "") + "…");
  const host = (u) => { try { return new URL(u).hostname.replace(/^www\./, ""); } catch { return ""; } };

  async function pool(list, n, fn) {
    const out = new Array(list.length);
    let i = 0;
    await Promise.all(Array.from({ length: n }, async () => {
      while (i < list.length) { const k = i++; out[k] = await fn(list[k]).catch(() => null); }
    }));
    return out;
  }

  const store = {
    get(k, d) { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } },
    set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* quota: skip cache */ } },
  };

  // --- NVD rate limit -----------------------------------------------------------
  // NVD allows 5 requests per rolling 30 seconds without an API key. Every NVD call
  // goes through here. Feed builds and searches wait for a free slot; the stack
  // sweep only takes one when at least two stay free, so it can run flat out
  // without ever delaying a refresh or a search.
  const NVD_MAX = 5, NVD_WINDOW = 31000;
  const nvdLog = [];
  let nvdPauseUntil = 0;
  const nvdUsed = () => {
    const t = Date.now();
    while (nvdLog.length && t - nvdLog[0] > NVD_WINDOW) nvdLog.shift();
    return nvdLog.length;
  };
  async function nvdSlot() {
    for (;;) {
      const wait = Math.max(nvdPauseUntil - Date.now(), nvdUsed() >= NVD_MAX ? nvdLog[0] + NVD_WINDOW - Date.now() + 50 : 0);
      if (wait <= 0) break;
      await new Promise((r) => setTimeout(r, wait));
    }
    nvdLog.push(Date.now());
  }
  const sweepSlotFree = () => Date.now() >= nvdPauseUntil && nvdUsed() <= NVD_MAX - 3;
  async function nvdGet(url) {
    await nvdSlot();
    try {
      return await get(url, "json", 40000);
    } catch (e) {
      if (/HTTP (403|429|503)/.test(e.message)) nvdPauseUntil = Date.now() + 30000; // over the limit: back off
      throw e;
    }
  }

  // --- sources --------------------------------------------------------------
  async function nvd(params) {
    const d = await nvdGet(`${NVD}?${params}`);
    return (d.vulnerabilities || []).map((v) => v.cve);
  }

  async function fetchKev() {
    const end = new Date(), start = new Date(Date.now() - KEV_DAYS * DAY);
    const cves = await nvd(`hasKev&kevStartDate=${start.toISOString()}&kevEndDate=${end.toISOString()}`);
    const out = {};
    for (const c of cves) {
      out[c.id.toUpperCase()] = {
        added: c.cisaExploitAdd, due: c.cisaActionDue,
        name: c.cisaVulnerabilityName, action: clip(c.cisaRequiredAction, 200),
      };
    }
    return out;
  }

  async function fetchCritical() {
    const end = new Date(), start = new Date(Date.now() - NEWS_DAYS * DAY);
    const cves = await nvd(`cvssV3Severity=CRITICAL&pubStartDate=${start.toISOString()}&pubEndDate=${end.toISOString()}&resultsPerPage=200`);
    return cves.map((c) => c.id.toUpperCase());
  }

  async function fetchNewsroom() {
    const xml = new DOMParser().parseFromString(await get(NEWSROOM, "text"), "application/xml");
    return [...xml.querySelectorAll("item")].map((it) => {
      const url = it.querySelector("link")?.textContent?.trim() || "";
      const h = host(url);
      return {
        title: text(it.querySelector("title")?.textContent),
        url, source: HOST_NAMES[h] || h,
        date: new Date(it.querySelector("pubDate")?.textContent || 0),
        desc: clip(text(it.querySelector("description")?.textContent), 600),
      };
    });
  }

  async function fetchRss(name, url) {
    const d = await get(RSS2JSON + encodeURIComponent(url));
    if (d.status !== "ok") throw new Error(d.message || "rss2json error");
    return d.items.map((it) => ({
      title: text(it.title), url: it.link, source: name,
      date: new Date(it.pubDate.replace(" ", "T") + "Z"),
      desc: clip(text(it.description), 600),
    }));
  }

  async function fetchHN() {
    const since = Math.floor((Date.now() - NEWS_DAYS * DAY) / 1000);
    const d = await get(`${HN}?query=CVE&tags=story&hitsPerPage=100&numericFilters=created_at_i>${since}`);
    return d.hits.filter((h) => h.title).map((h) => ({
      title: h.title, url: h.url || `https://news.ycombinator.com/item?id=${h.objectID}`,
      source: "Hacker News", date: new Date(h.created_at), desc: "",
    }));
  }

  function bestCvss(metrics) {
    let best = null;
    for (const m of metrics || []) {
      for (const k of ["cvssV4_0", "cvssV3_1", "cvssV3_0"]) {
        const s = m[k]?.baseScore;
        if (typeof s === "number") best = Math.max(best ?? 0, s);
      }
    }
    return best;
  }

  // Attack vector string from the highest-scored CVSS metric, e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/..."
  function bestVector(metrics) {
    let best = null, top = -1;
    for (const m of metrics || []) {
      for (const k of ["cvssV4_0", "cvssV3_1", "cvssV3_0"]) {
        const d = m[k];
        if (d?.vectorString && (d.baseScore ?? 0) > top) { top = d.baseScore ?? 0; best = d.vectorString; }
      }
    }
    return best;
  }

  // Where to get the fix: the vendor's advisory first, then release notes, a patch, a mitigation.
  // Untagged references count only if they're on the vendor's own site.
  const FIX_TAGS = ["vendor-advisory", "release-notes", "patch", "mitigation"];
  function bestFix(refs, vendor) {
    const ok = (r) => /^https:\/\//.test(r?.url || "");
    for (const tag of FIX_TAGS) {
      const hit = (refs || []).find((r) => ok(r) && (r.tags || []).includes(tag));
      if (hit) return hit.url;
    }
    const v = (vendor || "").toLowerCase().replace(/[^a-z0-9]/g, "");
    if (v.length >= 3) {
      const hit = (refs || []).find((r) => {
        if (!ok(r)) return false;
        try { return new URL(r.url).hostname.replace(/[^a-z0-9.]/g, "").includes(v); } catch { return false; }
      });
      if (hit) return hit.url;
    }
    return null;
  }

  function parseRecord(rec) {
    const c = rec?.containers || {};
    const cna = c.cna || {};
    const aff = cna.affected || [];
    const out = {
      title: cna.title,
      summary: (cna.descriptions || []).find((d) => (d.lang || "en").startsWith("en"))?.value,
      cvss: bestCvss(cna.metrics),
      vector: bestVector(cna.metrics),
      published: rec?.cveMetadata?.datePublished,
      vendor: aff[0]?.vendor, product: aff[0]?.product,
      products: [...new Set(aff.map((a) => a.product).filter(Boolean))].slice(0, 6),
    };
    for (const adp of c.adp || []) {
      if (out.cvss == null) out.cvss = bestCvss(adp.metrics);
      if (!out.vector) out.vector = bestVector(adp.metrics);
      for (const m of adp.metrics || []) {
        if (m.other?.type === "ssvc") {
          const o = Object.assign({}, ...(m.other.content?.options || []));
          out.ssvc = { exploitation: o.Exploitation, automatable: o.Automatable, impact: o["Technical Impact"] };
        }
      }
    }
    out.fix = bestFix(cna.references, out.vendor);
    out.summary = clip(out.summary, 2400); // full text for the detail panel; cards shorten it
    return out;
  }

  async function fetchRecords(ids) {
    localStorage.removeItem("radar.records"); // older caches
    localStorage.removeItem("radar.records.v2");
    localStorage.removeItem("radar.records.v3"); // held 320-char summaries
    const cache = store.get("radar.records.v4", {});
    const now = Date.now();
    const todo = ids.filter((id) => !(cache[id] && now - cache[id].at < RECORD_TTL));
    const got = await pool(todo, 8, (id) => get(CVE_ORG + id).then(parseRecord));
    todo.forEach((id, k) => { if (got[k]) cache[id] = { at: now, r: got[k] }; });
    const keep = new Set(ids);
    for (const id of Object.keys(cache)) if (!keep.has(id)) delete cache[id];
    store.set("radar.records.v4", cache);
    return Object.fromEntries(ids.map((id) => [id, cache[id]?.r || {}]));
  }

  async function fetchEpss(ids) {
    const out = {};
    for (let i = 0; i < ids.length; i += 50) {
      try {
        const d = await get(`${EPSS}?cve=${ids.slice(i, i + 50).join(",")}`);
        for (const r of d.data || []) out[r.cve.toUpperCase()] = { epss: +r.epss, pct: +r.percentile };
      } catch { /* EPSS is a nice-to-have */ }
    }
    return out;
  }

  // --- scoring --------------------------------------------------------------
  const outlets = (i) => new Set(i.news.map((n) => n.source)).size;
  const BUZZ = [0, 10, 16, 20, 23, 25];

  function exploitation(i) {
    if (i.kev || i.ssvc?.exploitation === "active") return "confirmed";
    if (i.news.some((n) => EXPLOITED_RE.test(n.title))) return "reported";
    if (i.ssvc?.exploitation === "poc") return "poc";
    return null;
  }

  // Explicit rules, so a P1 can always be explained in one sentence.
  function tier(i) {
    const cvss = i.cvss || 0, n = outlets(i), ex = i.exploitation;
    const severeRemote = i.ssvc?.automatable === "yes" && i.ssvc?.impact === "total";
    const freshCut = new Date(Date.now() - P1_FRESH_DAYS * DAY).toISOString().slice(0, 10);
    const fresh = n >= 1 || (i.kev?.added || "") >= freshCut;
    const exploited = ex === "confirmed" || ex === "reported";
    if (exploited && fresh && (cvss >= 8 || n >= 2)) return "P1";
    // Brand-new max-severity (10.0), remote, full-takeover bugs are P1 before anyone writes
    // about them (TeamViewer, Dec 2026). 9.8s without exploitation or coverage stay in cycle,
    // or every Patch Tuesday would flood P1.
    const newCve = (i.published || "") >= freshCut;
    if (cvss >= 9.5 && n >= 2) return "P1";
    if (cvss >= 10 && severeRemote && newCve) return "P1";
    if (exploited || (cvss >= 9 && n >= 1)) return "P2";
    return "P3";
  }

  // 0-100 urgency for ordering, floored and capped by tier so the number matches the label.
  function score(i) {
    let s = { confirmed: 35, reported: 25, poc: 15 }[i.exploitation] || 0;
    const cvss = i.cvss || 0;
    s += cvss >= 9 ? 25 : cvss >= 7 ? 15 : cvss * 1.5;
    s += (i.epss || 0) * 15;
    s += BUZZ[Math.min(outlets(i), 5)];
    if (i.ssvc?.automatable === "yes") s += 5;
    if (i.ssvc?.impact === "total") s += 3;
    const [lo, hi] = { P1: [75, 100], P2: [55, 74], P3: [0, 54] }[i.tier];
    return Math.round(Math.min(hi, Math.max(lo, s)));
  }

  // Coined vuln name (NemesIIS, IIS2Bleed) from headlines, if any.
  function nickname(titles) {
    const votes = {};
    const vote = (w, n) => { votes[w] = (votes[w] || 0) + n; };
    for (const t of titles) {
      for (const m of t.matchAll(QUOTED_RE)) vote(m[1], 2);
      const lead = t.match(LEAD_RE);
      if (lead && COINED_RE.test(lead[1])) vote(lead[1], 2);
      for (const w of t.match(/\b[A-Za-z][A-Za-z0-9]{3,20}\b/g) || []) {
        if (COINED_RE.test(w) && !/^(CVE|CVSS)|^[a-z]+\d+$/i.test(w)) vote(w, 1);
      }
    }
    const best = Object.entries(votes).sort((a, b) => b[1] - a[1])[0];
    if (!best) return null;
    return best[1] >= 2 || /[A-Za-z]\d[A-Za-z]/.test(best[0]) ? best[0] : null;
  }

  const shortTitle = (n) => n && n.trim().replace(/\s+Vulnerabilit(y|ies)$/, "");

  // No CISA name and no vendor title: name it the way CISA does, "Vendor Product Flaw",
  // from the description's opening ("Deserialization of untrusted data in Ivanti ...").
  const isReal = (x) => x && !/^n\/?a$/i.test(x.trim());
  function synthTitle(r) {
    if (!isReal(r.vendor) || !isReal(r.product)) return null;
    const vp = r.product.toLowerCase().startsWith(r.vendor.toLowerCase()) ? r.product : `${r.vendor} ${r.product}`;
    const m = (r.summary || "").match(/^(?:an?\s+)?(.{4,90}?)\s+(?:vulnerability\s+)?(?:in|exists in|affecting|within)\s/i);
    const flaw = m && m[1].replace(/\s*vulnerability$/i, "").trim();
    if (!flaw || /^(vulnerability|issue|flaw|bug)$/i.test(flaw)) return null;
    return `${vp} ${flaw[0].toUpperCase()}${flaw.slice(1)}`;
  }

  // --- stack sweep ------------------------------------------------------------
  // NVD's severity filter skips CVEs it hasn't analyzed yet, even when the vendor
  // scored them 10.0 (TeamViewer, Dec 2026). So search NVD for each stack keyword,
  // one request per tick to respect its rate limit, and keep anything scored 9+.
  //
  // Keyword search only reads descriptions, and some vendors leave their own name
  // out (Synology's CMS CVEs say "package in DSM"). So when a keyword search finds
  // CVEs published by the vendor's own security team (security@synology.com),
  // remember that publisher and also sweep everything it published.
  const metricScores = (cve) => Object.values(cve.metrics || {}).flat()
    .map((m) => m.cvssData?.baseScore).filter((x) => typeof x === "number");
  const sweepIds = () => [...new Set([
    ...Object.values(store.get("radar.sweep", {})),
    ...Object.values(store.get("radar.sweepSrc", {})),
  ].flatMap((v) => v.ids || []))];

  const compact = (x) => (x || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  // A publisher belongs to a keyword when the keyword is in its email domain:
  // "synology" -> security@synology.com, "n-able" -> psirt@n-able.com.
  // Catch-all publishers (MITRE, GitHub, VulDB) never match a vendor keyword.
  function ownsSource(keyword, source) {
    const domain = compact((source || "").split("@")[1]);
    if (!domain) return false;
    const words = [compact(keyword), ...keyword.split(/\s+/).map(compact)].filter((w) => w.length >= 4);
    return words.some((w) => domain.includes(w));
  }

  // Returns true when it found a CVE the page hasn't seen yet.
  // How much of the stack has been checked at least once (fresh browsers start at 0).
  function sweepProgress(stack) {
    const kw = store.get("radar.sweep", {});
    const keys = stack.filter((k) => k.length >= 2);
    return { done: keys.filter((k) => kw[k]).length, total: keys.length };
  }

  async function sweep(stack) {
    const kw = store.get("radar.sweep", {});
    const src = store.get("radar.sweepSrc", {});
    for (const k of Object.keys(kw)) if (!stack.includes(k)) delete kw[k];
    for (const [s, e] of Object.entries(src)) {
      e.from = (e.from || []).filter((k) => stack.includes(k));
      if (!e.from.length) delete src[s];
    }
    const now = Date.now();
    const stale = (e) => !(e && now - e.at < SWEEP_TTL);
    // Never-checked first, riskiest vendors first among them (a fresh browser
    // finds this week's remote-access or firewall critical in the first minute).
    const rank = (k) => { const r = SWEEP_FIRST.findIndex((x) => k.includes(x)); return r < 0 ? SWEEP_FIRST.length : r; };
    const job = [
      ...stack.filter((k) => k.length >= 2 && stale(kw[k])).map((k) => ({ kind: "kw", key: k, at: kw[k]?.at || 0, r: rank(k) })),
      ...Object.keys(src).filter((s) => stale(src[s])).map((s) => ({ kind: "src", key: s, at: src[s].at || 0, r: 0 })),
    ].sort((a, b) => a.at - b.at || a.r - b.r)[0];
    const save = () => { store.set("radar.sweep", kw); store.set("radar.sweepSrc", src); };
    if (!job) { save(); return false; }
    if (!sweepSlotFree()) return false; // NVD is busy with a refresh or a search

    const before = new Set(sweepIds());
    const range = `pubStartDate=${new Date(now - SWEEP_DAYS * DAY).toISOString()}&pubEndDate=${new Date(now).toISOString()}&resultsPerPage=500`;
    const query = job.kind === "kw" ? `keywordSearch=${encodeURIComponent(job.key)}` : `sourceIdentifier=${encodeURIComponent(job.key)}`;
    const cves = await nvd(`${query}&${range}`);
    const ids = cves.filter((c) => Math.max(0, ...metricScores(c)) >= 9 || c.cisaExploitAdd).map((c) => c.id.toUpperCase());
    if (job.kind === "kw") {
      kw[job.key] = { at: now, ids };
      for (const c of cves) {
        if (!ownsSource(job.key, c.sourceIdentifier)) continue;
        const e = src[c.sourceIdentifier] || (src[c.sourceIdentifier] = { at: 0, ids: [], from: [] }); // at 0: swept next tick
        if (!e.from.includes(job.key)) e.from.push(job.key);
      }
    } else {
      src[job.key] = { ...src[job.key], at: now, ids };
    }
    save();
    return ids.some((id) => !before.has(id));
  }

  // --- headlines with no CVE -> CVEs -----------------------------------------
  // "Ivanti warns of max-severity ITSM remote code execution flaw" names no CVE,
  // but it is about Ivanti IT Service Management's CVSS 10 bug. Link such an
  // article when the headline names the vendor, the headline or summary names the
  // product (a distinctive word, or its acronym: IT Service Management -> ITSM),
  // and the CVE came out within three weeks before the story. Too many candidates
  // (a Patch Tuesday story about "Exchange") means it's ambiguous: no link.
  const GENERIC = new Set(("server service services management manager software suite platform enterprise " +
    "edition client clients cloud system systems app apps application web portal console core for the and " +
    "with pro plus standard network networks security secure connect agent gateway firmware device devices " +
    "operating windows linux version series").split(" "));
  const LINK_MAX = 3;
  // Flaw types a headline and a CVE description must agree on, when the headline names one.
  const FLAWS = [
    ["auth", /auth(entication)?[ -]bypass|bypass(es|ing)? (the )?auth|missing authentication|improper authentication|authentication (bypass|flaw)/],
    ["rce", /remote code execution|\brce\b|code execution|command injection|execute arbitrary (code|commands)|code injection/],
    ["sqli", /sql injection|\bsqli\b/],
    ["traversal", /path traversal|directory traversal/],
    ["xss", /cross[- ]site scripting|\bxss\b/],
    ["ssrf", /server[- ]side request forgery|\bssrf\b/],
    ["eop", /privilege escalation|elevation of privilege|escalate privileges/],
    ["deser", /deserializ/],
  ];
  const flawsOf = (text) => {
    const out = new Set(FLAWS.filter(([, re]) => re.test(text)).map(([k]) => k));
    if (out.has("deser")) out.add("rce"); // deserialization bugs are how most of these RCEs happen
    return out;
  };
  const CVSS_IN_TITLE = /cvss(?:v?[234](?:\.\d)?)?\s*(?:score\s*)?(?:of\s*)?[:(]?\s*(\d{1,2}(?:\.\d)?)/i;

  function productKeys(r) {
    const vendor = (r.vendor || "").toLowerCase();
    const keys = new Set();
    for (const p of [r.product, ...(r.products || [])]) {
      if (!p || /^n\/?a$/i.test(p)) continue;
      for (const m of p.matchAll(/\(([A-Za-z][A-Za-z0-9]{1,9})\)/g)) keys.add(m[1].toLowerCase()); // "(DSM)"
      const plain = p.replace(/\(.*?\)/g, " ");
      const words = plain.split(/[^A-Za-z0-9+]+/).filter((w) => /^[A-Za-z]/.test(w) && w.toLowerCase() !== vendor);
      for (const w of words) {
        const lw = w.toLowerCase();
        if (lw.length >= 4 && !GENERIC.has(lw)) keys.add(lw);
      }
      if (words.length >= 2) {
        const acr = words.map((w) => (/^[A-Z]{2,}$/.test(w) ? w : w[0].toUpperCase())).join("");
        if (acr.length >= 3) keys.add(acr.toLowerCase());
      }
    }
    return keys;
  }

  const hasWord = (text, w) => new RegExp(`(^|[^a-z0-9])${w.replace(/[.+]/g, "\\$&")}($|[^a-z0-9])`).test(text);

  // Returns the URLs of articles it linked; adds them to mentions[id].
  function linkOrphans(orphans, records, mentions) {
    const linked = new Set();
    const cands = Object.entries(records).map(([id, r]) => {
      const vendor = (r.vendor || "").toLowerCase().split(/[\s,]+/)[0];
      return { id, r, vendor, keys: productKeys(r), pub: Date.parse(r.published || "") };
    }).filter((c) => c.vendor.length >= 2 && c.vendor !== "n/a" && c.keys.size && c.pub); // 2: "F5"
    for (const n of orphans) {
      const title = n.title.toLowerCase();
      const text = `${title} ${(n.desc || "").toLowerCase()}`;
      const t = +n.date;
      let hits = cands.filter((c) => hasWord(title, c.vendor) &&
        [...c.keys].some((k) => hasWord(text, k)) &&
        c.pub >= t - 21 * DAY && c.pub <= t + 3 * DAY);
      // A score in the headline ("CVSS 9.6") must match the CVE's score.
      const said = n.title.match(CVSS_IN_TITLE);
      if (said) hits = hits.filter((c) => c.r.cvss != null && Math.abs(c.r.cvss - parseFloat(said[1])) < 0.05);
      // A flaw type in the headline ("auth bypass") must appear in the CVE's own text.
      const flaws = flawsOf(title);
      if (flaws.size) {
        hits = hits.filter((c) => {
          const own = flawsOf(`${c.r.title || ""} ${c.r.summary || ""}`.toLowerCase());
          return [...flaws].some((f) => own.has(f));
        });
      }
      if (!hits.length || hits.length > LINK_MAX) continue; // none, or ambiguous: don't guess
      for (const c of hits) (mentions[c.id] ||= []).push(n);
      linked.add(n.url);
    }
    return linked;
  }

  // --- build ------------------------------------------------------------------
  // light = reuse KEV/NVD/news fetched in the last 15 min (used after a sweep hit).
  // --- global search: every CVE on NVD -------------------------------------------
  // One CVE ID: that record. Words: NVD's keyword search (all words, in the
  // description), newest 20. NVD lists oldest first, so a big result set takes a
  // second request for its last page. Two requests at most per search.
  const NVD_TAGS = ["Vendor Advisory", "Release Notes", "Patch", "Mitigation"];
  const knownTotals = new Map(); // query -> NVD match count, so "show more" is one request
  function fromNvd(c) {
    const en = (c.descriptions || []).find((d) => d.lang === "en")?.value || "";
    const all = Object.values(c.metrics || {}).flat();
    let cvss = null, vector = null;
    for (const m of all) {
      const s = m.cvssData?.baseScore;
      if (typeof s === "number" && (cvss == null || s > cvss)) { cvss = s; vector = m.cvssData.vectorString || vector; }
    }
    // Vendor and product from the affected-platform list (cpe:2.3:a:vendor:product:...).
    // Big CVEs list hundreds of downstream products (Log4Shell: Siemens firmware first),
    // so prefer the platform the description itself names.
    const plain = (x) => x.replace(/\\/g, "").replace(/_/g, " ");
    const pairs = (c.configurations || []).flatMap((g) => g.nodes || []).flatMap((n) => n.cpeMatch || [])
      .map((m) => m.criteria.split(":").slice(3, 5).map(plain)).filter(([a, b]) => a && a !== "*" && b && b !== "*");
    const low = en.toLowerCase();
    const [v = "", p = ""] = pairs.find(([a, b]) => low.includes(a.toLowerCase()) && low.includes(b.toLowerCase()))
      || pairs.find(([, b]) => low.includes(b.toLowerCase())) || pairs.find(([a]) => low.includes(a.toLowerCase())) || pairs[0] || [];
    const nice = (x) => x.replace(/\b[a-z]/g, (ch) => ch.toUpperCase());
    const vendor = v && v !== "*" ? nice(v) : "", product = p && p !== "*" ? nice(p) : "";
    const refs = c.references || [];
    const fix = NVD_TAGS.map((t) => refs.find((r) => /^https:\/\//.test(r.url) && (r.tags || []).includes(t))).find(Boolean)?.url
      || bestFix(refs.map((r) => ({ url: r.url })), vendor);
    const r = { vendor, product, summary: en };
    const item = {
      id: c.id.toUpperCase(), nickname: null,
      title: shortTitle(c.cisaVulnerabilityName) || synthTitle(r) || clip(en.split(/(?<=\.)\s/)[0], 90) || c.id,
      vendor, product, products: product ? [product] : [],
      summary: clip(en, 2400), cvss, vector, fix: fix || null,
      epss: null, ssvc: null,
      kev: c.cisaExploitAdd ? { added: c.cisaExploitAdd, due: c.cisaActionDue, action: clip(c.cisaRequiredAction, 200) } : null,
      news: [], first_attack: null, published: c.published ? `${c.published}Z`.replace(/ZZ$/, "Z") : null,
      nvd: true, global: true,
    };
    return item;
  }

  async function lookup(query, skip = 0) { // skip: how many of the newest are already shown
    const q = query.trim();
    const id = q.match(/^CVE-\d{4}-\d{4,7}$/i)?.[0];
    let total = 0, cves;
    if (id) {
      cves = await nvd(`cveId=${id.toUpperCase()}`);
      total = cves.length;
    } else {
      const base = `${NVD}?keywordSearch=${encodeURIComponent(q)}&noRejected`;
      const known = knownTotals.get(q.toLowerCase());
      let d;
      if (known == null) {
        d = await nvdGet(`${base}&resultsPerPage=20`);
        total = d.totalResults || 0;
        knownTotals.set(q.toLowerCase(), total);
      } else total = known;
      // NVD lists oldest first: the newest 20 after `skip` sit just before the end.
      const end = total - skip, start = Math.max(0, end - 20);
      if (!d || start > 0 || skip) d = await nvdGet(`${base}&resultsPerPage=${end - start}&startIndex=${start}`);
      cves = (d.vulnerabilities || []).map((v) => v.cve);
    }
    const items = cves.map(fromNvd).sort((a, b) => ((a.published || "") < (b.published || "") ? 1 : -1));
    try {
      const ep = await fetchEpss(items.map((i) => i.id));
      for (const i of items) i.epss = ep[i.id]?.epss ?? null;
    } catch { /* EPSS is a nice-to-have */ }
    for (const i of items) { i.exploitation = exploitation(i); i.tier = tier(i); i.score = score(i); }
    return { total, items };
  }

  async function build(prev, { light = false } = {}) {
    const errors = [];
    const guard = (label, p, fallback) => p.catch((e) => { errors.push(`${label}: ${e.message}`); return fallback; });

    const cached = store.get("radar.src", null);
    let kev, critical, newsroom = [], hn = [], rss = [];
    if (light && cached && Date.now() - cached.at < SOURCE_TTL) {
      ({ kev, critical } = cached);
    } else {
      [kev, critical, newsroom, hn, ...rss] = await Promise.all([
        guard("NVD KEV", fetchKev(), {}),
        guard("NVD", fetchCritical(), []),
        guard("cvefeed", fetchNewsroom(), []),
        guard("Hacker News", fetchHN(), []),
        ...Object.entries(RSS_FEEDS).map(([n, u]) => guard(n, fetchRss(n, u), [])),
      ]);
      store.set("radar.src", { at: Date.now(), kev, critical });
    }

    // Feeds only return their latest items, so keep a rolling 7-day archive in
    // this browser. Opening the page once a day means no headline is missed.
    const cutoff = Date.now() - NEWS_DAYS * DAY;
    const archived = store.get("radar.news", []).map((n) => ({ ...n, date: new Date(n.date) }));
    const seenUrl = new Set();
    const news = [newsroom, hn, ...rss].flat().concat(archived).filter((n) => {
      if (!n.title || !(n.date >= cutoff) || seenUrl.has(n.url)) return false;
      seenUrl.add(n.url);
      return true;
    });
    store.set("radar.news", news.map((n) => ({ ...n, desc: n.desc.slice(0, 400), date: n.date.toISOString() })));

    const mentions = {};
    const signals = [];
    const orphans = []; // articles that name no CVE at all
    for (const n of news) {
      // A CVE named in the headline is the subject. CVEs only in the body count
      // when there are one or two: long write-ups list related bugs in passing.
      const inTitle = new Set((n.title.match(CVE_RE) || []).map((x) => x.toUpperCase()));
      const inBody = new Set((n.desc.match(CVE_RE) || []).map((x) => x.toUpperCase()));
      const ids = inTitle.size ? inTitle : inBody.size <= 2 ? inBody : new Set();
      const anyCve = inTitle.size || inBody.size;
      for (const id of ids) (mentions[id] ||= []).push(n);
      if (!anyCve) orphans.push(n);
      if (!anyCve && URGENT_RE.test(n.title) && !ROUNDUP_RE.test(n.title) && n.date >= Date.now() - SIGNAL_DAYS * DAY) {
        signals.push({ title: n.title, url: n.url, source: n.source, date: n.date.toISOString(), text: n.desc.slice(0, 300) });
      }
    }

    const inNvd = new Set([...Object.keys(kev), ...critical, ...sweepIds()]); // found through NVD itself
    const ids = [...new Set([...inNvd, ...Object.keys(mentions)])].sort();
    const [records, epss] = await Promise.all([fetchRecords(ids), fetchEpss(ids)]);
    const linked = linkOrphans(orphans, records, mentions);
    const unlinkedSignals = signals.filter((sg) => !linked.has(sg.url));
    const firstSeen = Object.fromEntries((prev?.items || []).map((i) => [i.id, i.first_seen]));
    const now = new Date().toISOString();

    const items = ids.map((id) => {
      const r = records[id] || {};
      const k = kev[id];
      const arts = (mentions[id] || []).sort((a, b) => b.date - a.date);
      const bySource = new Map();
      for (const a of arts) if (!bySource.has(a.source)) bySource.set(a.source, a);
      const item = {
        id,
        nickname: nickname(arts.map((a) => a.title)),
        title: shortTitle(k?.name) || r.title || synthTitle(r) || arts[0]?.title || id,
        vendor: r.vendor || "", product: r.product || "", products: r.products || [],
        summary: r.summary || "",
        cvss: r.cvss ?? null,
        vector: r.vector || null,
        fix: r.fix || null,
        epss: epss[id]?.epss ?? null,
        ssvc: r.ssvc || null,
        kev: k ? { added: k.added, due: k.due, action: k.action } : null,
        news: [...bySource.values()].slice(0, 6).map((a) => ({ title: a.title, url: a.url, source: a.source, date: a.date.toISOString() })),
        // Earliest headline in the 7-day archive saying attackers are using it.
        first_attack: (() => {
          const a = arts.filter((x) => EXPLOITED_RE.test(x.title)).at(-1);
          return a ? { date: a.date.toISOString(), source: a.source, url: a.url } : null;
        })(),
        published: r.published,
        nvd: inNvd.has(id),
        first_seen: firstSeen[id] || now,
      };
      item.exploitation = exploitation(item);
      item.tier = tier(item);
      item.score = score(item);
      return item;
    }).sort((a, b) => b.score - a.score);

    unlinkedSignals.sort((a, b) => (a.date < b.date ? 1 : -1));
    return { generated: now, errors, items, signals: unlinkedSignals.slice(0, 40) };
  }

  return { build, sweep, sweepProgress, lookup };
})();
