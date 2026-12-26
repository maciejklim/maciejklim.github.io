"use strict";
// Shared utilities for Threat Radar Catalog.
// Shares radar.stack in localStorage with Live Radar.
window.RadarShared = (() => {
  const KEY_STACK = "radar.stack";

  const DEFAULT_STACK = [
    "windows", "windows server", "exchange", "iis", "sharepoint", "active directory",
    "microsoft office", "outlook", ".net", "sql server", "microsoft 365", "entra", "hyper-v",
    "edge", "chrome", "firefox", "adobe acrobat",
    "fortinet", "fortigate", "fortios", "forticlient", "sonicwall", "watchguard", "sophos",
    "cisco asa", "meraki", "ubiquiti", "unifi", "palo alto", "globalprotect", "ivanti",
    "citrix", "netscaler", "zyxel", "barracuda",
    "n-able", "n-central", "connectwise", "screenconnect", "kaseya", "datto", "autotask",
    "ninjaone", "syncro", "atera", "teamviewer", "anydesk", "splashtop",
    "sentinelone", "crowdstrike", "bitdefender", "webroot", "huntress", "connectsecure",
    "dnsfilter", "mimecast", "proofpoint", "lastpass", "okta", "duo",
    "veeam", "vmware", "esxi", "vcenter", "proxmox", "synology", "qnap",
    "solarwinds", "3cx", "papercut", "moveit",
  ];

  const load = (k, fallback) => {
    try { const v = JSON.parse(localStorage.getItem(k)); return v ?? fallback; } catch { return fallback; }
  };
  const save = (k, v) => {
    try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* quota */ }
  };

  function getStack() { return load(KEY_STACK, DEFAULT_STACK); }
  function saveStack(list) { save(KEY_STACK, list); }

  const escRe = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  function buildMatchers(list) {
    return (list || []).filter(Boolean).map((kw) => ({
      kw,
      re: new RegExp(`(^|[^a-z0-9])${escRe(kw.toLowerCase())}($|[^a-z0-9])`, "i"),
    }));
  }
  function matchStack(matchers, text) {
    if (!text) return [];
    const hits = [];
    for (const m of matchers) {
      if (m.re.test(text)) hits.push(m.kw);
      if (hits.length >= 3) break;
    }
    return hits;
  }

  // Safe DOM helper: all text goes through textContent, href checked for http(s) or relative root.
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "href") {
        if (/^https?:\/\//i.test(v) || v.startsWith("/")) el.href = v;
      } else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v);
    }
    for (const kid of kids.flat()) {
      if (kid == null || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  function ext(href, text, cls = "") {
    return h("a", { href, target: "_blank", rel: "noopener noreferrer", class: cls }, text);
  }

  function ago(iso) {
    if (!iso) return "unknown";
    const diff = Date.now() - new Date(iso).getTime();
    if (!Number.isFinite(diff)) return iso;
    const min = Math.round(diff / 6e4);
    if (min < 1) return "just now";
    if (min < 60) return `${min}m ago`;
    if (min < 2880) return `${Math.round(min / 60)}h ago`;
    const days = Math.round(min / 1440);
    if (days < 60) return `${days}d ago`;
    return `${Math.round(days / 30.4)}mo ago`;
  }

  function fmtDate(iso) {
    if (!iso) return "unknown";
    const d = /^\d{4}-\d{2}-\d{2}$/.test(iso)
      ? new Date(...iso.split("-").map((x, k) => +x - (k === 1 ? 1 : 0)))
      : new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" });
  }

  function parseDay(ymd) {
    if (!ymd || !/^\d{4}-\d{2}-\d{2}/.test(ymd)) return null;
    const [y, m, d] = ymd.slice(0, 10).split("-").map(Number);
    return new Date(y, m - 1, d);
  }

  function daysBetween(ymd) {
    const d = parseDay(ymd);
    if (!d) return null;
    const today = new Date();
    today.setHours(0, 0, 0, 0);
    return Math.round((d.getTime() - today.getTime()) / 864e5);
  }

  function addedAgo(ymd) {
    const diff = daysBetween(ymd);
    if (diff == null) return { label: "", cls: "bad" };
    const past = -diff;
    if (past <= 0) return { label: "today", cls: "ok" };
    if (past === 1) return { label: "1 day ago", cls: "ok" };
    if (past <= 7) return { label: `${past} days ago`, cls: "ok" };
    if (past < 60) return { label: `${past} days ago`, cls: "bad" };
    if (past < 730) return { label: `${Math.round(past / 30.4)} months ago`, cls: "bad" };
    const yrs = Math.round(past / 365.25);
    return { label: `${yrs} ${yrs === 1 ? "year" : "years"} ago`, cls: "bad" };
  }

  function dueMeta(ymd) {
    const diff = daysBetween(ymd);
    if (diff == null) return { status: "unknown", label: "", cls: "muted", days: null };
    if (diff < 0) return { status: "overdue", label: `${Math.abs(diff)}d overdue`, cls: "bad", days: diff };
    if (diff === 0) return { status: "due-soon", label: "due today", cls: "warn", days: 0 };
    if (diff <= 7) return { status: "due-soon", label: `${diff}d left`, cls: "warn", days: diff };
    return { status: "upcoming", label: `${diff}d left`, cls: "ok", days: diff };
  }

  function cvssMeta(score) {
    if (score == null || !Number.isFinite(score)) return { sev: "none", short: "N/A", label: "Unscored", cls: "none" };
    if (score >= 9.0) return { sev: "critical", short: "CRIT", label: "CRITICAL", cls: "crit" };
    if (score >= 7.0) return { sev: "high", short: "HIGH", label: "HIGH", cls: "high" };
    if (score >= 4.0) return { sev: "medium", short: "MED", label: "MEDIUM", cls: "med" };
    return { sev: "low", short: "LOW", label: "LOW", cls: "low" };
  }

  function epssFmt(score) {
    if (score == null || !Number.isFinite(score)) return { text: "N/A", pct: 0, cls: "none" };
    const pct = score * 100;
    const text = pct >= 10 ? `${Math.round(pct)}%` : pct >= 1 ? `${pct.toFixed(1)}%` : pct >= 0.01 ? `${pct.toFixed(2)}%` : "<0.01%";
    const cls = pct >= 50 ? "crit" : pct >= 10 ? "high" : pct >= 1 ? "med" : "low";
    return { text, pct: Math.min(100, pct), cls };
  }

  // CVSS vector parts + hovercard (exact parity with Live Radar).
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

  function severityEl(cvss, vector) {
    if (cvss == null) return "not scored yet";
    const ver = vector?.match(/^CVSS:([\d.]+)/)?.[1];
    const parts = vector ? vector.replace(/^CVSS:[\d.]+\//, "").split("/") : [];
    const rate = cvss >= 9 ? "CRITICAL" : cvss >= 7 ? "HIGH" : cvss >= 4 ? "MEDIUM" : cvss > 0 ? "LOW" : "NONE";
    const sub = subscores(vector);
    const scoreRows = [["Base score", `${cvss.toFixed(1)} ${rate}`]];
    if (sub) {
      scoreRows.push(
        ["Impact score", `${sub.impact.toFixed(1)}`, "how much damage, 0-6"],
        ["Exploitability score", `${sub.expl.toFixed(1)}`, "how easy to attack, 0-3.9"],
      );
    }

    const card = h("div", { class: "hovercard", role: "tooltip" },
      h("div", { class: "hc-head" }, `CVSS ${ver || ""} severity and metrics`),
      h("div", { class: "hc-sub" }, "Scored by the CVE's publisher, usually the vendor."),
      h("dl", { class: "hc-grid hc-scores" }, ...scoreRows.flatMap(([k, v, why]) =>
        [h("dt", {}, k), h("dd", {}, h("b", {}, v), why ? h("span", { class: "hc-why" }, ` · ${why}`) : "")])),
      parts.length ? h("dl", { class: "hc-grid" }, ...parts.flatMap((part) => {
        const [m, v] = part.split(":");
        const def = CVSS_PARTS[m];
        const [val, ...why] = (def?.[1][v] || v).split(": ");
        return [
          h("dt", {}, def ? `${def[0]} (${m})` : m),
          h("dd", {}, h("b", {}, val.toUpperCase()), why.length ? h("span", { class: "hc-why" }, ` · ${why.join(": ")}`) : ""),
        ];
      })) : null,
    );

    const row = h("span", { class: "sev" }, `CVSS ${cvss.toFixed(1)}`, parts.length ? ` · ${parts.join("/")}` : "");
    const show = () => {
      document.body.append(card);
      const r = row.getBoundingClientRect();
      const w = Math.min(460, innerWidth - 24);
      card.style.width = `${w}px`;
      card.style.left = `${Math.max(12, Math.min(r.left, innerWidth - w - 12))}px`;
      const below = r.bottom + 8, hgt = card.offsetHeight;
      card.style.top = `${below + hgt < innerHeight - 8 ? below : Math.max(8, r.top - hgt - 8)}px`;
    };
    const hide = () => card.remove();
    row.addEventListener("mouseenter", show);
    row.addEventListener("mouseleave", hide);
    row.addEventListener("focus", show);
    row.addEventListener("blur", hide);
    row.tabIndex = 0;
    return row;
  }

  function parseQuery(raw) {
    const tokens = (raw || "").trim().toLowerCase().split(/\s+/).filter(Boolean);
    const include = [];
    const exclude = [];
    for (const t of tokens) {
      if (t.startsWith("-") && t.length > 1) exclude.push(t.slice(1));
      else include.push(t);
    }
    return { include, exclude };
  }
  function matchesQuery(haystack, parsed) {
    for (const w of parsed.include) if (!haystack.includes(w)) return false;
    for (const w of parsed.exclude) if (haystack.includes(w)) return false;
    return true;
  }

  let toastTimer = 0;
  function notify(msg) {
    const el = document.getElementById("portal-toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2200);
  }

  async function copyText(str, msg = "Copied to clipboard") {
    try {
      await navigator.clipboard.writeText(str);
      notify(msg);
      return true;
    } catch {
      notify("Clipboard copy blocked by browser");
      return false;
    }
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function csvCell(v) {
    const s = v == null ? "" : String(v);
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }

  function initClock(elId = "portal-utc") {
    const el = document.getElementById(elId);
    if (!el) return;
    const pad = (n) => String(n).padStart(2, "0");
    const update = () => {
      const d = new Date();
      el.textContent = `UTC ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
    };
    update();
    setInterval(update, 15000);
  }

  function initStackDialog(onChange) {
    const dlg = document.getElementById("settings");
    const openBtn = document.getElementById("open-settings");
    const ta = document.getElementById("stack");
    const saveBtn = document.getElementById("save");
    const cancelBtn = document.getElementById("cancel");
    if (!dlg || !openBtn || !ta || !saveBtn || !cancelBtn) return;

    openBtn.addEventListener("click", () => {
      ta.value = getStack().join("\n");
      dlg.showModal();
    });
    saveBtn.addEventListener("click", () => {
      const next = ta.value.split("\n").map((l) => l.trim().toLowerCase()).filter(Boolean);
      saveStack(next);
      dlg.close();
      notify(`Saved ${next.length} stack keywords`);
      if (onChange) onChange(next);
    });
    cancelBtn.addEventListener("click", () => dlg.close());
  }

  return {
    DEFAULT_STACK,
    load, save,
    getStack, saveStack,
    buildMatchers, matchStack,
    h, ext, ago, addedAgo, fmtDate, parseDay, daysBetween, dueMeta, cvssMeta, epssFmt,
    severityEl, parseQuery, matchesQuery,
    notify, copyText, downloadFile, csvCell,
    initClock, initStackDialog,
  };
})();
