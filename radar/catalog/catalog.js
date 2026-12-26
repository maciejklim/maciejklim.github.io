"use strict";
(() => {
  const S = window.RadarShared;
  const $ = (id) => document.getElementById(id);
  const KEY_SEEN_CAT = "radar.catalog.seenIds";
  const PAGE_SIZE = 25;

  let catalog = null;
  let items = [];
  let filtered = [];
  let newIds = new Set();
  let stackMatchers = S.buildMatchers(S.getStack());

  const state = {
    q: "",
    source: "", // "" (all), "kev", "pre"
    vendor: "",
    within: "",
    since: "",
    month: "",
    due: "",
    cvss: "",
    epss: "",
    ransom: false,
    onlyNew: false,
    onlyStack: false,
    sort: "date-desc",
    page: 1,
    expanded: "",
    focusIdx: -1,
  };

  function readUrlState() {
    const p = new URLSearchParams(location.search);
    if (p.has("q")) state.q = p.get("q") || "";
    if (p.has("source")) state.source = p.get("source") || "";
    if (p.has("vendor")) state.vendor = p.get("vendor") || "";
    if (p.has("within")) state.within = p.get("within") || "";
    if (p.has("since")) state.since = p.get("since") || "";
    if (p.has("month")) state.month = p.get("month") || "";
    if (p.has("due")) state.due = p.get("due") || "";
    if (p.has("cvss")) state.cvss = p.get("cvss") || "";
    if (p.has("epss")) state.epss = p.get("epss") || "";
    if (p.get("ransom") === "1") state.ransom = true;
    if (p.get("new") === "1") state.onlyNew = true;
    if (p.get("stack") === "1") state.onlyStack = true;
    if (p.has("sort")) state.sort = p.get("sort") || "date-desc";
    if (p.has("page")) state.page = Math.max(1, parseInt(p.get("page"), 10) || 1);
    if (p.has("cve")) {
      state.expanded = (p.get("cve") || "").toUpperCase();
      if (!p.has("q") && !p.has("source") && !p.has("vendor") && !p.has("within") && !p.has("since") && !p.has("month")) {
        state.q = state.expanded;
      }
    }
    if (!state.expanded && /^#CVE-\d{4}-\d{4,}$/i.test(location.hash)) {
      state.expanded = location.hash.slice(1).toUpperCase();
      if (!state.q) state.q = state.expanded;
    }
  }

  function buildShareUrl(specificCve = "") {
    const p = new URLSearchParams();
    if (specificCve) {
      p.set("cve", specificCve);
      return `${location.origin}${location.pathname}?${p.toString()}`;
    }
    if (state.q) p.set("q", state.q);
    if (state.source) p.set("source", state.source);
    if (state.vendor) p.set("vendor", state.vendor);
    if (state.within) p.set("within", state.within);
    if (state.since) p.set("since", state.since);
    if (state.month) p.set("month", state.month);
    if (state.due) p.set("due", state.due);
    if (state.cvss) p.set("cvss", state.cvss);
    if (state.epss) p.set("epss", state.epss);
    if (state.ransom) p.set("ransom", "1");
    if (state.onlyNew) p.set("new", "1");
    if (state.onlyStack) p.set("stack", "1");
    if (state.sort !== "date-desc") p.set("sort", state.sort);
    if (state.page > 1) p.set("page", String(state.page));
    const qs = p.toString();
    return `${location.origin}${location.pathname}${qs ? `?${qs}` : ""}`;
  }

  function syncControlsFromState() {
    $("f-q").value = state.q;
    $("f-since").value = state.since;
    $("f-due").value = state.due;
    $("f-cvss").value = state.cvss;
    $("f-epss").value = state.epss;
    $("f-sort").value = state.sort;
    $("t-kev").setAttribute("aria-pressed", String(state.source === "kev"));
    $("t-prekev").setAttribute("aria-pressed", String(state.source === "pre"));
    $("t-ransom").setAttribute("aria-pressed", String(state.ransom));
    $("t-new").setAttribute("aria-pressed", String(state.onlyNew));
    $("t-stack").setAttribute("aria-pressed", String(state.onlyStack));
  }

  function activeFilterCount() {
    let n = 0;
    for (const v of [state.q, state.source, state.vendor, state.within, state.since, state.month, state.due, state.cvss, state.epss]) {
      if (v) n++;
    }
    for (const b of [state.ransom, state.onlyNew, state.onlyStack]) {
      if (b) n++;
    }
    return n;
  }

  function advancedFilterCount() {
    let n = 0;
    for (const v of [state.since, state.due, state.cvss, state.epss]) {
      if (v) n++;
    }
    return n;
  }

  function computeStackMatches() {
    for (const it of items) {
      it._stackHits = S.matchStack(stackMatchers, `${it.vendor} ${it.product} ${it.name}`);
    }
  }

  function applyFilters() {
    const parsed = S.parseQuery(state.q);
    const nowMs = Date.now();
    const withinDays = state.within ? parseInt(state.within, 10) : 0;
    const minEpss = state.epss ? parseFloat(state.epss) : 0;

    filtered = items.filter((it) => {
      if (state.source === "kev" && !it.inKev) return false;
      if (state.source === "pre" && it.inKev) return false;
      if (state.vendor && it.vendor !== state.vendor) return false;
      if (state.month && !(it.added || "").startsWith(state.month)) return false;
      if (state.since && (it.date || "") < state.since) return false;
      if (withinDays && (!it._dateMs || (nowMs - it._dateMs) > withinDays * 864e5)) return false;
      if (state.due && it._due.status !== state.due) return false;
      if (state.cvss && it._cvss.sev !== state.cvss) return false;
      if (minEpss && (it.epss == null || it.epss < minEpss)) return false;
      if (state.ransom && it.ransomware !== "Known") return false;
      if (state.onlyNew && !newIds.has(it.id)) return false;
      if (state.onlyStack && !it._stackHits.length) return false;
      if ((parsed.include.length || parsed.exclude.length) && !S.matchesQuery(it._search, parsed)) return false;
      return true;
    });

    const cmpNum = (a, b) => (a == null ? -1 : a) - (b == null ? -1 : b);
    filtered.sort((a, b) => {
      switch (state.sort) {
        case "date-asc": return (a.date || "9999").localeCompare(b.date || "9999") || a.id.localeCompare(b.id);
        case "due-asc": return (a.due || "9999").localeCompare(b.due || "9999") || b.id.localeCompare(a.id);
        case "cvss-desc": return cmpNum(b.cvss, a.cvss) || (b.date || "").localeCompare(a.date || "");
        case "cvss-asc": return cmpNum(a.cvss, b.cvss) || (b.date || "").localeCompare(a.date || "");
        case "epss-desc": return cmpNum(b.epss, a.epss) || (b.date || "").localeCompare(a.date || "");
        case "epss-asc": return cmpNum(a.epss, b.epss) || (b.date || "").localeCompare(a.date || "");
        case "id-desc": return b.id.localeCompare(a.id);
        case "id-asc": return a.id.localeCompare(b.id);
        case "date-desc":
        default:
          return (b.date || "").localeCompare(a.date || "") || b.id.localeCompare(a.id);
      }
    });

    const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    if (state.page > totalPages) state.page = totalPages;
    state.focusIdx = -1;

    renderMetrics();
    renderCharts();
    renderChips();
    renderSortHeaders();
    renderTable();
  }

  function renderMetrics() {
    const kevCount = items.filter((x) => x.inKev).length;
    const preCount = items.length - kevCount;
    $("kpi-total").textContent = items.length.toLocaleString();
    $("kpi-split").textContent = `${kevCount.toLocaleString()} KEV · ${preCount.toLocaleString()} Pre-KEV`;

    const nowMs = Date.now();
    const added30 = items.filter((x) => x._dateMs && (nowMs - x._dateMs) <= 30 * 864e5).length;
    const added7 = items.filter((x) => x._dateMs && (nowMs - x._dateMs) <= 7 * 864e5).length;
    $("kpi-30d").textContent = added30.toLocaleString();
    $("kpi-7d").textContent = `${added7.toLocaleString()} in the last 7 days`;

    const ransom = filtered.filter((x) => x.ransomware === "Known").length;
    const pct = filtered.length ? Math.round((ransom / filtered.length) * 100) : 0;
    $("kpi-ransom").textContent = ransom.toLocaleString();
    $("kpi-ransom-pct").textContent = `${pct}% of matching`;

    const stackCount = items.filter((x) => x._stackHits.length).length;
    $("kpi-stack").textContent = stackCount.toLocaleString();
    $("kpi-new-sub").textContent = newIds.size ? `${newIds.size} new since last visit` : "matched against your stack";
  }

  function renderCharts() {
    const kevItems = items.filter((x) => x.inKev && x.added);
    const latest = kevItems[0]?.added ? S.parseDay(kevItems[0].added) : new Date();
    const anchor = latest || new Date();
    const months = [];
    const counts = new Map();
    const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    for (let i = 11; i >= 0; i--) {
      const d = new Date(anchor.getFullYear(), anchor.getMonth() - i, 1);
      const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
      const lbl = i === 11 || d.getMonth() === 0 ? `${MON[d.getMonth()]} '${String(d.getFullYear()).slice(2)}` : MON[d.getMonth()];
      months.push({ key, lbl });
      counts.set(key, 0);
    }
    for (const it of kevItems) {
      const ym = it.added.slice(0, 7);
      if (counts.has(ym)) counts.set(ym, counts.get(ym) + 1);
    }
    const vals = months.map((m) => counts.get(m.key));
    const maxVal = Math.max(1, ...vals);
    const sum12 = vals.reduce((a, b) => a + b, 0);
    $("chart-months-meta").textContent = `${sum12} added · avg ${Math.round(sum12 / 12)}/mo${state.month ? ` · ${state.month}` : ""}`;

    $("chart-months").replaceChildren(...months.map((m) => {
      const c = counts.get(m.key);
      const bar = S.h("div", { class: "month-bar" });
      bar.style.height = `${Math.max(3, Math.round((c / maxVal) * 100))}%`;
      return S.h("button", {
        type: "button",
        class: `month-col${state.month === m.key ? " active" : ""}`,
        title: `${m.key}: ${c} KEV additions`,
        onclick: () => { state.month = state.month === m.key ? "" : m.key; state.page = 1; applyFilters(); },
      },
      S.h("span", { class: "month-cnt" }, c),
      S.h("div", { class: "month-bar-wrap" }, bar),
      S.h("span", { class: "month-lbl" }, m.lbl));
    }));

    const vCounts = new Map();
    for (const it of filtered) {
      if (it.vendor) vCounts.set(it.vendor, (vCounts.get(it.vendor) || 0) + 1);
    }
    const topV = [...vCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 7);
    const maxV = Math.max(1, topV[0]?.[1] || 1);
    $("chart-vendors-meta").textContent = state.vendor ? `${state.vendor} (click to clear)` : "Click to filter";

    $("chart-vendors").replaceChildren(...(topV.length ? topV.map(([v, c]) => {
      const fill = S.h("div", { class: "vendor-fill" });
      fill.style.width = `${Math.max(2, Math.round((c / maxV) * 100))}%`;
      return S.h("button", {
        type: "button",
        class: `vendor-row${state.vendor === v ? " active" : ""}`,
        onclick: () => {
          state.vendor = state.vendor === v ? "" : v;
          state.page = 1;
          syncControlsFromState();
          applyFilters();
        },
      },
      S.h("span", { class: "vendor-name" }, v),
      S.h("span", { class: "vendor-cnt" }, c.toLocaleString()),
      S.h("div", { class: "vendor-track" }, fill));
    }) : [S.h("div", { class: "state-box" }, "No matching vendors.")]));
  }

  function renderChips() {
    const kevCount = items.filter((x) => x.inKev).length;
    const preCount = items.length - kevCount;
    const stackCount = items.filter((x) => x._stackHits.length).length;
    $("t-kev").replaceChildren("CISA KEV", S.h("span", { class: "badge-n" }, kevCount.toLocaleString()));
    $("t-prekev").replaceChildren("Pre-KEV", S.h("span", { class: "badge-n" }, preCount.toLocaleString()));
    $("t-stack").replaceChildren("My Stack", S.h("span", { class: "badge-n" }, stackCount.toLocaleString()));

    const newBtn = $("t-new");
    newBtn.hidden = newIds.size === 0;
    if (newIds.size) newBtn.replaceChildren("New", S.h("span", { class: "badge-n" }, newIds.size));

    const adv = advancedFilterCount();
    $("btn-toggle-filters").textContent = adv ? `Filters (${adv})` : "Filters";
    $("btn-clear-inline").hidden = activeFilterCount() === 0;
  }

  function renderSortHeaders() {
    const [col, dir] = state.sort.split("-");
    for (const th of document.querySelectorAll(".cve-table thead th[data-sort]")) {
      const key = th.dataset.sort;
      const base = { id: "CVE", date: "Added", cvss: "CVSS", epss: "EPSS" }[key];
      const active = key === col;
      th.classList.toggle("sorted", active);
      th.textContent = active ? `${base} ${dir === "asc" ? "▲" : "▼"}` : base;
    }
  }

  function renderPager(el, page, totalPages) {
    if (totalPages <= 1) { el.replaceChildren(); return; }
    const go = (p) => { state.page = Math.min(totalPages, Math.max(1, p)); renderTable(); window.scrollTo({ top: 0, behavior: "smooth" }); };
    const mk = (lbl, target, disabled = false, active = false) =>
      S.h("button", { type: "button", class: active ? "active" : "", disabled, onclick: () => go(target) }, lbl);
    const nodes = [mk("‹", page - 1, page === 1)];
    const pages = new Set([1, totalPages, page - 1, page, page + 1].filter((n) => n >= 1 && n <= totalPages));
    let prev = 0;
    for (const n of [...pages].sort((a, b) => a - b)) {
      if (prev && n - prev > 1) nodes.push(S.h("span", { class: "dots" }, "…"));
      nodes.push(mk(String(n), n, false, n === page));
      prev = n;
    }
    nodes.push(mk("›", page + 1, page === totalPages));
    el.replaceChildren(...nodes);
  }

  function buildTimeline(it) {
    const ev = [];
    if (it.published && it.published !== it.added) ev.push([it.published, "Disclosed", "CVE published"]);
    if (it.inKev && it.added) ev.push([it.added, "CISA confirms exploitation", "added to known-exploited catalog"]);
    if (it.inKev && it.due) ev.push([it.due, "Patch deadline", "CISA due date for US agencies"]);
    if (!ev.length) return null;
    ev.sort((a, b) => a[0].localeCompare(b[0]));
    const isFuture = (d) => (S.daysBetween(d) ?? -1) > 0;
    return S.h("div", {},
      S.h("h4", { class: "drawer-h" }, "Timeline"),
      S.h("ol", { class: "timeline" }, ...ev.map(([d, what, note]) => {
        const diff = S.daysBetween(d);
        const tail = diff != null && diff > 0 ? ` · in ${diff}d` : "";
        return S.h("li", { class: isFuture(d) ? "future" : "" },
          S.h("span", { class: "when" }, S.fmtDate(d)),
          S.h("span", { class: "what" }, what),
          S.h("span", { class: "note" }, note + tail));
      })));
  }

  function vendorProductLabel(it) {
    const v = (it.vendor || "").trim();
    const p = (it.product || "").trim();
    if (!v && !p) return "Unknown vendor";
    if (!p || v.toLowerCase() === p.toLowerCase()) return v;
    if (!v) return p;
    if (p.toLowerCase().startsWith(v.toLowerCase())) return p;
    return `${v} · ${p}`;
  }

  function buildDrawerRow(it) {
    const advisory = it.fix || "";
    const cweNodes = (it.cwes || []).flatMap((c, idx) => {
      const num = c.replace(/^CWE-/i, "");
      const link = S.ext(`https://cwe.mitre.org/data/definitions/${num}.html`, c, "inline-link");
      return idx ? [", ", link] : [link];
    });

    const exploitText = it.inKev
      ? `Yes. CISA confirms attacks; patch by ${S.fmtDate(it.due)}.${it.ransomware === "Known" ? " Known ransomware use." : ""}`
      : "Not in CISA KEV yet. High exploitation probability (EPSS > 50%).";
    const epssText = it.epss != null
      ? `${it.epss < 0.01 ? "<1" : Math.round(it.epss * 100)}% chance of exploitation in the next 30 days`
      : "not scored yet";

    const vLow = (it.vendor || "").toLowerCase();
    const pLow = (it.product || "").toLowerCase();
    const extraProduct = it.product && pLow !== vLow
      ? (pLow.startsWith(vLow + " ") ? it.product.slice(it.vendor.length) : ` ${it.product}`)
      : "";

    const drawer = S.h("div", { class: "drawer" },
      S.h("div", {},
        S.h("h4", { class: "drawer-h" }, "Description"),
        S.h("p", { class: "drawer-p" }, it.desc || "No description provided."),
        it.action ? S.h("h4", { class: "drawer-h" }, "Required Action") : null,
        it.action ? S.h("p", { class: "drawer-p" }, it.action) : null,
        buildTimeline(it),
        S.h("div", { class: "drawer-actions" },
          advisory ? S.ext(advisory, "Patch / advisory ↗", "drawer-btn primary-btn") : null,
          S.ext(`https://nvd.nist.gov/vuln/detail/${it.id}`, "NVD ↗", "drawer-btn"),
          S.ext(`https://www.cve.org/CVERecord?id=${it.id}`, "CVE.org ↗", "drawer-btn"),
          S.h("button", { type: "button", class: "drawer-btn", onclick: () => S.copyText(buildShareUrl(it.id), `Copied link to ${it.id}`) }, "Copy link"),
        ),
      ),
      S.h("div", {},
        S.h("h4", { class: "drawer-h" }, "Details"),
        S.h("dl", { class: "detail-dl" },
          S.h("dt", {}, "CVE"),
          S.h("dd", { class: "mono" }, S.ext(`https://nvd.nist.gov/vuln/detail/${it.id}`, it.id, "inline-link")),
          S.h("dt", {}, "Affects"),
          S.h("dd", {},
            it.vendor ? S.h("button", {
              type: "button",
              class: "inline-link",
              onclick: () => { state.vendor = it.vendor; state.page = 1; syncControlsFromState(); applyFilters(); },
            }, it.vendor) : "not stated yet",
            extraProduct),
          S.h("dt", {}, "Exploited"), S.h("dd", {}, exploitText),
          S.h("dt", {}, "Severity"), S.h("dd", {}, S.severityEl(it.cvss, it.vector)),
          S.h("dt", {}, "EPSS"), S.h("dd", {}, epssText),
          cweNodes.length ? S.h("dt", {}, "CWE") : null,
          cweNodes.length ? S.h("dd", { class: "mono" }, ...cweNodes) : null,
          it._stackHits.length ? S.h("dt", {}, "Stack") : null,
          it._stackHits.length ? S.h("dd", { class: "mono" }, it._stackHits.join(", ")) : null,
        ),
      )
    );

    return S.h("tr", { class: "detail-row" }, S.h("td", { colspan: "5" }, drawer));
  }

  function renderTable() {
    document.querySelectorAll(".hovercard").forEach((el) => el.remove());
    const tbody = $("kev-tbody");
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    const start = (state.page - 1) * PAGE_SIZE;
    const slice = filtered.slice(start, start + PAGE_SIZE);

    const fc = activeFilterCount();
    const extra = [state.month, state.vendor].filter(Boolean).join(", ");
    $("results-count").textContent = fc
      ? `${total.toLocaleString()} of ${items.length.toLocaleString()} vulnerabilities${extra ? ` (${extra})` : ""}`
      : `${total.toLocaleString()} vulnerabilities`;
    $("results-range").textContent = total
      ? `Showing ${(start + 1).toLocaleString()} to ${Math.min(start + PAGE_SIZE, total).toLocaleString()} of ${total.toLocaleString()}`
      : "";
    renderPager($("pager-bot"), state.page, totalPages);

    if (!slice.length) {
      tbody.replaceChildren(S.h("tr", {}, S.h("td", { colspan: "5", class: "state-box" }, "No vulnerabilities match the current filters.")));
      return;
    }

    const rows = [];
    slice.forEach((it, idx) => {
      const isExpanded = state.expanded === it.id;
      const epssFill = S.h("div", { class: `epss-fill ${it._epss.cls}` });
      epssFill.style.width = `${Math.max(it.epss ? 3 : 0, Math.round(it._epss.pct))}%`;

      const age = S.addedAgo(it.date);
      const ageLine = age.label ? S.h("div", { class: `due-note ${age.cls}` }, age.label) : null;

      const tr = S.h("tr", {
        class: `cve-row${isExpanded ? " expanded" : ""}${state.focusIdx === idx ? " kb-focus" : ""}`,
        "data-id": it.id,
        onclick: (e) => {
          if (e.target.closest("button, a") || String(getSelection()).trim()) return;
          state.expanded = isExpanded ? "" : it.id;
          state.focusIdx = idx;
          renderTable();
        },
      },
      S.h("td", { class: "cve-cell" },
        S.h("span", { class: "cve-id" }, it.id),
        it._stackHits.length ? S.h("span", { class: "stack-pip", title: `On your stack: ${it._stackHits.join(", ")}` }) : null),
      S.h("td", {},
        S.h("div", { class: "vuln-main" }, it.name),
        S.h("div", { class: "vuln-sub" },
          S.h("span", {}, vendorProductLabel(it)),
          !it.inKev ? S.h("span", { class: "signal-tag warn" }, "Pre-KEV") : null,
          it.ransomware === "Known" ? S.h("span", { class: "signal-tag bad" }, "Ransomware") : null)),
      S.h("td", { class: "date-cell" },
        S.h("div", {}, it.date || "-"),
        ageLine),
      S.h("td", {}, S.h("span", { class: `cvss-val ${it._cvss.cls}` }, it.cvss != null ? it.cvss.toFixed(1) : "-")),
      S.h("td", { class: "epss-cell" },
        S.h("div", { class: `epss-num ${it._epss.cls}` }, it._epss.text),
        S.h("div", { class: "epss-bar" }, epssFill)),
      );
      rows.push(tr);
      if (isExpanded) rows.push(buildDrawerRow(it));
    });

    tbody.replaceChildren(...rows);
  }

  function resetAll() {
    Object.assign(state, {
      q: "", source: "", vendor: "", within: "", since: "", month: "",
      due: "", cvss: "", epss: "", ransom: false, onlyNew: false,
      onlyStack: false, sort: "date-desc", page: 1, expanded: "", focusIdx: -1,
    });
    syncControlsFromState();
    applyFilters();
  }

  function togglePanel(btnId, panelId) {
    const btn = $(btnId);
    const panel = $(panelId);
    const open = panel.hidden;
    panel.hidden = !open;
    btn.setAttribute("aria-expanded", String(open));
  }

  function wireEvents() {
    $("btn-toggle-filters").addEventListener("click", () => togglePanel("btn-toggle-filters", "panel-filters"));
    $("btn-toggle-trends").addEventListener("click", () => togglePanel("btn-toggle-trends", "panel-trends"));

    let qTimer = 0;
    $("f-q").addEventListener("input", () => {
      clearTimeout(qTimer);
      qTimer = setTimeout(() => { state.q = $("f-q").value; state.page = 1; applyFilters(); }, 100);
    });
    $("f-since").addEventListener("change", () => { state.since = $("f-since").value; state.month = ""; state.page = 1; applyFilters(); });
    $("f-due").addEventListener("change", () => { state.due = $("f-due").value; state.page = 1; applyFilters(); });
    $("f-cvss").addEventListener("change", () => { state.cvss = $("f-cvss").value; state.page = 1; applyFilters(); });
    $("f-epss").addEventListener("change", () => { state.epss = $("f-epss").value; state.page = 1; applyFilters(); });
    $("f-sort").addEventListener("change", () => { state.sort = $("f-sort").value; state.page = 1; applyFilters(); });

    $("t-kev").addEventListener("click", () => {
      state.source = state.source === "kev" ? "" : "kev";
      state.page = 1;
      syncControlsFromState();
      applyFilters();
    });
    $("t-prekev").addEventListener("click", () => {
      state.source = state.source === "pre" ? "" : "pre";
      state.page = 1;
      syncControlsFromState();
      applyFilters();
    });

    const bindToggle = (id, prop) => {
      $(id).addEventListener("click", () => {
        state[prop] = !state[prop];
        $(id).setAttribute("aria-pressed", String(state[prop]));
        state.page = 1;
        applyFilters();
      });
    };
    bindToggle("t-ransom", "ransom");
    bindToggle("t-new", "onlyNew");
    bindToggle("t-stack", "onlyStack");

    $("kpi-ransom-card").addEventListener("click", () => $("t-ransom").click());
    $("kpi-stack-card").addEventListener("click", () => $("t-stack").click());
    $("kpi-30d-card").addEventListener("click", () => {
      state.within = state.within === "30" ? "" : "30";
      state.month = "";
      state.page = 1;
      syncControlsFromState();
      applyFilters();
    });

    for (const th of document.querySelectorAll(".cve-table thead th[data-sort]")) {
      th.addEventListener("click", () => {
        const key = th.dataset.sort;
        const [curCol, curDir] = state.sort.split("-");
        const nextDir = curCol === key ? (curDir === "asc" ? "desc" : "asc") : "desc";
        state.sort = `${key}-${nextDir}`;
        if ([...$("f-sort").options].some((o) => o.value === state.sort)) $("f-sort").value = state.sort;
        state.page = 1;
        applyFilters();
      });
    }

    $("btn-reset").addEventListener("click", resetAll);
    $("btn-clear-inline").addEventListener("click", resetAll);
    $("btn-copy-link").addEventListener("click", () => S.copyText(buildShareUrl(), "Copied filter link"));
    $("btn-copy-ids").addEventListener("click", () => {
      if (!filtered.length) return S.notify("No matching CVEs");
      S.copyText(filtered.map((x) => x.id).join("\n"), `Copied ${filtered.length.toLocaleString()} CVE IDs`);
    });
    $("btn-export-json").addEventListener("click", () => {
      const clean = filtered.map(({ _search, _dateMs, _due, _cvss, _epss, _stackHits, _e, ...rest }) => rest);
      S.downloadFile("threat-radar-catalog.json", JSON.stringify(clean, null, 2), "application/json");
      S.notify(`Exported ${clean.length.toLocaleString()} rows to JSON`);
    });
    $("btn-export-csv").addEventListener("click", () => {
      const cols = ["id", "inKev", "vendor", "product", "name", "date", "due", "ransomware", "cvss", "cvssVer", "vector", "epss", "cwes", "fix", "action"];
      const lines = [cols.join(",")];
      for (const it of filtered) lines.push(cols.map((c) => S.csvCell(Array.isArray(it[c]) ? it[c].join("; ") : it[c])).join(","));
      S.downloadFile("threat-radar-catalog.csv", lines.join("\r\n"), "text/csv;charset=utf-8");
      S.notify(`Exported ${filtered.length.toLocaleString()} rows to CSV`);
    });

    document.addEventListener("keydown", (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const inField = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName);
      if (e.key === "/" && !inField) { e.preventDefault(); $("f-q").focus(); $("f-q").select(); return; }
      if (e.key === "Escape") {
        if (document.activeElement === $("f-q") && $("f-q").value) { $("f-q").value = ""; state.q = ""; state.page = 1; applyFilters(); }
        else if (state.expanded) { state.expanded = ""; renderTable(); }
        return;
      }
      if (inField) return;
      const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
      const sliceLen = Math.min(PAGE_SIZE, filtered.length - (state.page - 1) * PAGE_SIZE);
      if (e.key === "[") { state.page = Math.max(1, state.page - 1); state.focusIdx = -1; renderTable(); }
      else if (e.key === "]") { state.page = Math.min(totalPages, state.page + 1); state.focusIdx = -1; renderTable(); }
      else if (e.key === "j" && sliceLen) { state.focusIdx = Math.min(sliceLen - 1, state.focusIdx + 1); renderTable(); }
      else if (e.key === "k" && sliceLen) { state.focusIdx = Math.max(0, state.focusIdx - 1); renderTable(); }
      else if (e.key === "Enter" && state.focusIdx >= 0) {
        const it = filtered[(state.page - 1) * PAGE_SIZE + state.focusIdx];
        if (it) { state.expanded = state.expanded === it.id ? "" : it.id; renderTable(); }
      }
    });
  }

  async function boot() {
    window.RadarSky?.init("sky");
    S.initClock("portal-utc");
    S.initStackDialog((nextStack) => {
      stackMatchers = S.buildMatchers(nextStack);
      computeStackMatches();
      applyFilters();
    });
    readUrlState();
    wireEvents();

    try {
      const resp = await fetch("../data/catalog.json", { cache: "no-cache" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      catalog = await resp.json();
    } catch (e) {
      $("kev-tbody").replaceChildren(
        S.h("tr", {}, S.h("td", { colspan: "5", class: "state-box" }, `Could not load catalog (${e.message}).`))
      );
      return;
    }

    $("meta-ver").textContent = catalog.catalogVersion || "--";
    $("meta-epss").textContent = catalog.epssDate || "--";
    $("meta-sync").textContent = S.ago(catalog.generated);

    const prevSeen = S.load(KEY_SEEN_CAT, null);
    const allIds = (catalog.items || []).map((x) => x.id);
    newIds = Array.isArray(prevSeen) ? new Set(allIds.filter((id) => !new Set(prevSeen).has(id))) : new Set();
    S.save(KEY_SEEN_CAT, allIds);

    items = (catalog.items || []).map((raw) => {
      const d = S.parseDay(raw.date);
      return {
        ...raw,
        _dateMs: d ? d.getTime() : 0,
        _due: S.dueMeta(raw.due),
        _cvss: S.cvssMeta(raw.cvss),
        _epss: S.epssFmt(raw.epss),
        _stackHits: [],
        _search: [raw.id, raw.vendor, raw.product, raw.name, raw.desc, raw.action, ...(raw.cwes || [])]
          .filter(Boolean).join(" ").toLowerCase(),
      };
    });

    computeStackMatches();
    syncControlsFromState();
    applyFilters();

    if (state.expanded) {
      const idx = filtered.findIndex((x) => x.id === state.expanded);
      if (idx >= 0) {
        state.page = Math.floor(idx / PAGE_SIZE) + 1;
        renderTable();
        const row = $("kev-tbody").querySelector(`tr.cve-row[data-id="${CSS.escape(state.expanded)}"]`);
        if (row) requestAnimationFrame(() => row.scrollIntoView({ behavior: "smooth", block: "start" }));
      }
    }
  }

  boot();
})();
