(function () {
  "use strict";

  const STATIC = !!window.__SCOPEPROOF_STATIC__;
  const state = {
    report: null,
    scenarios: [],
    scenario: "nemesiis",
    servicePort: null,
    cveId: null,
    filter: "all",
    query: "",
    loading: false,
    loadingTitle: "",
    loadingSub: "",
    error: "",
  };

  const $ = (sel) => document.querySelector(sel);

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  function safeUrl(url) {
    return /^https?:\/\//i.test(String(url || "")) ? esc(url) : "#";
  }
  function num(v, fallback) { return v == null || v === "" ? (fallback == null ? "—" : fallback) : v; }
  function pct(v) { return Math.round((Number(v) || 0) * 100); }
  function nvdUrl(id) { return "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(id); }

  const ICONS = {
    shield: '<path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/>',
    search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
    layers: '<path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/>',
    link: '<path d="M10 14a4 4 0 010-5.7l2-2a4 4 0 015.7 5.7l-1 1"/><path d="M14 10a4 4 0 010 5.7l-2 2A4 4 0 016.3 12l1-1"/>',
    target: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
    check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    alert: '<path d="M12 4l9 16H3L12 4z"/><path d="M12 10v4M12 17h.01"/>',
    terminal: '<path d="M4 6h16v12H4z"/><path d="M8 10l2.5 2L8 14M13 14h3"/>',
    database: '<ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v6c0 1.7 3.1 3 7 3s7-1.3 7-3V6"/><path d="M5 12v6c0 1.7 3.1 3 7 3s7-1.3 7-3v-6"/>',
    server: '<rect x="4" y="4" width="16" height="7" rx="2"/><rect x="4" y="13" width="16" height="7" rx="2"/><path d="M8 7.5h.01M8 16.5h.01"/>',
    x: '<path d="M6 6l12 12M18 6L6 18"/>',
    external: '<path d="M14 5h5v5M19 5l-8 8"/><path d="M11 6H6v12h12v-5"/>',
    flame: '<path d="M12 3c1 3 4 4.5 4 8a4 4 0 01-8 0c0-1.2.5-2 1-3 .5 1.5 1.5 2 2 2 .5-2-.5-4 1-7z"/>',
    bolt: '<path d="M13 2L5 13h6l-1 9 8-12h-6l1-8z"/>',
    file: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/>',
    play: '<path d="M7 4l12 8-12 8V4z"/>',
    download: '<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>',
    printer: '<path d="M7 8V4h10v4"/><rect x="4" y="8" width="16" height="8" rx="2"/><path d="M7 14h10v6H7z"/>',
    cpu: '<rect x="7" y="7" width="10" height="10" rx="2"/><path d="M10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4"/>',
    eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
    lock: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  };
  function icon(name, size) {
    const s = size || 16;
    return '<svg width="' + s + '" height="' + s + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (ICONS[name] || ICONS.shield) + "</svg>";
  }

  function topService(report) {
    return (report.host.services || []).slice().sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0))[0] || null;
  }
  function currentService() {
    if (!state.report) return null;
    const svcs = state.report.host.services || [];
    return svcs.find((s) => s.port === state.servicePort) || topService(state.report);
  }
  function allFindings(report) {
    return (report.host.services || []).flatMap((s) => (s.cves || []).map((c) => ({ cve: c, service: s })));
  }
  function topFinding(report) {
    const all = allFindings(report).sort((a, b) => (b.cve.priority_score || 0) - (a.cve.priority_score || 0));
    return all[0] || null;
  }
  function findCve(cveId, port) {
    const svcs = state.report.host.services || [];
    for (const s of svcs) {
      if (port && s.port !== port) continue;
      const c = (s.cves || []).find((x) => x.id === cveId);
      if (c) return { cve: c, service: s };
    }
    return null;
  }
  function reportTitle(report) {
    const svc = topService(report);
    const os = report.host.os_hint || "";
    if (svc && svc.product && svc.product !== "unknown") {
      return (svc.product + (svc.version ? " " + svc.version : "") + (os ? " on " + os : "")).replace(/^Microsoft IIS/, "IIS");
    }
    return report.target.hostname || report.target.input || report.target.ip || "Scan report";
  }
  function reportSubtitle(report) {
    if (report.mode === "simulated") {
      return "Simulated portfolio scenario. Stack-aware NVD configuration matching links the fingerprinted service stack to applicable CVEs and exploit modules, then demonstrates a check-gated canary proof. No packets were sent and no host was accessed.";
    }
    if (report.mode === "offline") {
      return "Offline live scan: TCP discovery and fingerprinting ran against the authorized target, while correlation used the bundled seed catalog and local cache only.";
    }
    return "Live single-host assessment. Discovery and fingerprinting ran against the authorized target; correlation combined NVD, CISA KEV, EPSS, Metasploit metadata, and Exploit-DB.";
  }

  // ---------- Shell ----------
  function renderShell(r) {
    const mode = (r.mode || "live").toLowerCase();
    const title = reportTitle(r);
    return (
      '<div class="shell">' +
        renderSidebar(r) +
        '<div class="main">' +
          '<header class="topbar">' +
            '<div class="topbar-left"><div class="crumb">' +
              '<span>Reports</span><span class="sep">/</span><strong>' + esc(r.target.hostname || r.target.input || r.target.ip) + '</strong>' +
              '<span class="mode-badge ' + esc(mode) + '">' + esc(mode === "simulated" ? "Simulation" : mode) + '</span>' +
            '</div></div>' +
            '<div class="topbar-right">' +
              '<button class="btn btn-ghost btn-sm" onclick="SP.downloadJson()" title="Download report JSON">' + icon("download", 14) + '<span>Export JSON</span></button>' +
              '<button class="btn btn-ghost btn-sm" onclick="SP.print()" title="Print or save as PDF">' + icon("printer", 14) + '<span>Print / PDF</span></button>' +
            '</div>' +
          '</header>' +
          '<div class="content">' +
            (state.error ? '<div class="app-error">' + esc(state.error) + '</div>' : '') +
            renderHero(r, title) +
            renderStats(r) +
            renderTopFinding(r) +
            '<section class="section" id="findings-section">' + renderWorkspace(r) + '</section>' +
            '<section class="section" id="exploit-section">' + renderExploit(r) + '</section>' +
            renderSources(r) +
            '<footer class="site-footer"><span>ScopeProof v' + esc((r.tool || {}).version || "") + ' · ' + esc(r.legal_notice || "") + '</span><span class="no-print">Report schema ' + esc(r.schema_version || "1.0") + '</span></footer>' +
          '</div>' +
        '</div>' +
      '</div>' +
      '<div id="drawer-root"></div>' +
      (state.loading ? renderLoading() : "")
    );
  }

  function renderSidebar(r) {
    const mode = (r.mode || "live").toLowerCase();
    let gui = "";
    if (!STATIC) {
      gui =
        '<div class="side-block gui-only">' +
          '<div class="side-title">Demo scenarios</div>' +
          '<div class="scenario-list">' +
            (state.scenarios.length ? state.scenarios.map((sc) =>
              '<button class="scenario-btn ' + (state.scenario === sc.id ? "active" : "") + '" onclick="SP.runDemo(\'' + esc(sc.id) + '\')">' +
                '<span class="sc-dot"></span><span><span class="sc-name">' + esc(sc.title) + '</span><span class="sc-sub">' + esc(sc.subtitle) + '</span></span>' +
              '</button>').join("") :
              '<button class="scenario-btn active" onclick="SP.runDemo(\'nemesiis\')"><span class="sc-dot"></span><span><span class="sc-name">IIS 10.0 · NemesIIS</span><span class="sc-sub">Windows Server 2025 · CVE-2026-142748</span></span></button>') +
          '</div>' +
        '</div>' +
        '<div class="side-block gui-only">' +
          '<div class="side-title">Live scan (authorized only)</div>' +
          '<form class="scan-form" onsubmit="SP.runScan(event)">' +
            '<div class="field"><label for="target-input">Target host or IP</label><input id="target-input" name="target" type="text" placeholder="127.0.0.1 or lab.example.test" autocomplete="off" spellcheck="false"></div>' +
            '<div class="field-row">' +
              '<div class="field"><label for="ports-input">Ports</label><input id="ports-input" name="ports" type="text" value="top100" autocomplete="off" spellcheck="false"></div>' +
              '<div class="field"><label for="os-input">OS hint</label><input id="os-input" name="os_hint" type="text" placeholder="Ubuntu 20.04" autocomplete="off"></div>' +
            '</div>' +
            '<label class="checkbox-row"><input type="checkbox" id="auth-check" name="authorized"><span>I own this target or have <strong>written permission</strong> to test it. I understand the GUI runs discovery and correlation only, not exploitation.</span></label>' +
            '<label class="checkbox-row"><input type="checkbox" name="offline"><span>Offline intel (bundled seed only, no NVD/KEV download)</span></label>' +
            '<button class="btn btn-primary btn-block" type="submit">' + icon("search", 14) + ' Run live scan</button>' +
            '<div class="hint">Live scans may take 30–60s on a first run because NVD requests are rate-limited without an API key. Proof attempts stay CLI-only and are check-gated.</div>' +
          '</form>' +
        '</div>' +
        '<div class="side-block gui-only">' +
          '<div class="side-title">Load a report</div>' +
          '<label class="btn btn-ghost btn-block file-btn">' + icon("file", 14) + ' Open report JSON<input type="file" accept="application/json,.json" onchange="SP.loadFile(event)"></label>' +
        '</div>';
    }
    const nav =
      '<div class="side-block">' +
        '<div class="side-title">In this report</div>' +
        '<div class="scenario-list">' +
          '<a class="scenario-btn" href="#top" style="text-decoration:none"><span class="sc-dot"></span><span><span class="sc-name">Overview</span><span class="sc-sub">Risk, pipeline and top finding</span></span></a>' +
          '<a class="scenario-btn" href="#findings-section" style="text-decoration:none"><span class="sc-dot"></span><span><span class="sc-name">Services &amp; findings</span><span class="sc-sub">Per-port CVE assessment</span></span></a>' +
          '<a class="scenario-btn" href="#exploit-section" style="text-decoration:none"><span class="sc-dot"></span><span><span class="sc-name">Exploit path</span><span class="sc-sub">Applicable modules and proof</span></span></a>' +
          '<a class="scenario-btn" href="#sources-section" style="text-decoration:none"><span class="sc-dot"></span><span><span class="sc-name">Sources &amp; limits</span><span class="sc-sub">Evidence provenance</span></span></a>' +
        '</div>' +
      '</div>';
    const staticInfo = STATIC ?
      '<div class="side-block static-only"><div class="side-title">Report snapshot</div>' +
      '<div class="kv-list"><div class="kv"><span>Scan ID</span><span>' + esc(r.scan_id) + '</span></div>' +
      '<div class="kv"><span>Generated</span><span>' + esc(r.generated_at) + '</span></div>' +
      '<div class="kv"><span>Mode</span><span>' + esc(mode.toUpperCase()) + '</span></div></div></div>' : "";
    return (
      '<aside class="sidebar">' +
        '<div class="brand"><div class="brand-mark">' + icon("shield", 22) + '</div><div><div class="brand-name">ScopeProof</div><div class="brand-sub">Recon · Correlate · Prove</div></div></div>' +
        gui + staticInfo + nav +
        '<div class="side-footer"><strong>Authorized testing only.</strong> Proof mode is opt-in, check-gated, and limited to a benign callback canary. No persistence, lateral movement, or post-exploitation.</div>' +
      '</aside>'
    );
  }

  function renderHero(r, title) {
    const s = r.summary;
    const label = (s.risk_label || "none").toLowerCase();
    const score = Number(s.risk_score) || 0;
    const rCircle = 54, circ = 2 * Math.PI * rCircle, offset = circ * (1 - Math.min(100, score) / 100);
    const colors = { critical: "#ff6f6f", high: "#f6b94b", medium: "#62aefc", low: "#61d98b", none: "#61d98b" };
    const top = topFinding(r);
    const chips = [];
    if (top) {
      const c = top.cve;
      chips.push('<span class="chip red">' + icon("flame", 11) + ' Top ' + esc(c.id) + '</span>');
      if (c.kev) chips.push('<span class="chip red">CISA KEV</span>');
      if (c.epss) chips.push('<span class="chip amber">EPSS ' + pct(c.epss.epss) + '%</span>');
      const mod = (c.exploit_modules || []).find((m) => m.type === "exploit" && (m.applicability === "applicable" || m.applicability === "likely"));
      if (mod) chips.push('<span class="chip amber">' + icon("bolt", 11) + ' Applicable module</span>');
    }
    if (r.mode === "simulated") chips.push('<span class="chip amber">Simulated proof · no packets sent</span>');
    const steps = (r.pipeline || []).slice(0, 5);
    return (
      '<section class="hero" id="top">' +
        '<div class="hero-main">' +
          '<div class="eyebrow">' + (r.mode === "simulated" ? "Simulated case study" : r.mode === "offline" ? "Offline live scan" : "Live assessment") + '</div>' +
          '<h1>' + esc(title) + '</h1>' +
          '<p class="hero-sub">' + esc(reportSubtitle(r)) + '</p>' +
          '<div class="hero-meta">' +
            '<span>' + icon("target", 13) + ' <strong>' + esc(r.target.ip || "") + '</strong></span>' +
            '<span>' + icon("server", 13) + ' ' + esc(r.host.hostname || r.target.input || "single host") + '</span>' +
            '<span>' + icon("cpu", 13) + ' ' + esc(r.host.os_hint || "OS hint not supplied") + '</span>' +
            '<span>' + icon("eye", 13) + ' ' + esc(r.mode === "simulated" ? "Fixture data" : "Observed on target") + '</span>' +
          '</div>' +
          '<div class="chips">' + chips.join("") + '</div>' +
          '<div class="pipeline">' + steps.map((st, i) =>
            '<div class="pipe-step done"><div class="pipe-num">' + (i + 1) + '</div><div class="pipe-body"><div class="pipe-title">' + esc(st.label) + '</div><div class="pipe-detail">' + esc(st.detail) + '</div></div></div>').join("") + '</div>' +
        '</div>' +
        '<div class="gauge-wrap"><div class="gauge">' +
          '<svg width="138" height="138" viewBox="0 0 138 138"><circle class="gauge-track" cx="69" cy="69" r="' + rCircle + '" fill="none" stroke-width="10"/>' +
          '<circle class="gauge-fill" cx="69" cy="69" r="' + rCircle + '" fill="none" stroke-width="10" stroke="' + (colors[label] || colors.none) + '" stroke-dasharray="' + circ.toFixed(2) + '" stroke-dashoffset="' + offset.toFixed(2) + '"/></svg>' +
          '<div class="gauge-center"><div class="gauge-score">' + esc(score) + '</div><div class="gauge-of">out of 100</div></div>' +
        '</div><div class="gauge-label ' + esc(label) + '">' + esc(label) + ' risk</div></div>' +
      '</section>'
    );
  }

  function renderStats(r) {
    const s = r.summary;
    const proofSub = s.proofs_attempted ? (s.proofs_simulated ? "Simulated canary proof" : "Check-gated canary") : "Not requested";
    const cards = [
      { cls: "teal", icon: "server", label: "Open ports", value: s.open_ports, sub: s.services + " services fingerprinted" },
      { cls: "red", icon: "alert", label: "Confirmed CVEs", value: s.cves_confirmed, sub: s.cves_total + " matched · " + s.cves_potential + " potential" },
      { cls: "amber", icon: "flame", label: "CISA KEV", value: s.kev_count, sub: "Known exploited in the wild" },
      { cls: "blue", icon: "bolt", label: "Exploit modules", value: s.applicable_modules, sub: s.exploit_modules + " total modules matched" },
      { cls: "green", icon: "terminal", label: "Proof of execution", value: s.proofs_succeeded + '<small>/' + s.proofs_attempted + '</small>', sub: proofSub },
    ];
    return '<section class="grid-5">' + cards.map((c) =>
      '<div class="stat ' + c.cls + '"><div class="stat-top"><span class="stat-label">' + c.label + '</span>' + icon(c.icon, 16) + '</div>' +
      '<div class="stat-value">' + c.value + '</div><div class="stat-sub">' + esc(c.sub) + '</div></div>').join("") + '</section>';
  }

  function renderTopFinding(r) {
    const top = topFinding(r);
    if (!top) {
      return '<section class="section"><div class="card"><div class="card-title">No CVE matches</div><div class="card-sub">The fingerprinted stack did not match any CVE in the evaluated intelligence set. Check the notes and limitations below before drawing conclusions.</div></div></section>';
    }
    const c = top.cve, svc = top.service;
    const mods = (c.exploit_modules || []).filter((m) => m.type === "exploit" && (m.applicability === "applicable" || m.applicability === "likely"));
    const flags = [];
    if (c.kev) flags.push('<span class="chip red">' + icon("flame", 11) + ' CISA KEV · added ' + esc(c.kev.date_added || "—") + '</span>');
    if (c.epss) flags.push('<span class="chip amber">EPSS ' + pct(c.epss.epss) + '% · ' + pct(c.epss.percentile) + 'th percentile</span>');
    flags.push('<span class="chip ' + (c.applicability === "confirmed" ? "teal" : "amber") + '">' + esc(c.applicability) + ' applicability</span>');
    if (mods.length) flags.push('<span class="chip amber">' + icon("bolt", 11) + ' ' + esc(mods[0].fullname) + '</span>');
    return (
      '<section class="section"><div class="card top-finding">' +
        '<div class="tf-main">' +
          '<div class="tf-kicker">' + icon("alert", 14) + ' Top finding · port ' + esc(svc.port) + '/tcp · ' + esc(svc.product) + ' ' + esc(svc.version) + '</div>' +
          '<h2 class="tf-title">' + esc(c.id) + ' <span style="font-weight:500;color:var(--muted);font-size:14px">' + esc(c.severity || "") + ' · CVSS ' + esc(num(c.cvss)) + '</span></h2>' +
          '<p class="tf-desc">' + esc(c.description) + '</p>' +
          '<div class="chips">' + flags.join("") + '</div>' +
          '<div class="tf-actions">' +
            '<button class="btn btn-primary btn-sm" onclick="SP.openCve(\'' + esc(c.id) + '\',' + Number(svc.port) + ')">' + icon("eye", 14) + ' Inspect finding</button>' +
            '<button class="btn btn-sm" onclick="SP.scrollToExploit()">' + icon("bolt", 14) + ' View exploit path</button>' +
          '</div>' +
        '</div>' +
        '<div class="tf-side">' +
          '<div><div class="tf-metric"><span>Priority score</span><strong>' + esc(c.priority_score) + '/100</strong></div><div class="tf-bar"><span style="width:' + Math.min(100, Number(c.priority_score) || 0) + '%"></span></div></div>' +
          '<div class="tf-metric"><span>Applicability</span><strong>' + esc(c.applicability) + '</strong></div>' +
          '<div class="tf-metric"><span>KEV / EPSS</span><strong>' + (c.kev ? "KEV" : "—") + ' / ' + (c.epss ? pct(c.epss.epss) + "%" : "—") + '</strong></div>' +
          '<div class="tf-metric"><span>Applicable modules</span><strong>' + mods.length + '</strong></div>' +
        '</div>' +
      '</div></section>'
    );
  }

  function renderWorkspace(r) {
    const svc = currentService();
    if (!svc) return '<div class="empty">No services were fingerprinted.</div>';
    return (
      '<div class="section-head"><div><h2 class="section-title"><span class="idx">02</span> Services &amp; findings</h2>' +
      '<div class="section-sub">Each finding is evaluated against the service CPE plus the OS/runtime stack. Click a row for the full assessment rationale.</div></div></div>' +
      '<div class="workspace">' +
        '<div class="services-panel">' + (r.host.services || []).map((s) => serviceCard(s, svc.port)).join("") + '</div>' +
        '<div class="findings-panel" id="findings-panel">' + renderFindingsInner(svc) + '</div>' +
      '</div>'
    );
  }

  function serviceCard(s, activePort) {
    const prod = (s.product || "unknown") + (s.version ? " " + s.version : "");
    return (
      '<button class="service-card ' + (s.port === activePort ? "active" : "") + '" onclick="SP.selectService(' + Number(s.port) + ')">' +
        '<div class="svc-port">' + esc(s.port) + '/tcp</div>' +
        '<div class="svc-info"><div class="svc-name">' + esc(s.service) + '</div><div class="svc-prod">' + esc(prod) + '</div>' +
          '<div class="svc-meta"><span class="risk-pill ' + esc((s.risk_label || "none").toLowerCase()) + '">' + esc(s.risk_label || "none") + '</span>' +
          '<span class="chip gray">' + (s.cves || []).length + ' CVEs</span><span class="chip gray">' + esc(s.confidence) + ' conf.</span></div>' +
        '</div>' +
      '</button>'
    );
  }

  function filteredCves(svc) {
    const q = state.query.trim().toLowerCase();
    return (svc.cves || []).filter((c) => {
      if (state.filter === "confirmed" && c.applicability !== "confirmed") return false;
      if (state.filter === "kev" && !c.kev) return false;
      if (state.filter === "exploitable" && !(c.exploit_modules || []).some((m) => m.type === "exploit" && (m.applicability === "applicable" || m.applicability === "likely"))) return false;
      if (q) {
        const hay = [c.id, c.description, c.rationale, (c.cwe || []).join(" ")].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderFindingsInner(svc) {
    const cves = filteredCves(svc);
    const cpes = (svc.cpes || []).map((a) => '<span class="cpe-chip"><b>' + esc(a.role) + '</b> ' + esc(a.cpe) + '</span>').join("");
    const filters = [
      ["all", "All", (svc.cves || []).length],
      ["confirmed", "Confirmed", (svc.cves || []).filter((c) => c.applicability === "confirmed").length],
      ["kev", "KEV", (svc.cves || []).filter((c) => c.kev).length],
      ["exploitable", "Exploitable", (svc.cves || []).filter((c) => (c.exploit_modules || []).some((m) => m.type === "exploit" && (m.applicability === "applicable" || m.applicability === "likely"))).length],
    ];
    const rows = cves.map((c) => cveRow(c)).join("");
    const excluded = (svc.excluded_cves || []).length ?
      '<div class="card" style="margin-top:12px"><div class="card-head"><div><div class="card-title">Notable CVEs rejected for this service</div><div class="card-sub">Applicability assessment also proves what does not apply.</div></div><span class="chip gray">' + esc(svc.excluded_count) + ' rejected</span></div>' +
      '<div class="excluded-list">' + svc.excluded_cves.map((ex) =>
        '<div class="excluded-item"><span class="ex-id">' + esc(ex.id) + '</span><span><span class="chip gray">CVSS ' + esc(num(ex.cvss)) + '</span>' + (ex.kev ? ' <span class="chip red">KEV</span>' : '') + '</span><span class="ex-reason">' + esc(ex.reason) + '</span></div>').join("") + '</div></div>' : "";
    return (
      '<div class="svc-header"><div><h3>' + esc(svc.product) + ' ' + esc(svc.version) + ' <span style="color:var(--dim);font-weight:500">· ' + esc(svc.port) + '/tcp ' + esc(svc.service) + '</span></h3>' +
        '<div class="sub">' + esc(svc.confidence) + ' confidence via ' + esc(svc.method) + ' · platform: ' + esc(svc.platform) + ' · risk ' + esc(svc.risk_score) + '/100</div></div>' +
        '<span class="risk-pill ' + esc((svc.risk_label || "none").toLowerCase()) + '">' + esc(svc.risk_label || "none") + ' risk</span></div>' +
      '<div class="stack-line">' + (cpes || '<span class="cpe-chip">No CPE stack derived — banner lacks a version</span>') + '</div>' +
      (svc.banner ? '<div class="hint" style="margin:-6px 0 10px">Banner: <span class="mono" style="color:var(--muted)">' + esc(svc.banner) + '</span></div>' : '') +
      ((svc.notes || []).length ? '<div class="notice" style="margin-bottom:10px"><strong>Matching note:</strong> ' + esc(svc.notes.join(" ")) + '</div>' : '') +
      '<div class="toolbar"><div class="filters">' + filters.map(([id, label, count]) =>
        '<button class="filter-chip ' + (state.filter === id ? "active" : "") + '" onclick="SP.setFilter(\'' + id + '\')">' + label + ' · ' + count + '</button>').join("") + '</div>' +
        '<div class="search">' + icon("search", 13) + '<input id="cve-search" type="text" placeholder="Filter CVEs…" value="' + esc(state.query) + '" oninput="SP.setQuery(this.value)"></div></div>' +
      '<div class="cve-list">' + (rows || '<div class="empty">No CVEs match the current filter.</div>') + '</div>' +
      excluded
    );
  }

  function cveRow(c) {
    const sev = (c.severity || "UNKNOWN").toLowerCase();
    const mods = (c.exploit_modules || []).filter((m) => m.type === "exploit" && (m.applicability === "applicable" || m.applicability === "likely"));
    const flags = [];
    if (c.kev) flags.push('<span class="flag kev">' + icon("flame", 10) + ' KEV</span>');
    if (mods.length) flags.push('<span class="flag exploit">' + icon("bolt", 10) + ' Exploit</span>');
    if ((c.exploitdb || []).length) flags.push('<span class="flag edb">EDB</span>');
    if (c.epss) flags.push('<span class="flag">EPSS ' + pct(c.epss.epss) + '%</span>');
    return (
      '<button class="cve-row" onclick="SP.openCve(\'' + esc(c.id) + '\')">' +
        '<span class="cve-id">' + esc(c.id) + '</span>' +
        '<span class="cve-desc">' + esc(c.description) + '</span>' +
        '<span class="cve-cvss"><span class="sev-dot ' + esc(sev) + '"></span>' + esc(num(c.cvss, "—")) + '</span>' +
        '<span><span class="app-badge ' + esc(c.applicability) + '">' + esc(c.applicability) + '</span></span>' +
        '<span class="priority"><span class="priority-top"><span>priority</span><strong>' + esc(c.priority_score) + '</strong></span><span class="bar"><span class="' + esc((c.priority_label || "low").toLowerCase()) + '" style="width:' + Math.min(100, Number(c.priority_score) || 0) + '%"></span></span></span>' +
        '<span class="row-flags">' + flags.join("") + '</span>' +
        '<span class="chev">›</span>' +
      '</button>'
    );
  }

  // ---------- Exploit path ----------
  function pickModuleContext(r) {
    const svc = currentService();
    const findIn = (s) => {
      const cves = (s.cves || []).slice().sort((a, b) => (b.priority_score || 0) - (a.priority_score || 0));
      for (const c of cves) {
        const mods = (c.exploit_modules || []).filter((m) => m.type === "exploit");
        const preferred = mods.find((m) => (m.applicability === "applicable" || m.applicability === "likely") && m.check) ||
                          mods.find((m) => m.applicability === "applicable" || m.applicability === "likely") || mods[0];
        if (preferred) return { service: s, cve: c, module: preferred };
      }
      return null;
    };
    if (svc) { const hit = findIn(svc); if (hit) return hit; }
    for (const s of (r.host.services || []).slice().sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0))) {
      const hit = findIn(s); if (hit) return hit;
    }
    return null;
  }
  function attemptFor(ctx, r) {
    if (!ctx) return null;
    return (r.exploitation.attempts || []).find((a) => a.module === ctx.module.fullname && a.cve === ctx.cve.id) ||
           (r.exploitation.attempts || []).find((a) => a.cve === ctx.cve.id) || null;
  }
  function checkMark(stateName) {
    if (stateName === "match" || stateName === "confirmed") return '<span class="mark ok">✓</span>';
    if (stateName === "mismatch" || stateName === "unlikely") return '<span class="mark bad">✕</span>';
    return '<span class="mark warn">!</span>';
  }
  function renderExploit(r) {
    const ctx = pickModuleContext(r);
    const head = '<div class="section-head"><div><h2 class="section-title"><span class="idx">03</span> Exploit path</h2>' +
      '<div class="section-sub">The chain from confirmed CVE to applicable Metasploit module, then an opt-in, check-gated proof using a benign callback canary.</div></div>' +
      '<span class="chip ' + (r.exploitation.simulated ? "amber" : r.exploitation.attempted ? "teal" : "gray") + '">' + esc(r.exploitation.simulated ? "Simulated proof" : (r.exploitation.attempted ? r.exploitation.status : "Not requested")) + '</span></div>';
    if (!ctx) {
      return head + '<div class="empty">No confirmed CVE with an applicable/likely exploit module was found. Nothing to prove.</div>';
    }
    const { service, cve, module } = ctx;
    const attempt = attemptFor(ctx, r);
    const modChecks = [
      ["Port match", module.port_match ? "match" : "mismatch", module.port_match ? ("Port " + service.port + " matches the module port/service filter") : ("Module targets " + (module.rport || "n/a") + ", detected " + service.port)],
      ["Platform", module.platform_match, module.platform_match === "match" ? ("Module platform: " + module.platform) : module.platform_match === "mismatch" ? ("Module: " + module.platform + " · target: " + service.platform) : ("Not proven (module: " + (module.platform || "any") + ")")],
      ["Product hint", module.product_match, module.product_match === "match" ? "Module path/title references the detected product" : "Relies on CVE applicability"],
      ["CVE applicability", cve.applicability, cve.rationale],
      ["Module check()", module.check ? "match" : "unknown", module.check ? "Implements a safe check() routine" : "No reliable check() — manual review required"],
      ["Module rank", "neutral", module.rank + " · " + module.type],
    ];
    const left =
      '<div class="module-card">' +
        '<div class="module-head"><div><div class="module-name">' + esc(module.fullname) + '</div><div class="module-title">' + esc(module.name) + '</div></div>' +
        '<span class="app-badge ' + (module.applicability === "applicable" ? "confirmed" : "potential") + '">' + esc(module.applicability) + '</span></div>' +
        '<div class="module-meta"><span class="chip amber">' + esc(cve.id) + '</span><span class="chip gray">port ' + esc(num(module.rport, "n/a")) + '</span><span class="chip gray">' + esc(module.platform || "any platform") + '</span><span class="chip ' + (module.check ? "teal" : "gray") + '">check() ' + (module.check ? "supported" : "not confirmed") + '</span></div>' +
        '<div class="check-list">' + modChecks.map(([label, st, detail]) =>
          '<div class="check-item">' + checkMark(st) + '<span><strong style="color:var(--text);font-weight:600">' + esc(label) + ':</strong> ' + esc(detail) + '</span></div>').join("") + '</div>' +
        '<ul class="reasons">' + (module.reasons || []).map((x) => '<li>' + esc(x) + '</li>').join("") + '</ul>' +
        '<div class="link-row"><a class="btn btn-ghost btn-sm" href="' + safeUrl(module.module_url) + '" target="_blank" rel="noopener">' + icon("external", 13) + ' Module source</a>' +
        '<button class="btn btn-ghost btn-sm" onclick="SP.openCve(\'' + esc(cve.id) + '\',' + Number(service.port) + ')">' + icon("eye", 13) + ' CVE rationale</button></div>' +
      '</div>';
    let right;
    if (attempt) {
      const ok = attempt.status === "succeeded";
      const pr = attempt.proof || {};
      const chk = attempt.check || {};
      const cmd = pr.command || "";
      const excerpt = (pr.output_excerpt || chk.output_excerpt || "").trim();
      right =
        '<div class="proof-card ' + esc(attempt.status) + '">' +
          '<div class="proof-top"><span class="proof-status ' + esc(attempt.status) + '"><span class="dot"></span>' + esc(attempt.status.replace(/_/g, " ")) + '</span>' +
          (attempt.simulated ? '<span class="chip amber">Simulated · no packets sent</span>' : '<span class="chip teal">Live · check-gated</span>') + '</div>' +
          '<div class="hint" style="margin-bottom:8px">' + esc(attempt.notes) + '</div>' +
          (chk.status ? '<div class="kv"><span>Module check()</span><span>' + esc(chk.status) + ' — ' + esc(chk.note || "") + '</span></div>' : '') +
          (attempt.canary ? '<div class="canary">' + icon("target", 14) + ' <b>canary</b> ' + esc(attempt.canary) + '</div>' : '') +
          (pr.callback_received ? '<div class="hint" style="color:var(--green);margin-bottom:8px">Callback received' + (pr.callback_source ? ' from ' + esc(pr.callback_source) : '') + ' — code execution confirmed by target-initiated request.</div>' : '') +
          (cmd ? '<div class="card-sub" style="margin:8px 0 4px">Benign proof command executed on target</div><pre class="code-block">' + esc(cmd) + '</pre>' : '') +
          (excerpt ? '<div class="card-sub" style="margin:10px 0 4px">Module output excerpt</div><pre class="code-block">' + esc(excerpt) + '</pre>' : '') +
        '</div>';
    } else {
      right =
        '<div class="proof-card">' +
          '<div class="proof-top"><span class="proof-status not_attempted"><span class="dot"></span>not attempted</span><span class="chip gray">Opt-in stage</span></div>' +
          '<div class="hint" style="margin-bottom:10px">No proof was requested for this report. Proof mode only runs when the operator passes <code>--exploit --exploit-cve ' + esc(cve.id) + '</code> against an authorized target, and only after the module\'s <code>check()</code> reports the target as vulnerable.</div>' +
          '<div class="card-sub" style="margin:8px 0 4px">Command that would run (after authorization + check gate)</div>' +
          '<pre class="code-block">scopeproof scan ' + esc(r.target.input || r.target.ip) + ' --authorized --os-hint "' + esc(r.host.os_hint || "…") + '" --exploit --exploit-cve ' + esc(cve.id) + '</pre>' +
          '<div class="card-sub" style="margin:10px 0 4px">Inspect the generated Metasploit resource script in the JSON report</div>' +
        '</div>';
    }
    const gates =
      '<div class="card" style="margin-top:12px"><div class="card-title">Safety gates in proof mode</div><div class="gates">' +
        ["Explicit authorization attestation and single-host scope validation before any packet is sent.",
         "Exploitation is opt-in and requires an explicit CVE; it never runs automatically during a scan.",
         "A definitive vulnerable check() result is required; patched, inconclusive, or check-less modules are skipped.",
         "Proof is a benign callback canary (code execution proof) — no reverse shell, persistence, lateral movement, or data exfiltration."].map((g) =>
          '<div class="gate">' + icon("check", 14) + '<span>' + esc(g) + '</span></div>').join("") + '</div></div>';
    return head + '<div class="exploit-grid"><div>' + left + gates + '</div><div>' + right + '</div></div>';
  }

  // ---------- Sources ----------
  function renderSources(r) {
    const rows = (r.sources || []).map((s) =>
      '<tr><td>' + esc(s.name) + '</td><td><span class="src-status ' + esc(s.status || "") + '">' + esc(s.status || "") + '</span></td><td>' + esc(s.detail || "") + '</td></tr>').join("");
    return (
      '<section class="section" id="sources-section">' +
        '<div class="section-head"><div><h2 class="section-title"><span class="idx">04</span> Sources &amp; limitations</h2>' +
        '<div class="section-sub">Provenance for every match, plus the caveats that keep the findings honest.</div></div></div>' +
        '<div class="card"><table class="sources-table"><thead><tr><th>Source</th><th>Status</th><th>Detail</th></tr></thead><tbody>' + (rows || '<tr><td colspan="3">No source metadata recorded.</td></tr>') + '</tbody></table></div>' +
        ((r.warnings || []).length ? '<div class="card"><div class="card-title" style="margin-bottom:8px">Notes and limitations</div><ul class="notes-list">' + r.warnings.map((w) => '<li>' + esc(w) + '</li>').join("") + '</ul></div>' : "") +
        '<div class="notice" style="margin-top:12px"><strong>Authorized testing only.</strong> ' + esc(r.legal_notice || "") + '</div>' +
      '</section>'
    );
  }

  // ---------- Drawer ----------
  function renderDrawer() {
    const root = $("#drawer-root");
    if (!root) return;
    if (!state.cveId) { root.innerHTML = ""; document.body.style.overflow = ""; return; }
    const hit = findCve(state.cveId, state.servicePort) || findCve(state.cveId);
    if (!hit) { state.cveId = null; root.innerHTML = ""; return; }
    const c = hit.cve, svc = hit.service;
    const mods = c.exploit_modules || [];
    const edb = c.exploitdb || [];
    const refs = c.references || [];
    const sev = (c.severity || "UNKNOWN").toLowerCase();
    const kev = c.kev;
    const html =
      '<div class="drawer-backdrop" onclick="if(event.target===this)SP.closeDrawer()"><aside class="drawer" role="dialog" aria-modal="true" aria-label="' + esc(c.id) + ' details">' +
        '<div class="drawer-head"><div><h3>' + esc(c.id) + '</h3><div class="sub"><span class="sev-dot ' + esc(sev) + '"></span>' + esc(c.severity || "UNKNOWN") + ' · CVSS ' + esc(num(c.cvss)) + ' · port ' + esc(svc.port) + ' ' + esc(svc.product) + ' ' + esc(svc.version) + '</div></div>' +
        '<button class="drawer-close" onclick="SP.closeDrawer()" aria-label="Close">' + icon("x", 16) + '</button></div>' +
        '<div class="drawer-body">' +
          '<p>' + esc(c.description) + '</p>' +
          '<div class="chips">' +
            '<span class="app-badge ' + esc(c.applicability) + '">' + esc(c.applicability) + ' applicability</span>' +
            '<span class="chip ' + (c.priority_label === "critical" ? "red" : c.priority_label === "high" ? "amber" : "gray") + '">priority ' + esc(c.priority_score) + '/100</span>' +
            (kev ? '<span class="chip red">' + icon("flame", 11) + ' CISA KEV</span>' : '') +
            (c.epss ? '<span class="chip amber">EPSS ' + pct(c.epss.epss) + '%</span>' : '') +
            '<span class="chip gray">' + esc(c.via === "service" ? "direct service match" : "stack/context match") + '</span>' +
          '</div>' +
          '<div class="detail-grid">' +
            detail("CVSS", num(c.cvss) + (c.severity ? " " + c.severity : "")) +
            detail("Attack vector", c.attack_vector || "—") +
            detail("Priority", c.priority_score + "/100 · " + c.priority_label) +
            detail("Published", c.published || "—") +
            detail("EPSS", c.epss ? (pct(c.epss.epss) + "% · " + pct(c.epss.percentile) + "th pct · " + (c.epss.date || "")) : "—") +
            detail("CWE", (c.cwe || []).join(", ") || "—") +
          '</div>' +
          '<h4>Why this applies</h4><p>' + esc(c.rationale) + '</p>' +
          ((c.risk_factors || []).length ? '<div class="chips">' + c.risk_factors.map((f) => '<span class="chip gray">' + esc(f) + '</span>').join("") + '</div>' : '') +
          ((c.matched_cpes || []).length ? '<h4>Matched CPEs</h4><div class="stack-line">' + c.matched_cpes.map((x) => '<span class="cpe-chip">' + esc(x) + '</span>').join("") + '</div>' : '') +
          (kev ? '<h4>CISA KEV record</h4><div class="kv-list">' +
            '<div class="kv"><span>Vulnerability</span><span>' + esc(kev.name || "—") + '</span></div>' +
            '<div class="kv"><span>Vendor / product</span><span>' + esc((kev.vendor || "") + " / " + (kev.product || "")) + '</span></div>' +
            '<div class="kv"><span>Date added</span><span>' + esc(kev.date_added || "—") + '</span></div>' +
            '<div class="kv"><span>Due date</span><span>' + esc(kev.due_date || "—") + '</span></div>' +
            '<div class="kv"><span>Known ransomware use</span><span>' + esc(kev.ransomware || "Unknown") + '</span></div></div>' : '') +
          '<h4>Exploit modules (' + mods.length + ')</h4>' +
          (mods.length ? mods.map((m) =>
            '<div class="module-card"><div class="module-head"><div><div class="module-name">' + esc(m.fullname) + '</div><div class="module-title">' + esc(m.name) + '</div></div>' +
            '<span class="app-badge ' + (m.applicability === "applicable" || m.applicability === "likely" ? "confirmed" : "potential") + '">' + esc(m.type) + ' · ' + esc(m.applicability) + '</span></div>' +
            '<div class="module-meta"><span class="chip gray">rank ' + esc(m.rank) + '</span><span class="chip gray">port ' + esc(num(m.rport, "n/a")) + '</span><span class="chip gray">' + esc(m.platform || "any") + '</span><span class="chip ' + (m.check ? "teal" : "gray") + '">check ' + (m.check ? "yes" : "no") + '</span>' +
            '<span class="chip gray">port_match ' + esc(String(m.port_match)) + '</span><span class="chip gray">platform ' + esc(m.platform_match) + '</span><span class="chip gray">product ' + esc(m.product_match) + '</span></div>' +
            '<ul class="reasons">' + (m.reasons || []).map((x) => '<li>' + esc(x) + '</li>').join("") + '</ul>' +
            '<div class="link-row"><a class="btn btn-ghost btn-sm" href="' + safeUrl(m.module_url) + '" target="_blank" rel="noopener">' + icon("external", 13) + ' Module source</a></div></div>').join("")
            : '<div class="empty">No Metasploit module references this CVE in the loaded metadata.</div>') +
          (edb.length ? '<h4>Exploit-DB entries (' + edb.length + ')</h4><div class="kv-list">' + edb.map((e) =>
            '<div class="kv"><span>EDB-' + esc(e.id) + ' · ' + esc(e.type) + ' · ' + esc(e.platform || "n/a") + '</span><span><a href="' + safeUrl(e.url) + '" target="_blank" rel="noopener">' + esc(e.description) + '</a></span></div>').join("") + '</div>' : '') +
          '<h4>References</h4><div class="link-row"><a class="btn btn-ghost btn-sm" href="' + nvdUrl(c.id) + '" target="_blank" rel="noopener">' + icon("external", 13) + ' NVD entry</a>' +
          refs.slice(0, 6).map((ref) => '<a class="btn btn-ghost btn-sm" href="' + safeUrl(ref.url || ref) + '" target="_blank" rel="noopener">' + icon("link", 13) + ' ' + esc(hostOf(ref.url || ref)) + '</a>').join("") + '</div>' +
        '</div>' +
      '</aside></div>';
    root.innerHTML = html;
    document.body.style.overflow = "hidden";
  }
  function detail(k, v) { return '<div class="detail-item"><div class="k">' + esc(k) + '</div><div class="v">' + esc(v) + '</div></div>'; }
  function hostOf(url) { try { return new URL(url).hostname.replace(/^www\./, ""); } catch (e) { return "reference"; } }

  function renderLoading() {
    return '<div class="loading-overlay"><div class="loading-box"><div class="spinner"></div><div class="loading-title">' + esc(state.loadingTitle || "Working…") + '</div><div class="loading-sub">' + esc(state.loadingSub || "") + '</div></div></div>';
  }
  function setLoading(on, title, sub) {
    state.loading = !!on; state.loadingTitle = title || ""; state.loadingSub = sub || "";
    let el = $(".loading-overlay");
    if (on) {
      if (!el) { const d = document.createElement("div"); d.innerHTML = renderLoading(); document.body.appendChild(d.firstChild); }
      else { el.querySelector(".loading-title").textContent = state.loadingTitle; el.querySelector(".loading-sub").textContent = state.loadingSub; }
    } else {
      // A render() while loading can place a second overlay inside #app; remove all of them.
      document.querySelectorAll(".loading-overlay").forEach((node) => node.remove());
    }
  }

  // ---------- Actions ----------
  function setReport(report, keepPort) {
    if (!report || !report.host || !Array.isArray(report.host.services)) throw new Error("Report JSON is missing host.services");
    state.report = report;
    const svcs = report.host.services;
    if (!keepPort || !svcs.some((s) => s.port === state.servicePort)) {
      const top = topService(report);
      state.servicePort = top ? top.port : (svcs[0] ? svcs[0].port : null);
    }
    state.cveId = null; state.filter = "all"; state.query = ""; state.error = "";
    render();
  }
  function refreshFindings() {
    const panel = $("#findings-panel");
    const svc = currentService();
    if (panel && svc) panel.innerHTML = renderFindingsInner(svc);
  }
  function refreshServices() {
    const r = state.report, svc = currentService();
    document.querySelectorAll(".service-card").forEach((el) => el.classList.remove("active"));
    document.querySelectorAll(".services-panel .service-card").forEach((el) => { if (el.getAttribute("onclick").includes("(" + svc.port + ")")) el.classList.add("active"); });
  }
  function render() {
    if (!state.report) { $("#app").innerHTML = '<div class="boot">Loading ScopeProof…</div>'; return; }
    $("#app").innerHTML = renderShell(state.report);
    if (state.cveId) renderDrawer();
  }

  window.SP = {
    selectService(port) { state.servicePort = Number(port); state.cveId = null; state.filter = "all"; state.query = ""; render(); },
    setFilter(f) { state.filter = f; refreshFindings(); },
    setQuery(q) { state.query = q; refreshFindings(); const el = $("#cve-search"); if (el) { el.focus(); el.setSelectionRange(q.length, q.length); } },
    openCve(id, port) { if (port) state.servicePort = Number(port); state.cveId = id; renderDrawer(); },
    closeDrawer() { state.cveId = null; const root = $("#drawer-root"); if (root) root.innerHTML = ""; document.body.style.overflow = ""; },
    scrollToExploit() { const el = $("#exploit-section"); if (el) el.scrollIntoView({ behavior: "smooth", block: "start" }); },
    print() { window.print(); },
    downloadJson() {
      if (!state.report) return;
      const blob = new Blob([JSON.stringify(state.report, null, 2)], { type: "application/json" });
      const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = (state.report.scan_id || "scopeproof-report") + ".json";
      document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    },
    loadFile(event) {
      const file = event.target.files && event.target.files[0]; if (!file) return;
      const reader = new FileReader();
      reader.onload = () => { try { setReport(JSON.parse(String(reader.result))); } catch (err) { state.error = "Could not load report: " + err.message; render(); } };
      reader.readAsText(file); event.target.value = "";
    },
    async runDemo(scenario) {
      if (STATIC) return;
      state.scenario = scenario; setLoading(true, "Running simulated scenario…", "Loading bundled fixture and evaluating stack-aware CPE configurations. No packets are sent.");
      try {
        const res = await fetch("/api/demo?scenario=" + encodeURIComponent(scenario), { cache: "no-store" });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
        setReport(data, false);
      } catch (err) { state.error = "Demo failed: " + err.message; render(); }
      finally { setLoading(false); }
    },
    async runScan(event) {
      event.preventDefault(); if (STATIC) return;
      const form = event.target;
      const target = form.target.value.trim();
      const authorized = form.authorized.checked;
      if (!authorized) { alert("Please confirm you are authorized to test this target before running a live scan."); return; }
      if (!target) { alert("Enter a single host or IP address."); return; }
      const payload = { target, ports: form.ports.value.trim() || "top100", os_hint: form.os_hint.value.trim() || null, offline: form.offline.checked, authorized: true, timeout: 1.5, workers: 200 };
      setLoading(true, "Scanning " + target + "…", "Port discovery, fingerprinting, then NVD/KEV/EPSS/Metasploit/Exploit-DB correlation. First live run may take 30–60s; keep this tab open.");
      try {
        const res = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
        setReport(data, false);
      } catch (err) { state.error = err.message; alert("Scan failed: " + err.message); }
      finally { setLoading(false); }
    },
  };

  document.addEventListener("keydown", (e) => { if (e.key === "Escape") window.SP.closeDrawer(); });

  async function init() {
    if (STATIC) {
      document.body.classList.add("static-report");
      setReport(window.__SCOPEPROOF_REPORT__, false);
      return;
    }
    try {
      const res = await fetch("/api/scenarios", { cache: "no-store" });
      if (res.ok) { const data = await res.json(); state.scenarios = data.scenarios || []; }
    } catch (e) { /* fall back to hard-coded scenario buttons */ }
    const first = state.scenarios.length ? state.scenarios[0].id : "nemesiis";
    await window.SP.runDemo(first);
  }
  init();
})();
