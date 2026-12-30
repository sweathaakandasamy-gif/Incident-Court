/* ==========================================================================
   Incident Court — Deep Plum + Rose Quartz Frontend Application
   Strictly read-only advisor UI wired to real backend API contracts.
   All untrusted data is escaped through window.esc().
   ========================================================================== */

(() => {
  "use strict";

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));
  const esc = window.esc;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  const STAGES = [
    { key: "recon", num: "01", name: "Recon", desc: "Read-only sweep of incident files and metadata" },
    { key: "inv", num: "02", name: "Investigator", desc: "Competing hypotheses and falsifiable predictions" },
    { key: "skep", num: "03", name: "Skeptic", desc: "Deterministic code checks against retrieved files" },
    { key: "judge", num: "04", name: "Judge", desc: "Scores verified evidence and computes confidence" }
  ];

  const MASK_TOKEN_RE = /\[MASKED(?:_[A-Z]+)?\]/g;
  const TS_RE = /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?/;

  const CHEV_SVG = `<svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="m6 9 6 6 6-6"/></svg>`;

  const state = {
    view: "dashboard",
    incidents: [],
    currentId: null,
    filter: "all",
    query: "",
    trace: null,
    elapsed: null,
    approval: null,
    jobRunning: false,
    jobError: null,
    stageState: defaultStageState(),
    predFilter: "all",
    inspectorTab: "logs",
    inspectorEid: null,
    inspectorQuery: "",
    drawerEid: null,
    drawerPattern: "",
    analytics: null,
    analyticsRange: "all",
    analyticsStart: "",
    analyticsEnd: "",
    analyticsService: "",
    analyticsSeverity: "",
    analyticsDomMode: "domain",
    hiddenTrendSeries: new Set(),
    autoRefreshTimer: null
  };

  let toastTimer = null;
  let pollActive = false;

  function defaultStageState() {
    return {
      meta: "Awaiting run",
      items: {
        recon: { status: "pending", note: "Pending", detail: "Not started" },
        inv: { status: "pending", note: "Pending", detail: "Not started" },
        skep: { status: "pending", note: "Pending", detail: "Not started" },
        judge: { status: "pending", note: "Pending", detail: "Not started" }
      }
    };
  }

  /* ------------------------------------------------------------------------
     API Client (preserves exact backend contracts)
     ------------------------------------------------------------------------ */
  async function api(url, options) {
    const res = await fetch(url, options);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  /* ------------------------------------------------------------------------
     Helpers
     ------------------------------------------------------------------------ */
  function showToast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2300);
  }

  async function copyText(text, label = "Copied to clipboard") {
    try {
      await navigator.clipboard.writeText(String(text));
      showToast(label);
    } catch {
      showToast("Clipboard unavailable");
    }
  }

  function safeVal(v, fallback = "Not available") {
    if (v === null || v === undefined || String(v).trim() === "") return fallback;
    return typeof v === "object" ? JSON.stringify(v) : String(v);
  }

  function severityClass(sev) {
    const s = String(sev || "").toLowerCase();
    if (s === "critical" || s === "high" || s === "p0" || s === "p1") return "critical";
    if (s === "medium" || s === "p2") return "warning";
    if (s === "low" || s === "p3" || s === "p4") return "success";
    return "";
  }

  function statusBadgeLabel(status) {
    return {
      approved: "Approved",
      rejected: "Rejected",
      changes_requested: "Changes requested",
      pending: "Pending"
    }[status] || "Pending";
  }

  function confidenceTier(conf) {
    if (typeof conf !== "number" || Number.isNaN(conf)) return { cls: "na", label: "Not available" };
    if (conf >= 0.75) return { cls: "high", label: "High confidence" };
    if (conf >= 0.45) return { cls: "medium", label: "Medium confidence" };
    return { cls: "low", label: "Low confidence" };
  }

  function verdictLabel(r) {
    if (!r) return { label: "Not available", cls: "" };
    const v = r.court && r.court.verdict;
    if (v === "inconclusive") return { label: "Inconclusive", cls: "warning" };
    if (r.is_real_incident === true) return { label: "Real Incident", cls: "critical" };
    if (r.is_real_incident === false) return { label: "False Alarm", cls: "success" };
    return { label: "Not available", cls: "" };
  }

  // Honest deviation calculation strictly from observed vs expected signal values.
  function computeDeviation(observed, expected) {
    if (observed == null || expected == null) return { text: "Not available", sub: "Missing baseline", cls: "" };
    const oStr = String(observed).trim();
    const eStr = String(expected).trim();
    const oNum = oStr.match(/^-?\d+(?:\.\d+)?/);
    const eNum = eStr.match(/(\d+(?:\.\d+)?)/);
    if (oNum && eNum) {
      const ov = parseFloat(oNum[0]);
      const ev = parseFloat(eNum[1]);
      if (!Number.isNaN(ov) && !Number.isNaN(ev)) {
        const isPct = oStr.includes("%") && eStr.includes("%");
        if (isPct) {
          const pp = ov - ev;
          return { text: `${pp >= 0 ? "+" : ""}${pp.toFixed(1)} pp`, sub: "vs threshold", cls: Math.abs(pp) > 5 ? "bad" : "warn" };
        }
        const diff = ov - ev;
        const pct = ev !== 0 ? (diff / ev) * 100 : null;
        if (pct !== null && Number.isFinite(pct)) {
          return {
            text: `${pct >= 0 ? "+" : ""}${pct.toFixed(0)}%`,
            sub: `${diff >= 0 ? "+" : ""}${Math.round(diff).toLocaleString()} delta`,
            cls: Math.abs(pct) >= 50 ? "bad" : "warn"
          };
        }
      }
    }
    if (oStr.toLowerCase() !== eStr.toLowerCase()) {
      return { text: "Mismatch", sub: `${oStr} ≠ ${eStr}`, cls: "bad" };
    }
    return { text: "Nominal", sub: "Matches expected", cls: "" };
  }

  function dedupeTimeline(items) {
    const map = new Map();
    (items || []).forEach((t) => {
      const key = `${t.time || ""}||${t.event || ""}`;
      if (!map.has(key)) map.set(key, { time: t.time || "", event: t.event || "", evidence: [] });
      const row = map.get(key);
      (t.evidence || []).forEach((e) => { if (!row.evidence.includes(e)) row.evidence.push(e); });
    });
    return Array.from(map.values());
  }

  function extractMaskedTokens(trace, incident) {
    const found = new Set();
    const scan = (txt) => {
      const m = String(txt || "").match(MASK_TOKEN_RE);
      if (m) m.forEach((tok) => found.add(tok));
    };
    if (incident && incident.signal) scan(JSON.stringify(incident.signal));
    if (trace && trace.evidence) Object.values(trace.evidence).forEach((ev) => scan(ev.content));
    return Array.from(found);
  }

  function extractDependencies(trace) {
    const inc = state.incidents.find((i) => i.id === state.currentId);
    const source = inc && inc.signal && inc.signal.source ? String(inc.signal.source) : null;
    const files = new Set();
    const res = trace && trace.result;
    if (res && res.court && Array.isArray(res.court.scoreboard)) {
      res.court.scoreboard.forEach((s) => {
        (s.predictions || []).forEach((p) => {
          if (p.status === "confirmed" && p.path && !p.path.startsWith("(")) files.add(p.path);
        });
      });
    }
    const chain = res && Array.isArray(res.causal_chain) ? res.causal_chain : [];
    return { source, files: Array.from(files), chain };
  }

  /* ------------------------------------------------------------------------
     Stage Derivation (strictly from backend trace — never fabricated)
     ------------------------------------------------------------------------ */
  function deriveStagesFromTrace(trace, elapsed) {
    const rt = Array.isArray(trace.reasoning_trace) ? trace.reasoning_trace : [];
    const res = trace.result;
    const reconEntry = rt.find((t) => t.phase === "recon");
    const invEntries = rt.filter((t) => t.phase === "investigator");
    const invErrs = rt.filter((t) => t.phase === "investigator_error");
    const judgeEntries = rt.filter((t) => String(t.phase || "").startsWith("judge_round"));
    const scoreboard = (res && res.court && res.court.scoreboard) || [];
    const allPreds = scoreboard.flatMap((s) => s.predictions || []);
    const refuted = allPreds.filter((p) => p.status === "refuted").length;

    return {
      meta: elapsed ? `Confirmed · ${elapsed}s` : "Confirmed from saved trace",
      items: {
        recon: reconEntry
          ? { status: "completed", note: "Completed", detail: `${(reconEntry.files || []).length} files indexed` }
          : { status: "pending", note: "Not recorded", detail: "Duration not stored" },
        inv: invEntries.length
          ? { status: "completed", note: "Completed", detail: `${invEntries.length} sample(s) · ${(trace.usage && trace.usage.calls) || "?"} calls` }
          : invErrs.length
            ? { status: "failed", note: "Failed", detail: `${invErrs.length} error(s)` }
            : { status: "pending", note: "Not recorded", detail: "Duration not stored" },
        skep: allPreds.length
          ? { status: "completed", note: "Completed", detail: `${allPreds.length} checks · ${refuted} refuted` }
          : { status: "pending", note: "Not recorded", detail: "Duration not stored" },
        judge: judgeEntries.length && res
          ? { status: "completed", note: "Completed", detail: `${res.court.verdict} · ${judgeEntries.length} round(s)` }
          : { status: "pending", note: "Not recorded", detail: "Duration not stored" }
      }
    };
  }

  /* ------------------------------------------------------------------------
     Navigation & Mobile Sidebar
     ------------------------------------------------------------------------ */
  function setView(viewName) {
    state.view = viewName;
    $$(".nav-item[data-view]").forEach((btn) => btn.classList.toggle("active", btn.dataset.view === viewName));
    ["dashboard", "details", "approval"].forEach((v) => $(`#view-${v}`).classList.toggle("hidden", v !== viewName));
    closeMobileSidebar();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  function openMobileSidebar() { $("#sidebar").classList.add("open"); $("#sidebarBackdrop").classList.add("open"); }
  function closeMobileSidebar() { $("#sidebar").classList.remove("open"); $("#sidebarBackdrop").classList.remove("open"); }

  /* ------------------------------------------------------------------------
     Sidebar Incident List
     ------------------------------------------------------------------------ */
  function renderIncidentList() {
    const q = state.query.trim().toLowerCase();
    const savedTotal = state.incidents.filter((i) => i.has_trace).length;
    $("#incCount").textContent = `${savedTotal}/${state.incidents.length}`;

    if (!state.incidents.length) {
      $("#incList").innerHTML = `<div class="inc-empty">No incidents found in data/incidents.</div>`;
      return;
    }

    const rows = state.incidents.filter((inc) => {
      if (state.filter === "saved" && !inc.has_trace) return false;
      if (!q) return true;
      const src = String((inc.signal && inc.signal.source) || "").toLowerCase();
      return inc.id.toLowerCase().includes(q) || inc.alert.toLowerCase().includes(q) || src.includes(q);
    });

    if (!rows.length) {
      $("#incList").innerHTML = `<div class="inc-empty">${state.filter === "saved" ? "No saved runs match this filter." : "No incidents match your search."}</div>`;
      return;
    }

    $("#incList").innerHTML = rows.map((inc) => {
      const sig = inc.signal || {};
      const sev = sig.severity_hint || "";
      const ts = sig.fired_at ? String(sig.fired_at).replace("T", " ").replace("Z", "") : "No timestamp";
      const src = sig.source ? String(sig.source) : "unknown";
      return `<button type="button" class="inc-card ${inc.id === state.currentId ? "selected" : ""}" data-id="${esc(inc.id)}" role="listitem">
        <div class="inc-top">
          <span class="inc-id">${esc(inc.id)}</span>
          <span class="inc-badges">
            ${sev ? `<span class="chip ${severityClass(sev)}">${esc(sev)}</span>` : ""}
            ${inc.has_trace ? `<span class="chip success">Saved</span>` : `<span class="chip">New</span>`}
          </span>
        </div>
        <div class="inc-alert">${esc(inc.alert || inc.id)}</div>
        <div class="inc-meta">
          <span>${esc(src)}</span>
          <span>${esc(ts.slice(0, 16))}</span>
        </div>
      </button>`;
    }).join("");

    $$(".inc-card").forEach((btn) => btn.addEventListener("click", () => {
      selectIncident(btn.dataset.id);
      closeMobileSidebar();
    }));
  }

  function updateApprovalBadge() {
    const badge = $("#navApprovalBadge");
    const st = (state.approval && state.approval.status) || "pending";
    badge.className = `nav-badge ${st === "pending" ? "" : st}`;
    badge.textContent = statusBadgeLabel(st);
  }

  /* ------------------------------------------------------------------------
     Incident Overview (Hero + 4 KPI Metric Cards)
     ------------------------------------------------------------------------ */
  function renderOverview() {
    const inc = state.incidents.find((i) => i.id === state.currentId);
    if (!inc) return;
    const sig = inc.signal || {};
    const sev = sig.severity_hint || (state.trace && state.trace.result && state.trace.result.severity);

    $("#ovId").textContent = inc.id;
    $("#ovTitle").textContent = safeVal(sig.alert, inc.id);
    $("#ovSource").textContent = safeVal(sig.source);
    $("#ovFired").textContent = safeVal(sig.fired_at);

    const ovSev = $("#ovSev");
    if (sev) {
      ovSev.className = `chip ${severityClass(sev)}`;
      ovSev.textContent = `severity: ${sev}`;
    } else {
      ovSev.className = "chip hidden";
    }

    const invSt = $("#ovInvStatus");
    if (state.jobRunning) {
      invSt.className = "chip rose";
      invSt.textContent = "Investigation running";
    } else if (state.jobError) {
      invSt.className = "chip critical";
      invSt.textContent = "Failed";
    } else if (state.trace) {
      invSt.className = "chip success";
      invSt.textContent = state.elapsed ? `Completed (${state.elapsed}s)` : "Saved trace loaded";
    } else if (inc.has_trace) {
      invSt.className = "chip info";
      invSt.textContent = "Saved run ready";
    } else {
      invSt.className = "chip";
      invSt.textContent = "Not investigated";
    }

    const dev = computeDeviation(sig.observed, sig.expected);
    $("#ovMetrics").innerHTML = `
      <div class="kpi-card">
        <div class="kpi-head">
          <span>Metric Name</span>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 3v18h18"/><path d="m19 9-5 5-4-4-3 3"/></svg>
        </div>
        <div class="kpi-val small">${esc(safeVal(sig.metric))}</div>
        <div class="kpi-sub">Signal telemetry</div>
      </div>
      <div class="kpi-card observed">
        <div class="kpi-head">
          <span>Observed Value</span>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4M12 17h.01"/></svg>
        </div>
        <div class="kpi-val">${esc(safeVal(sig.observed))}</div>
        <div class="kpi-sub">Reported reading</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-head">
          <span>Expected Value</span>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>
        </div>
        <div class="kpi-val">${esc(safeVal(sig.expected))}</div>
        <div class="kpi-sub">Normal baseline</div>
      </div>
      <div class="kpi-card deviation">
        <div class="kpi-head">
          <span>Deviation</span>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 7 13.5 15.5 8.5 10.5 2 17"/><polyline points="16 7 22 7 22 13"/></svg>
        </div>
        <div class="kpi-val ${dev.cls}">${esc(dev.text)}</div>
        <div class="kpi-sub">${esc(dev.sub)}</div>
      </div>`;

    const extras = Object.entries(sig).filter(([k]) => !["alert", "source", "fired_at", "metric", "observed", "expected"].includes(k));
    const exEl = $("#ovExtraMeta");
    if (extras.length) {
      exEl.classList.remove("hidden");
      exEl.innerHTML = extras.map(([k, v]) => `<span>${esc(k.replace(/_/g, " "))}: <code>${esc(safeVal(v))}</code></span>`).join("");
    } else {
      exEl.classList.add("hidden");
    }

    $("#btnRunLive").disabled = state.jobRunning;
    $("#btnReplay").disabled = state.jobRunning || !inc.has_trace;
  }

  /* ------------------------------------------------------------------------
     Connected Agent Execution Pipeline
     ------------------------------------------------------------------------ */
  function renderStages() {
    $("#stageMeta").textContent = state.stageState.meta;
    $("#stageTrack").innerHTML = STAGES.map((st) => {
      const info = state.stageState.items[st.key] || { status: "pending", note: "Pending", detail: "Not started" };
      const chipCls = info.status === "completed" ? "success"
        : info.status === "running" ? "rose"
        : info.status === "failed" ? "critical" : "";
      const icon = info.status === "completed" ? "✓" : info.status === "failed" ? "✕" : st.num;
      return `<div class="pipe-step ${esc(info.status)}">
        <div class="pipe-top">
          <span class="pipe-node">${esc(icon)}</span>
          <span class="chip ${chipCls}">${esc(info.note)}</span>
        </div>
        <div class="pipe-name">${esc(st.name)}</div>
        <div class="pipe-desc">${esc(st.desc)}</div>
        <div class="pipe-meta">${esc(info.detail)}</div>
      </div>`;
    }).join("");
  }

  /* ------------------------------------------------------------------------
     Shared Verdict + Root Cause + Confidence Gauge
     ------------------------------------------------------------------------ */
  function renderVerdictCard(trace) {
    const res = trace.result;
    if (!res) {
      return `<div class="callout warning"><strong>No verdict produced</strong>The backend trace contains no final result object.</div>`;
    }
    const v = verdictLabel(res);
    const hasConf = typeof res.confidence === "number" && !Number.isNaN(res.confidence);
    const conf = hasConf ? Math.max(0, Math.min(1, res.confidence)) : 0;
    const tier = confidenceTier(hasConf ? res.confidence : null);
    const circ = 2 * Math.PI * 46;
    const dashOffset = hasConf ? circ * (1 - conf) : circ;
    const court = res.court || {};
    const ens = court.ensemble || {};
    const deps = extractDependencies(trace);

    return `<section class="card">
      <div class="card-head">
        <h3 class="card-title">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>
          Detection Result & Root Cause Analysis
        </h3>
        <div class="chip-row">
          ${court.margin != null ? `<span class="chip mono">margin ${esc(Number(court.margin).toFixed(3))}</span>` : ""}
          ${typeof ens.agreement === "number" ? `<span class="chip ${ens.agreement >= 0.66 ? "success" : "warning"}">agreement ${Math.round(ens.agreement * 100)}%</span>` : ""}
        </div>
      </div>

      <div class="grid-verdict">
        <div>
          <div class="chip-row">
            <span class="chip ${v.cls}">${esc(v.label)}</span>
            <span class="chip info">${esc(safeVal(res.failure_domain))}</span>
            <span class="chip ${severityClass(res.severity)}">severity: ${esc(safeVal(res.severity))}</span>
            ${court.verdict ? `<span class="chip">${esc(court.verdict)} verdict</span>` : ""}
          </div>
          <h4 class="verdict-headline">${esc(safeVal(res.root_cause))}</h4>
        </div>

        <div class="conf-card">
          <div class="ring ${tier.cls}">
            <svg viewBox="0 0 112 112" aria-label="Confidence score indicator">
              <circle class="track" cx="56" cy="56" r="46"/>
              <circle class="fill" cx="56" cy="56" r="46" stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${dashOffset.toFixed(1)}"/>
            </svg>
            <div class="ring-center">
              <strong>${hasConf ? `${Math.round(conf * 100)}%` : "N/A"}</strong>
              <span>confidence</span>
            </div>
          </div>
          <div class="conf-caption">${esc(tier.label)}<br>Computed from verified checks</div>
        </div>
      </div>

      <div class="rc-breakdown">
        <div class="rc-box">
          <label>What happened</label>
          <p>${esc(safeVal(res.root_cause))}</p>
        </div>
        <div class="rc-box">
          <label>Where it happened</label>
          <p>${deps.files.length ? esc(deps.files.join(", ")) : "Awaiting evidence"}</p>
        </div>
        <div class="rc-box">
          <label>Why it happened</label>
          <p>${deps.chain.length ? esc(deps.chain.join(" → ")) : "Awaiting evidence"}</p>
        </div>
      </div>
    </section>`;
  }

  /* ------------------------------------------------------------------------
     Dashboard Summary View
     ------------------------------------------------------------------------ */
  function renderDashboardSummary() {
    const el = $("#dashboardSummary");
    const inc = state.incidents.find((i) => i.id === state.currentId);

    if (state.jobError) {
      el.innerHTML = `<div class="callout critical"><strong>Investigation error</strong>${esc(state.jobError)}</div>`;
      return;
    }

    if (state.jobRunning) {
      el.innerHTML = `<div class="card">
        <div class="empty-state" style="border:none;padding:24px 16px">
          <div class="spinner" style="width:24px;height:24px;margin:0 auto 12px;border-width:3px"></div>
          <h3>Live investigation running on backend</h3>
          <p>Waiting for verified outputs from Recon, Investigator, Skeptic, and Judge. Stages remain marked Running or Pending until confirmed by the backend.</p>
        </div>
      </div>`;
      return;
    }

    if (!state.trace) {
      el.innerHTML = `<div class="empty-state">
        <div class="empty-icon">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="m16 16 3-8 3 8c-.87.65-1.92 1-3 1s-2.13-.35-3-1Z"/><path d="m2 16 3-8 3 8c-.87.65-1.92 1-3 1s-2.13-.35-3-1Z"/><path d="M7 21h10"/><path d="M12 3v18"/><path d="M3 7h2c2 0 5-1 7-2 2 1 5 2 7 2h2"/></svg>
        </div>
        <h3>${inc && inc.has_trace ? "Saved court trace ready to replay" : "No investigation results yet"}</h3>
        <p>${inc && inc.has_trace
          ? "Replay the saved run to examine the verified root cause, hypothesis scoreboard, evidence inspector, and approval package — or run a fresh live investigation."
          : "Click Run Live Investigation to sweep read-only files, test competing hypotheses, and calculate a verified confidence score."}</p>
        ${inc && inc.has_trace ? `<button class="btn primary" id="emptyReplayBtn" type="button">Replay Saved Run</button>` : ""}
      </div>`;
      const btn = $("#emptyReplayBtn");
      if (btn) btn.addEventListener("click", replaySavedRun);
      return;
    }

    const res = state.trace.result || {};
    const sb = (res.court && res.court.scoreboard) || [];
    const preds = sb.flatMap((s) => s.predictions || []);
    const confCount = preds.filter((p) => p.status === "confirmed").length;
    const refCount = preds.filter((p) => p.status === "refuted").length;
    const susCount = (res.suspicious_content_found || []).length;
    const missCount = (res.missing_evidence || []).length;
    const usage = state.trace.usage || {};
    const totalTokens = Number(usage.prompt_tokens || 0) + Number(usage.output_tokens || 0);

    el.innerHTML = `
      ${renderVerdictCard(state.trace)}
      <div class="summary-stats" style="margin-top:14px">
        <div class="kpi-card"><div class="kpi-head"><span>Hypotheses</span></div><div class="kpi-val small">${sb.length} tested</div></div>
        <div class="kpi-card"><div class="kpi-head"><span>Checks</span></div><div class="kpi-val small">${preds.length} (${confCount} ok / ${refCount} ref)</div></div>
        <div class="kpi-card"><div class="kpi-head"><span>Security Flags</span></div><div class="kpi-val small">${susCount ? `${susCount} quarantined` : "0 detected"}</div></div>
        <div class="kpi-card"><div class="kpi-head"><span>Missing Evidence</span></div><div class="kpi-val small">${missCount} item(s)</div></div>
        <div class="kpi-card"><div class="kpi-head"><span>LLM Compute</span></div><div class="kpi-val small">${usage.calls != null ? `${usage.calls} calls · ${totalTokens.toLocaleString()} tok` : "Not available"}</div></div>
      </div>
      <div class="action-row" style="margin-top:14px">
        <button class="btn primary" id="dashToDetails" type="button">Explore Investigation Details →</button>
        <button class="btn secondary" id="dashToApproval" type="button">Open Approval Package →</button>
      </div>`;

    $("#dashToDetails").addEventListener("click", () => setView("details"));
    $("#dashToApproval").addEventListener("click", () => setView("approval"));
  }

  /* ------------------------------------------------------------------------
     Evidence Log Renderer (Monospace + Severity Highlighting)
     ------------------------------------------------------------------------ */
  function renderCodeLines(content, query, pattern, taintedList) {
    const q = String(query || "").trim().toLowerCase();
    let rx = null;
    if (pattern) {
      try { rx = new RegExp(pattern, "gi"); } catch { rx = null; }
    }
    let matches = 0;
    const lines = String(content || "").split("\n");
    const html = lines.map((line, idx) => {
      if (q && !line.toLowerCase().includes(q)) return "";
      const isTainted = taintedList.some((t) => line.includes(t));
      const isMatch = rx ? rx.test(line) : false;
      if (rx) rx.lastIndex = 0;
      if (isMatch) matches++;

      const sevCls = /\b(ERROR|FATAL|CRITICAL)\b|Exception|KeyError|Traceback/i.test(line) ? "err"
        : /\bWARN(ING)?\b|timeout|retry/i.test(line) ? "warn"
        : /\bINFO\b/i.test(line) ? "info" : "";

      let body = esc(line);
      if (rx) {
        let out = "", last = 0, m, guard = 0;
        rx.lastIndex = 0;
        while ((m = rx.exec(line)) !== null && guard++ < 25) {
          if (m.index > last) out += esc(line.slice(last, m.index));
          out += `<mark class="hit">${esc(m[0])}</mark>`;
          last = m.index + m[0].length;
          if (!m[0].length) rx.lastIndex++;
        }
        if (last < line.length) out += esc(line.slice(last));
        body = out || esc(line);
      } else {
        body = body.replace(TS_RE, (ts) => `<span class="ts-tok">${ts}</span>`);
      }

      return `<div class="code-line ${sevCls} ${isMatch ? "match" : ""} ${isTainted ? "tainted" : ""}">
        <span class="lno">${idx + 1}</span>
        <span class="ltx">${body}${isTainted ? `<span class="taint-tag">UNTRUSTED · QUARANTINED</span>` : ""}</span>
      </div>`;
    }).join("");

    return {
      html: html || `<div style="padding:18px;color:var(--text-muted)">No lines match the current filter.</div>`,
      matches,
      hasRx: Boolean(rx)
    };
  }

  function renderInspectorBody(trace) {
    const res = trace.result || {};
    const evidence = trace.evidence || {};
    const eids = Object.keys(evidence);
    const susLines = res.suspicious_content_found || [];
    const maskedTokens = extractMaskedTokens(trace, state.incidents.find((i) => i.id === state.currentId));

    if (!eids.length) {
      return `<div class="empty-state" style="padding:26px"><h3>No evidence records</h3><p>This trace contains no retrieved evidence artifacts.</p></div>`;
    }

    if (state.inspectorTab === "logs") {
      if (!state.inspectorEid || !evidence[state.inspectorEid]) state.inspectorEid = eids[0];
      const ev = evidence[state.inspectorEid];
      const tainted = susLines.map((s) => s.replace(/^E\d+:\s*/, "").trim()).filter(Boolean);
      const rendered = renderCodeLines(ev.content, state.inspectorQuery, "", tainted);
      return `<div class="inspector-pane">
        <div class="inspector-toolbar">
          <select id="inspSelect" aria-label="Select evidence record">
            ${eids.map((id) => {
              const e = evidence[id];
              const path = e.args && e.args.path ? ` · ${e.args.path}` : "";
              return `<option value="${esc(id)}" ${id === state.inspectorEid ? "selected" : ""}>${esc(id)} · ${esc(e.tool)}${esc(path)}</option>`;
            }).join("")}
          </select>
          <div class="input-wrap" style="flex:1;min-width:190px">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
            <input class="input has-icon" id="inspSearch" type="search" value="${esc(state.inspectorQuery)}" placeholder="Search within evidence…">
          </div>
          <button class="btn tertiary" id="inspCopy" type="button">Copy</button>
        </div>
        <div class="code-viewer">${rendered.html}</div>
      </div>`;
    }

    if (state.inspectorTab === "timeline") {
      const tl = dedupeTimeline(res.timeline);
      const milestones = (trace.reasoning_trace || []).map((t) => ({
        phase: t.phase || "step",
        detail: t.files ? `${t.files.length} files read`
          : t.verdict ? `${t.verdict.state} (conf ${t.verdict.confidence})`
          : t.sample ? `Sample ${t.sample}` : (t.error || "Recorded")
      }));
      return `<div class="inspector-pane grid-2">
        <div>
          <h4 class="card-title" style="margin-bottom:10px">Chronological Events</h4>
          ${tl.length ? `<ul class="timeline">${tl.map((t) => {
            const cls = /error|fail|exception|critical/i.test(t.event) ? "critical" : /warn|timeout/i.test(t.event) ? "warning" : "info";
            const txt = t.time && String(t.event || "").startsWith(t.time) ? String(t.event).slice(t.time.length).trim() : String(t.event || "");
            return `<li class="tl-item ${cls}">
              <div class="tl-top"><span class="tl-time">${esc(t.time || "Not available")}</span><span>${t.evidence.map((e) => `<button type="button" class="eid-btn" data-eid="${esc(e)}">${esc(e)}</button>`).join(" ")}</span></div>
              <div class="tl-text">${esc(txt)}</div>
            </li>`;
          }).join("")}</ul>` : `<p class="muted">No timestamped events in confirmed evidence.</p>`}
        </div>
        <div>
          <h4 class="card-title" style="margin-bottom:10px">Pipeline Milestones</h4>
          <div class="table-wrap"><table class="data-table">
            <thead><tr><th>Phase</th><th>Outcome</th></tr></thead>
            <tbody>${milestones.map((m) => `<tr><td class="mono">${esc(m.phase)}</td><td>${esc(m.detail)}</td></tr>`).join("")}</tbody>
          </table></div>
        </div>
      </div>`;
    }

    if (state.inspectorTab === "security") {
      return `<div class="inspector-pane grid-2">
        <div class="callout ${susLines.length ? "critical" : "success"}">
          <strong>${susLines.length ? "Suspicious instruction-like text quarantined" : "No instruction-like text detected"}</strong>
          ${susLines.length
            ? `<p>Untrusted instructions were flagged deterministically and excluded from evidence scoring.</p>${susLines.map((s) => `<div class="quarantine-line">${esc(s)}</div>`).join("")}`
            : `<p>All logs, configs, tickets, and commit messages were scanned and treated purely as data.</p>`}
        </div>
        <div class="callout info">
          <strong>Sandbox & Masking Status</strong>
          <ul>
            <li>Tools: read-only and path-confined to the incident directory.</li>
            <li>Mode: advisor only — zero write or execution permissions.</li>
            <li>Masking: ${maskedTokens.length ? `Observed ${maskedTokens.map((t) => `<code>${esc(t)}</code>`).join(", ")}` : "Active — no secrets or PII patterns triggered in this trace."}</li>
          </ul>
        </div>
      </div>`;
    }

    return `<div class="inspector-pane">
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Ref</th><th>Tool</th><th>Arguments</th><th>Size</th><th>Action</th></tr></thead>
          <tbody>${eids.map((id) => {
            const ev = evidence[id];
            return `<tr>
              <td><button type="button" class="eid-btn" data-eid="${esc(id)}">${esc(id)}</button></td>
              <td class="mono">${esc(ev.tool || "—")}</td>
              <td class="mono">${esc(Object.keys(ev.args || {}).length ? JSON.stringify(ev.args) : "—")}</td>
              <td class="mono">${String(ev.content || "").length} chars</td>
              <td><button type="button" class="btn tertiary" data-eid="${esc(id)}">Open</button></td>
            </tr>`;
          }).join("")}</tbody>
        </table>
      </div>
      <div class="action-row" style="margin-top:12px">
        <button class="btn tertiary" id="btnCopyTrace" type="button">Copy Trace JSON</button>
        <button class="btn tertiary" id="btnDownloadTrace" type="button">Download Trace (.json)</button>
      </div>
      <details class="raw-json">
        <summary>Inspect raw verdict JSON</summary>
        <pre>${esc(JSON.stringify(res, null, 2))}</pre>
      </details>
    </div>`;
  }

  /* ------------------------------------------------------------------------
     Investigation Details View (Organized Collapsible Panels)
     ------------------------------------------------------------------------ */
  function renderDetails() {
    const el = $("#detailsContent");
    if (!state.trace || !state.trace.result) {
      el.innerHTML = `<div class="empty-state">
        <div class="empty-icon"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/></svg></div>
        <h3>No investigation results loaded</h3>
        <p>Run a Live Investigation or Replay a Saved Run from the Incident Dashboard to inspect hypotheses, key evidence, timeline, dependencies, and logs.</p>
        <button class="btn primary" id="detToDash" type="button">Go to Incident Dashboard</button>
      </div>`;
      $("#detToDash").addEventListener("click", () => setView("dashboard"));
      return;
    }

    const trace = state.trace;
    const res = trace.result;
    const evidence = trace.evidence || {};
    const sb = (res.court && res.court.scoreboard) || [];
    const hypsOut = res.hypotheses || [];
    const quotes = res.supporting_evidence || [];
    const tl = dedupeTimeline(res.timeline);
    const deps = extractDependencies(trace);
    const sus = res.suspicious_content_found || [];
    const miss = res.missing_evidence || [];
    const maskedTokens = extractMaskedTokens(trace, state.incidents.find((i) => i.id === state.currentId));

    const contraRows = [];
    sb.forEach((s) => (s.predictions || []).forEach((p) => {
      if (p.status === "refuted") {
        contraRows.push({ eid: p.eid || "", quote: p.claim, source: p.path || "Not available", time: "Not available", classification: "Contradicting" });
      }
    }));

    const keyEvRows = [
      ...quotes.map((q) => {
        const ev = evidence[q.id] || {};
        const tsMatch = String(q.quote || "").match(TS_RE);
        return {
          eid: q.id,
          quote: q.quote,
          source: ev.args && ev.args.path ? `${ev.tool} · ${ev.args.path}` : (ev.tool || "Not available"),
          time: tsMatch ? tsMatch[0] : "Not available",
          classification: "Supporting"
        };
      }),
      ...contraRows.slice(0, 6)
    ];

    el.innerHTML = `
      ${renderVerdictCard(trace)}

      <!-- Hypothesis Scoreboard (Collapsible) -->
      <details class="panel" open>
        <summary>
          <span class="card-title"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>Hypothesis Scoreboard</span>
          <span class="panel-sum-right"><span class="count-pill">${sb.length} hypotheses</span>${CHEV_SVG}</span>
        </summary>
        <div class="panel-body">
          <div class="seg-tabs" style="max-width:340px;margin-bottom:13px">
            <button type="button" class="seg-tab pf ${state.predFilter === "all" ? "active" : ""}" data-pf="all">All</button>
            <button type="button" class="seg-tab pf ${state.predFilter === "confirmed" ? "active" : ""}" data-pf="confirmed">Confirmed</button>
            <button type="button" class="seg-tab pf ${state.predFilter === "refuted" ? "active" : ""}" data-pf="refuted">Refuted</button>
            <button type="button" class="seg-tab pf ${state.predFilter === "unverifiable" ? "active" : ""}" data-pf="unverifiable">Unverified</button>
          </div>
          <div class="hyp-grid">
            ${sb.map((s, idx) => {
              const rawStatus = (hypsOut[idx] && hypsOut[idx].status) || "unverified";
              const label = rawStatus === "supported" ? "Supported" : rawStatus === "rejected" ? "Rejected" : "Inconclusive";
              const cls = rawStatus === "supported" ? "success" : rawStatus === "rejected" ? "critical" : "warning";
              const tot = Math.max(1, (s.confirmed || 0) + (s.refuted || 0) + (s.unverifiable || 0));
              const cp = Math.round(((s.confirmed || 0) / tot) * 100);
              const rp = Math.round(((s.refuted || 0) / tot) * 100);
              const up = Math.max(0, 100 - cp - rp);
              const preds = s.predictions || [];
              return `<article class="hyp-card ${esc(rawStatus)}">
                <div class="hyp-head">
                  <span class="hyp-id">${esc(s.id)} · support ${Number(s.support || 0).toFixed(2)}</span>
                  <span class="chip ${cls}">${esc(label)}</span>
                </div>
                <h4 class="hyp-title">${esc(s.title)}</h4>
                <div class="support-bar"><div class="seg-sup" style="width:${cp}%"></div><div class="seg-con" style="width:${rp}%"></div><div class="seg-unv" style="width:${up}%"></div></div>
                <div class="hyp-stats">
                  <span class="c-sup">Supporting: ${s.confirmed}</span>
                  <span class="c-con">Contradicting: ${s.refuted}</span>
                  <span class="c-unv">Unverified: ${s.unverifiable}</span>
                  <span>${s.independent_sources} src</span>
                </div>
                <details class="preds-fold" ${idx === 0 ? "open" : ""}>
                  <summary>${preds.length} falsifiable prediction(s)</summary>
                  <ul class="pred-list">
                    ${preds.map((p) => {
                      const ic = p.status === "confirmed" ? "✓" : p.status === "refuted" ? "✕" : "?";
                      const dim = state.predFilter !== "all" && p.status !== state.predFilter ? "dim" : "";
                      return `<li class="pred-item ${esc(p.status)} ${p.eid ? "clickable" : ""} ${dim}" ${p.eid ? `data-eid="${esc(p.eid)}" data-pat="${esc(p.pattern || "")}"` : ""}>
                        <span class="pred-ic">${ic}</span>
                        <div>
                          <div class="pred-claim">${esc(p.claim)}</div>
                          <div class="pred-meta">
                            <span>${esc(p.path)}</span>
                            <span>/${esc(p.pattern)}/</span>
                            <span>expect ${esc(p.expect)}</span>
                            <span>wt ${esc(p.weight)}</span>
                            ${p.eid ? `<span class="eid-btn">${esc(p.eid)}</span>` : ""}
                          </div>
                        </div>
                      </li>`;
                    }).join("")}
                  </ul>
                </details>
              </article>`;
            }).join("")}
          </div>
        </div>
      </details>

      <!-- Key Evidence & Timeline -->
      <div class="grid-2">
        <details class="panel" open>
          <summary>
            <span class="card-title"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>Key Evidence</span>
            <span class="panel-sum-right"><span class="count-pill">${keyEvRows.length}</span>${CHEV_SVG}</span>
          </summary>
          <div class="panel-body">
            ${keyEvRows.length ? `<div class="ev-list">${keyEvRows.map((row) => `
              <div class="ev-item ${row.classification === "Contradicting" ? "contradicting" : ""}">
                <div class="ev-head">
                  <span class="chip ${row.classification === "Supporting" ? "success" : "critical"}">${esc(row.classification)}</span>
                  ${row.eid ? `<button type="button" class="eid-btn" data-eid="${esc(row.eid)}">${esc(row.eid)}</button>` : `<span class="chip">No ref</span>`}
                </div>
                <div class="ev-quote">${esc(row.quote)}</div>
                <div class="ev-meta"><span>Source: ${esc(row.source)}</span><span>Timestamp: ${esc(row.time)}</span></div>
              </div>`).join("")}</div>` : `<p class="muted">Awaiting verified evidence.</p>`}
          </div>
        </details>

        <details class="panel" open>
          <summary>
            <span class="card-title"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></svg>Incident Timeline</span>
            <span class="panel-sum-right"><span class="count-pill">${tl.length} events</span>${CHEV_SVG}</span>
          </summary>
          <div class="panel-body">
            ${tl.length ? `<ul class="timeline">${tl.map((t) => {
              const cls = /error|fail|exception|critical/i.test(t.event) ? "critical" : /warn|timeout/i.test(t.event) ? "warning" : "info";
              const txt = t.time && String(t.event || "").startsWith(t.time) ? String(t.event).slice(t.time.length).trim() : String(t.event || "");
              return `<li class="tl-item ${cls}">
                <div class="tl-top"><span class="tl-time">${esc(t.time || "Not available")}</span><span>${t.evidence.map((e) => `<button type="button" class="eid-btn" data-eid="${esc(e)}">${esc(e)}</button>`).join(" ")}</span></div>
                <div class="tl-text">${esc(txt)}</div>
              </li>`;
            }).join("")}</ul>` : `<p class="muted">No timestamped events in confirmed evidence.</p>`}
          </div>
        </details>
      </div>

      <!-- Dependency Analysis -->
      <details class="panel" open>
        <summary>
          <span class="card-title"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="6" cy="6" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="12" cy="18" r="3"/><path d="M8.5 7.5 11 15M15.5 7.5 13 15"/></svg>Dependency Analysis</span>
          <span class="panel-sum-right"><span class="chip">Derived from evidence</span>${CHEV_SVG}</span>
        </summary>
        <div class="panel-body">
          ${(deps.source || deps.files.length || deps.chain.length) ? `
            <div class="dep-list" style="margin-bottom:${deps.chain.length ? "11px" : "0"}">
              ${deps.source ? `<span class="dep-node origin">origin: ${esc(deps.source)}</span>` : ""}
              ${deps.files.map((f) => `<span class="dep-arrow">→</span><span class="dep-node affected">${esc(f)}</span>`).join("")}
            </div>
            ${deps.chain.length ? `<div class="dep-list">${deps.chain.map((step, i) => `${i ? `<span class="dep-arrow">→</span>` : ""}<span class="dep-node">${esc(step)}</span>`).join("")}</div>` : ""}
          ` : `<p class="muted">Awaiting upstream/downstream dependency evidence.</p>`}
        </div>
      </details>

      <!-- Security & Missing Evidence -->
      <div class="grid-2">
        <details class="panel" open>
          <summary>
            <span class="card-title"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>Security Findings</span>
            <span class="panel-sum-right"><span class="chip ${sus.length ? "critical" : "success"}">${sus.length ? `${sus.length} flagged` : "Clean"}</span>${CHEV_SVG}</span>
          </summary>
          <div class="panel-body">
            <div class="callout ${sus.length ? "critical" : "success"}" style="margin-bottom:10px">
              <strong>${sus.length ? `${sus.length} suspicious instruction(s) quarantined` : "No prompt-injection instructions detected"}</strong>
              ${sus.length ? sus.map((s) => `<div class="quarantine-line">${esc(s)}</div>`).join("") : `<p>All untrusted inputs scanned deterministically.</p>`}
            </div>
            <div class="callout info">
              <strong>Data Protection</strong>
              <ul>
                <li>Read-only tools confined to incident directory.</li>
                <li>Masking: ${maskedTokens.length ? `Observed ${maskedTokens.join(", ")}` : "Active (no patterns triggered)."}</li>
              </ul>
            </div>
          </div>
        </details>

        <details class="panel" open>
          <summary>
            <span class="card-title"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4M12 17h.01"/></svg>Missing Evidence</span>
            <span class="panel-sum-right"><span class="chip ${miss.length ? "warning" : "success"}">${miss.length} item(s)</span>${CHEV_SVG}</span>
          </summary>
          <div class="panel-body">
            ${miss.length ? `<div class="callout warning"><strong>Additional evidence recommended</strong><ul>${miss.map((m) => `<li>${esc(m)}</li>`).join("")}</ul></div>` : `<div class="callout success"><strong>No missing evidence flagged</strong><p>All predictions evaluated without flagged caveats.</p></div>`}
          </div>
        </details>
      </div>

      <!-- Evidence Inspector -->
      <section class="card">
        <div class="card-head">
          <h3 class="card-title"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>Evidence Inspector</h3>
          <span class="chip mono">${Object.keys(evidence).length} records</span>
        </div>
        <div class="inspector-tabs" role="tablist">
          ${["logs", "timeline", "security", "artifacts"].map((tab) =>
            `<button type="button" class="itab ${state.inspectorTab === tab ? "active" : ""}" data-itab="${tab}" role="tab" aria-selected="${state.inspectorTab === tab}">${tab[0].toUpperCase() + tab.slice(1)}</button>`
          ).join("")}
        </div>
        <div id="inspectorBody">${renderInspectorBody(trace)}</div>
      </section>
    `;

    bindDetailsEvents();
  }

  function bindDetailsEvents() {
    $$(".pf").forEach((btn) => btn.addEventListener("click", () => {
      state.predFilter = btn.dataset.pf;
      $$(".pf").forEach((b) => b.classList.toggle("active", b === btn));
      $$(".pred-item").forEach((li) => {
        const cls = ["confirmed", "refuted", "unverifiable"].find((c) => li.classList.contains(c));
        li.classList.toggle("dim", state.predFilter !== "all" && cls !== state.predFilter);
      });
    }));

    $$(".itab").forEach((btn) => btn.addEventListener("click", () => {
      state.inspectorTab = btn.dataset.itab;
      $$(".itab").forEach((b) => {
        const on = b === btn;
        b.classList.toggle("active", on);
        b.setAttribute("aria-selected", String(on));
      });
      $("#inspectorBody").innerHTML = renderInspectorBody(state.trace);
      bindInspectorDynamicEvents();
    }));

    bindInspectorDynamicEvents();
  }

  function bindInspectorDynamicEvents() {
    const sel = $("#inspSelect");
    if (sel) sel.addEventListener("change", () => {
      state.inspectorEid = sel.value;
      $("#inspectorBody").innerHTML = renderInspectorBody(state.trace);
      bindInspectorDynamicEvents();
    });
    const srch = $("#inspSearch");
    if (srch) srch.addEventListener("input", () => {
      state.inspectorQuery = srch.value;
      const ev = state.trace.evidence[state.inspectorEid];
      const tainted = ((state.trace.result && state.trace.result.suspicious_content_found) || [])
        .map((s) => s.replace(/^E\d+:\s*/, "").trim()).filter(Boolean);
      const rendered = renderCodeLines(ev ? ev.content : "", state.inspectorQuery, "", tainted);
      const cv = $("#inspectorBody .code-viewer");
      if (cv) cv.innerHTML = rendered.html;
    });
    const cp = $("#inspCopy");
    if (cp) cp.addEventListener("click", () => {
      const ev = state.trace.evidence[state.inspectorEid];
      if (ev) copyText(ev.content, "Evidence content copied");
    });
    const cpTrace = $("#btnCopyTrace");
    if (cpTrace) cpTrace.addEventListener("click", () => copyText(JSON.stringify(state.trace, null, 2), "Trace JSON copied"));
    const dlTrace = $("#btnDownloadTrace");
    if (dlTrace) dlTrace.addEventListener("click", () => {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([JSON.stringify(state.trace, null, 2)], { type: "application/json" }));
      a.download = `${state.currentId || "incident"}.court.json`;
      a.click();
      showToast("Trace downloaded");
    });
  }

  /* ------------------------------------------------------------------------
     Approval Package View
     ------------------------------------------------------------------------ */
  function buildApprovalSummaryText() {
    const res = state.trace && state.trace.result;
    const appr = state.approval || { status: "pending", note: "" };
    return [
      `Incident Court — Approval Package (${state.currentId || "—"})`,
      `Status: ${statusBadgeLabel(appr.status)} (Advisor Only · No Remediation Executed)`,
      `Root Cause: ${res ? safeVal(res.root_cause) : "Awaiting evidence"}`,
      `Failure Domain: ${res ? safeVal(res.failure_domain) : "Not available"}`,
      `Confidence: ${res && typeof res.confidence === "number" ? res.confidence.toFixed(2) : "Not available"}`,
      appr.note ? `Reviewer Note: ${appr.note}` : ""
    ].filter(Boolean).join("\n");
  }

  function renderApproval() {
    const el = $("#approvalContent");
    const inc = state.incidents.find((i) => i.id === state.currentId);
    const sig = (inc && inc.signal) || {};
    const res = state.trace && state.trace.result;
    const appr = state.approval || { status: "pending", note: "", updated_at: null, history: [], remediation_executed: false };
    const statusCls = appr.status === "approved" ? "success"
      : appr.status === "rejected" ? "critical"
      : appr.status === "changes_requested" ? "warning" : "";

    if (!res) {
      el.innerHTML = `<div class="empty-state">
        <div class="empty-icon"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2 2 6.477 2 12s4.477 10 10 10z"/><path d="m9 12 2 2 4-4"/></svg></div>
        <h3>No approval package ready yet</h3>
        <p>Run a Live Investigation or Replay a Saved Run on <b>${esc(state.currentId || "this incident")}</b> to populate the root cause summary, impact, risks, and supporting evidence before recording a human decision.</p>
        <button class="btn primary" id="apprToDash" type="button">Go to Incident Dashboard</button>
      </div>`;
      $("#apprToDash").addEventListener("click", () => setView("dashboard"));
      return;
    }

    const deps = extractDependencies(state.trace);
    const quotes = res.supporting_evidence || [];
    const miss = res.missing_evidence || [];
    const proposedText = res.is_real_incident
      ? `Manual human remediation plan required for domain '${res.failure_domain}'. Inspect verified files (${deps.files.length ? deps.files.join(", ") : "see trace artifacts"}) before applying any controlled change. Level 1 Incident Court does not generate or execute automated fixes.`
      : "No corrective remediation recommended — evidence points to a benign/expected event. Confirm documented approval or maintenance calendar before closing.";

    el.innerHTML = `
      <div class="card">
        <div class="card-head">
          <h3 class="card-title"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2 2 6.477 2 12s4.477 10 10 10z"/><path d="m9 12 2 2 4-4"/></svg>Review Brief · ${esc(state.currentId)}</h3>
          <span class="chip ${statusCls}">Human status: ${esc(statusBadgeLabel(appr.status))}</span>
        </div>

        <div class="approval-grid">
          <div class="approval-field full">
            <h4>1. Root Cause Summary</h4>
            <p>${esc(safeVal(res.root_cause))}</p>
          </div>
          <div class="approval-field">
            <h4>2. Proposed Remediation (Advisor Only)</h4>
            <p>${esc(proposedText)}</p>
          </div>
          <div class="approval-field">
            <h4>3. Reason for Recommendation</h4>
            <p>Failure domain '${esc(safeVal(res.failure_domain))}' with computed confidence ${typeof res.confidence === "number" ? esc(res.confidence.toFixed(2)) : "Not available"}${deps.chain.length ? ` — ${esc(deps.chain.join(" → "))}.` : "."}</p>
          </div>
          <div class="approval-field">
            <h4>4. Expected Impact</h4>
            <p>Severity: ${esc(safeVal(res.severity))}. Target metric '${esc(safeVal(sig.metric))}' observed at ${esc(safeVal(sig.observed))} vs expected ${esc(safeVal(sig.expected))}.</p>
          </div>
          <div class="approval-field">
            <h4>5. Potential Risks</h4>
            ${miss.length ? `<ul>${miss.map((m) => `<li>${esc(m)}</li>`).join("")}</ul>` : `<p>Verify downstream consumers before any manual change.</p>`}
          </div>
          <div class="approval-field">
            <h4>6. Validation Approach</h4>
            <p>${sig.metric ? `Confirm '${esc(sig.metric)}' returns to expected range (${esc(safeVal(sig.expected))}) and re-run read-only Incident Court checks.` : "Re-verify alert signal and confirmed checks after any manual change."}</p>
          </div>
          <div class="approval-field">
            <h4>7. Rollback Considerations</h4>
            <p>Operators must capture existing versions/configs and verify a rollback checkpoint before making any manual change. Incident Court performs no backups or rollbacks.</p>
          </div>
          <div class="approval-field full">
            <h4>8. Supporting Evidence</h4>
            ${quotes.length ? `<div class="ev-list">${quotes.slice(0, 6).map((q) => `
              <div class="ev-item">
                <div class="ev-head"><span class="chip success">Supporting</span><button type="button" class="eid-btn" data-eid="${esc(q.id)}">${esc(q.id)}</button></div>
                <div class="ev-quote">${esc(q.quote)}</div>
              </div>`).join("")}</div>` : `<p class="muted">No verifiable verbatim quotes recorded.</p>`}
          </div>
        </div>
      </div>

      <div class="decision-box">
        <div class="card-head" style="margin-bottom:0">
          <h3 class="card-title">9. Human Approval Gate</h3>
          <span class="chip ${statusCls}">Current: ${esc(statusBadgeLabel(appr.status))}</span>
        </div>
        <p class="card-subtitle">Record your decision for audit purposes only. No automated remediation will ever be executed.</p>
        <textarea class="textarea" id="approvalNote" placeholder="Optional reviewer note, ticket link, or requested changes…">${esc(appr.note || "")}</textarea>
        <div class="action-row">
          <button class="btn primary" id="btnApprove" type="button">✓ Approve</button>
          <button class="btn warning-btn" id="btnChanges" type="button">↻ Request Changes</button>
          <button class="btn destructive" id="btnReject" type="button">✕ Reject</button>
          <span class="status-inline" id="approvalStatusText"></span>
        </div>
        ${Array.isArray(appr.history) && appr.history.length ? `
          <div style="margin-top:6px">
            <div class="nav-label" style="padding:0 0 6px">Decision Audit Log</div>
            <div class="history-list">
              ${appr.history.slice().reverse().map((h) => `
                <div class="history-item">
                  <span>
                    <span class="chip ${h.status === "approved" ? "success" : h.status === "rejected" ? "critical" : "warning"}">${esc(statusBadgeLabel(h.status))}</span>
                    <span style="margin-left:8px">${esc(h.note || "No note")}</span>
                  </span>
                  <span class="mono muted">${esc(h.updated_at || "—")} · no remediation executed</span>
                </div>`).join("")}
            </div>
          </div>` : ""}
      </div>`;

    $("#btnApprove").addEventListener("click", () => submitDecision("approved"));
    $("#btnChanges").addEventListener("click", () => submitDecision("changes_requested"));
    $("#btnReject").addEventListener("click", () => submitDecision("rejected"));
  }

  async function submitDecision(decision) {
    if (!state.currentId) return;
    const note = ($("#approvalNote") && $("#approvalNote").value) || "";
    const statusEl = $("#approvalStatusText");
    statusEl.className = "status-inline";
    statusEl.textContent = "Recording decision…";
    try {
      state.approval = await api(`/api/approval/${encodeURIComponent(state.currentId)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision, note })
      });
      updateApprovalBadge();
      renderApproval();
      showToast(`Decision recorded: ${statusBadgeLabel(decision)} (no automation)`);
    } catch (e) {
      statusEl.className = "status-inline error";
      statusEl.textContent = e.message;
    }
  }

  /* ------------------------------------------------------------------------
     Evidence Slide-Over Drawer
     ------------------------------------------------------------------------ */
  function openDrawer(eid, pattern = "") {
    if (!state.trace || !state.trace.evidence || !state.trace.evidence[eid]) return;
    state.drawerEid = eid;
    state.drawerPattern = pattern;
    const ev = state.trace.evidence[eid];
    $("#drawerTitle").innerHTML = `<span class="eid-btn">${esc(eid)}</span><span>${esc(ev.tool || "evidence")}</span>`;
    const argParts = Object.entries(ev.args || {}).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`);
    $("#drawerSub").textContent = argParts.length ? argParts.join(" · ") : "tool output";
    $("#drawerSearch").value = "";
    renderDrawerCode();
    $("#drawerBackdrop").classList.add("open");
    $("#evidenceDrawer").classList.add("open");
  }

  function renderDrawerCode() {
    if (!state.drawerEid || !state.trace) return;
    const ev = state.trace.evidence[state.drawerEid];
    const tainted = ((state.trace.result && state.trace.result.suspicious_content_found) || [])
      .map((s) => s.replace(/^E\d+:\s*/, "").trim()).filter(Boolean);
    const rendered = renderCodeLines(ev.content, $("#drawerSearch").value, state.drawerPattern, tainted);
    $("#drawerCode").innerHTML = rendered.html;
    const mb = $("#drawerMatchBadge");
    if (state.drawerPattern && rendered.hasRx) {
      mb.classList.remove("hidden");
      mb.textContent = `${rendered.matches} match${rendered.matches === 1 ? "" : "es"}`;
    } else {
      mb.classList.add("hidden");
    }
  }

  function closeDrawer() { $("#drawerBackdrop").classList.remove("open"); $("#evidenceDrawer").classList.remove("open"); }

  /* ------------------------------------------------------------------------
     Load, Select, Replay & Run Live
     ------------------------------------------------------------------------ */
  async function loadIncidents() {
    state.incidents = await api("/api/incidents");
    renderIncidentList();
    if (state.incidents.length) await selectIncident(state.incidents[0].id);
  }

  async function selectIncident(id) {
    state.currentId = id;
    state.trace = null;
    state.elapsed = null;
    state.jobError = null;
    state.predFilter = "all";
    state.inspectorEid = null;
    state.inspectorQuery = "";
    state.stageState = defaultStageState();
    $("#runStatus").textContent = "";
    $("#runStatus").className = "status-inline";
    closeDrawer();

    renderIncidentList();
    renderOverview();
    renderStages();
    renderDashboardSummary();
    renderDetails();

    try {
      state.approval = await api(`/api/approval/${encodeURIComponent(id)}`);
    } catch {
      state.approval = { incident: id, status: "pending", note: "", history: [], remediation_executed: false };
    }
    updateApprovalBadge();
    renderApproval();
  }

  async function replaySavedRun() {
    if (!state.currentId || state.jobRunning) return;
    state.jobError = null;
    const statusEl = $("#runStatus");
    statusEl.className = "status-inline";
    statusEl.innerHTML = `<span class="spinner"></span><span>Loading saved trace…</span>`;
    try {
      const data = await api(`/api/trace/${encodeURIComponent(state.currentId)}`);
      state.trace = data;
      state.elapsed = null;
      state.stageState = deriveStagesFromTrace(data, null);
      statusEl.textContent = "Saved trace loaded (read-only)";
      renderOverview();
      renderStages();
      renderDashboardSummary();
      renderDetails();
      renderApproval();
      showToast("Saved run loaded");
    } catch (e) {
      state.jobError = e.message;
      statusEl.className = "status-inline error";
      statusEl.textContent = e.message;
      renderOverview();
      renderDashboardSummary();
    }
  }

  async function runLiveInvestigation() {
    if (!state.currentId || state.jobRunning) return;
    state.jobRunning = true;
    state.jobError = null;
    state.trace = null;
    pollActive = true;

    // Strictly honest status: never mark stages completed until backend returns verified trace.
    state.stageState = {
      meta: "Running on backend…",
      items: {
        recon: { status: "running", note: "Running", detail: "Backend pipeline active" },
        inv: { status: "running", note: "Active", detail: "Awaiting backend result" },
        skep: { status: "pending", note: "Pending", detail: "Runs after Investigator" },
        judge: { status: "pending", note: "Pending", detail: "Runs after Skeptic" }
      }
    };

    const statusEl = $("#runStatus");
    statusEl.className = "status-inline";
    statusEl.innerHTML = `<span class="spinner"></span><span>Starting investigation…</span>`;
    renderOverview();
    renderStages();
    renderDashboardSummary();

    try {
      const { job } = await api("/api/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ incident: state.currentId })
      });
      while (pollActive) {
        await sleep(1100);
        const j = await api(`/api/job/${encodeURIComponent(job)}`);
        if (j.status === "running") {
          statusEl.innerHTML = `<span class="spinner"></span><span>Backend running · ${esc(j.elapsed)}s</span>`;
          state.stageState.meta = `Running · ${j.elapsed}s elapsed`;
          $("#stageMeta").textContent = state.stageState.meta;
          continue;
        }
        if (j.status === "error") throw new Error(j.error || "Investigation failed");
        state.trace = j.result;
        state.elapsed = j.elapsed;
        state.stageState = deriveStagesFromTrace(j.result, j.elapsed);
        const item = state.incidents.find((i) => i.id === state.currentId);
        if (item) item.has_trace = true;
        statusEl.textContent = `Completed in ${j.elapsed}s`;
        showToast(`Investigation completed in ${j.elapsed}s`);
        break;
      }
    } catch (e) {
      state.jobError = e.message;
      state.stageState = {
        meta: "Investigation failed",
        items: {
          recon: { status: "failed", note: "Failed", detail: "See error message" },
          inv: { status: "pending", note: "Stopped", detail: "—" },
          skep: { status: "pending", note: "Stopped", detail: "—" },
          judge: { status: "pending", note: "Stopped", detail: "—" }
        }
      };
      statusEl.className = "status-inline error";
      statusEl.textContent = e.message;
    } finally {
      state.jobRunning = false;
      pollActive = false;
      renderIncidentList();
      renderOverview();
      renderStages();
      renderDashboardSummary();
      renderDetails();
      renderApproval();
      fetchAnalytics();
    }
  }

  /* ------------------------------------------------------------------------
     Live Incident Analytics (Real /api/analytics Polling & Cross-Filtering)
     ------------------------------------------------------------------------ */
  function buildAnalyticsUrl() {
    const params = new URLSearchParams();
    const now = Date.now();
    const offsets = { "15m": 15 * 60e3, "1h": 3600e3, "24h": 24 * 3600e3, "7d": 7 * 24 * 3600e3 };
    if (offsets[state.analyticsRange]) {
      params.set("start", new Date(now - offsets[state.analyticsRange]).toISOString());
      params.set("end", new Date(now).toISOString());
    } else if (state.analyticsRange === "custom") {
      if (state.analyticsStart) params.set("start", `${state.analyticsStart}T00:00:00Z`);
      if (state.analyticsEnd) params.set("end", `${state.analyticsEnd}T23:59:59Z`);
    }
    if (state.analyticsService) params.set("service", state.analyticsService);
    if (state.analyticsSeverity) params.set("severity", state.analyticsSeverity);
    const qs = params.toString();
    return `/api/analytics${qs ? `?${qs}` : ""}`;
  }

  function renderAnalytics() {
    const data = state.analytics;
    if (!data || !window.CourtCharts) return;
    const C = window.CourtCharts;

    // Populate service dropdown once while keeping selection
    const svcSel = $("#analyticsServiceFilter");
    const curSvc = state.analyticsService;
    if (svcSel && Array.isArray(data.available_services)) {
      const opts = [`<option value="">All services</option>`]
        .concat(data.available_services.map((s) => `<option value="${esc(s)}" ${s === curSvc ? "selected" : ""}>${esc(s)}</option>`));
      svcSel.innerHTML = opts.join("");
    }
    const sevSel = $("#analyticsSeverityFilter");
    if (sevSel) sevSel.value = state.analyticsSeverity;
    $("#clearSevFilter").classList.toggle("hidden", !state.analyticsSeverity);

    $("#analyticsUpdated").textContent = `Updated: ${String(data.generated_at || "").slice(11, 19)} UTC`;
    $("#trendCountChip").textContent = `${data.total_incidents} incident${data.total_incidents === 1 ? "" : "s"}`;
    const perf = data.investigation_performance || {};
    $("#perfCountChip").textContent = `${perf.total_investigations || 0} saved`;

    C.renderTrendChart($("#chartTrend"), data.records || [], state.hiddenTrendSeries, {
      onToggleSeries: (key) => {
        if (state.hiddenTrendSeries.has(key)) state.hiddenTrendSeries.delete(key);
        else state.hiddenTrendSeries.add(key);
        renderAnalytics();
      },
      onClick: (incId) => {
        if (incId && state.incidents.some((i) => i.id === incId)) {
          selectIncident(incId);
          showToast(`Selected ${incId}`);
        }
      }
    });

    C.renderDonutChart($("#chartSeverity"), data.severity_distribution || {}, state.analyticsSeverity, {
      onClick: (sevKey) => {
        state.analyticsSeverity = state.analyticsSeverity === sevKey ? "" : (sevKey === "unknown" ? "" : sevKey);
        fetchAnalytics();
      }
    });

    C.renderAnomalyChart($("#chartAnomaly"), data.records || [], {
      onClick: (incId) => {
        if (incId && state.incidents.some((i) => i.id === incId)) {
          selectIncident(incId);
          showToast(`Inspected anomaly on ${incId}`);
        }
      }
    });

    const isDomain = state.analyticsDomMode === "domain";
    C.renderHorizontalBarChart(
      $("#chartDomain"),
      isDomain ? (data.domain_distribution || {}) : (data.service_distribution || {}),
      isDomain ? null : state.analyticsService,
      {
        onClick: (key) => {
          if (!isDomain) {
            state.analyticsService = state.analyticsService === key ? "" : key;
            fetchAnalytics();
          } else {
            const match = (data.records || []).find((r) => r.failure_domain === key);
            if (match) {
              selectIncident(match.id);
              showToast(`Jumped to ${match.id} (${key})`);
            }
          }
        }
      },
      isDomain ? "multi" : "#875A9E"
    );

    C.renderPerformanceChart($("#chartPerf"), perf);
    C.renderAgentChart($("#chartAgent"), data.agent_execution || {});
  }

  async function fetchAnalytics() {
    const errEl = $("#analyticsError");
    try {
      errEl.classList.add("hidden");
      const data = await api(buildAnalyticsUrl());
      state.analytics = data;
      renderAnalytics();
    } catch (e) {
      errEl.classList.remove("hidden");
      errEl.innerHTML = `<strong>Analytics fetch error</strong>${esc(e.message)}`;
    }
  }

  function configureAutoRefresh() {
    if (state.autoRefreshTimer) {
      clearInterval(state.autoRefreshTimer);
      state.autoRefreshTimer = null;
    }
    const enabled = $("#autoRefreshToggle").checked;
    const ms = parseInt($("#refreshIntervalSelect").value, 10) || 30000;
    if (enabled) {
      state.autoRefreshTimer = setInterval(fetchAnalytics, ms);
      $("#analyticsTransport").textContent = `Auto-poll ${ms / 1000}s`;
    } else {
      $("#analyticsTransport").textContent = "Polling · read-only";
    }
  }

  /* ------------------------------------------------------------------------
     Global Event Wiring
     ------------------------------------------------------------------------ */
  function bindEvents() {
    $$(".nav-item[data-view]").forEach((btn) => btn.addEventListener("click", () => setView(btn.dataset.view)));
    $("#btnDetailsBack").addEventListener("click", () => setView("dashboard"));
    $("#btnGoApproval").addEventListener("click", () => setView("approval"));
    $("#btnCopyApproval").addEventListener("click", () => copyText(buildApprovalSummaryText(), "Approval summary copied"));
    $("#btnRunLive").addEventListener("click", runLiveInvestigation);
    $("#btnReplay").addEventListener("click", replaySavedRun);

    $("#incSearch").addEventListener("input", (e) => { state.query = e.target.value; renderIncidentList(); });
    $$(".seg-tab[data-filter]").forEach((btn) => btn.addEventListener("click", () => {
      state.filter = btn.dataset.filter;
      $$(".seg-tab[data-filter]").forEach((b) => {
        const on = b === btn;
        b.classList.toggle("active", on);
        b.setAttribute("aria-selected", String(on));
      });
      renderIncidentList();
    }));

    $("#menuBtn").addEventListener("click", openMobileSidebar);
    $("#sidebarClose").addEventListener("click", closeMobileSidebar);
    $("#sidebarBackdrop").addEventListener("click", closeMobileSidebar);

    $("#drawerClose").addEventListener("click", closeDrawer);
    $("#drawerBackdrop").addEventListener("click", closeDrawer);
    $("#drawerSearch").addEventListener("input", renderDrawerCode);
    $("#drawerCopy").addEventListener("click", () => {
      if (state.drawerEid && state.trace && state.trace.evidence[state.drawerEid]) {
        copyText(state.trace.evidence[state.drawerEid].content, "Evidence copied");
      }
    });

    document.addEventListener("click", (e) => {
      const target = e.target.closest("[data-eid]");
      if (target && target.dataset.eid) openDrawer(target.dataset.eid, target.dataset.pat || "");
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") { closeDrawer(); closeMobileSidebar(); }
    });

    // Analytics toolbar wiring
    $$(".arange").forEach((btn) => btn.addEventListener("click", () => {
      state.analyticsRange = btn.dataset.range;
      $$(".arange").forEach((b) => b.classList.toggle("active", b === btn));
      $("#customRangeWrap").classList.toggle("hidden", state.analyticsRange !== "custom");
      if (state.analyticsRange !== "custom") fetchAnalytics();
    }));
    $("#applyCustomRange").addEventListener("click", () => {
      state.analyticsStart = $("#rangeStart").value;
      state.analyticsEnd = $("#rangeEnd").value;
      fetchAnalytics();
    });
    $("#analyticsServiceFilter").addEventListener("change", (e) => {
      state.analyticsService = e.target.value;
      fetchAnalytics();
    });
    $("#analyticsSeverityFilter").addEventListener("change", (e) => {
      state.analyticsSeverity = e.target.value;
      fetchAnalytics();
    });
    $("#clearSevFilter").addEventListener("click", () => {
      state.analyticsSeverity = "";
      fetchAnalytics();
    });
    $$("[data-dommode]").forEach((btn) => btn.addEventListener("click", () => {
      state.analyticsDomMode = btn.dataset.dommode;
      $$("[data-dommode]").forEach((b) => b.classList.toggle("active", b === btn));
      renderAnalytics();
    }));
    $("#btnRefreshAnalytics").addEventListener("click", () => {
      fetchAnalytics();
      showToast("Analytics refreshed");
    });
    $("#autoRefreshToggle").addEventListener("change", configureAutoRefresh);
    $("#refreshIntervalSelect").addEventListener("change", configureAutoRefresh);
  }

  /* ------------------------------------------------------------------------
     Boot
     ------------------------------------------------------------------------ */
  bindEvents();
  renderStages();
  loadIncidents().catch((err) => {
    $("#ovTitle").textContent = "Failed to load incidents";
    $("#ovMetrics").innerHTML = `<div class="callout critical" style="grid-column:1/-1"><strong>Connection Error</strong>${esc(err.message)}</div>`;
  });
  fetchAnalytics();
})();
