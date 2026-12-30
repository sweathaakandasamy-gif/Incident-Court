/* ==========================================================================
   Incident Court — Reusable Zero-Dependency SVG Chart Library
   Deep Plum + Rose Quartz palette. Strictly renders real backend data.
   All tooltips and labels are escaped via window.esc().
   ========================================================================== */

(() => {
  "use strict";

  const esc = window.esc || ((s) => String(s == null ? "" : s));

  const PALETTE = {
    rose: "#D9A9D2",
    plum: "#875A9E",
    lavender: "#A98BB8",
    softPink: "#E5B9D9",
    success: "#69C99B",
    warning: "#E8B65C",
    critical: "#F07886",
    info: "#86B9E5",
    grid: "#493650",
    axis: "#B9A9BE",
    text: "#F7EFF7",
    card: "#34243F",
    input: "#291F34"
  };

  let tipEl = null;
  function ensureTip() {
    if (!tipEl) {
      tipEl = document.createElement("div");
      tipEl.className = "chart-tooltip hidden";
      tipEl.setAttribute("role", "tooltip");
      document.body.appendChild(tipEl);
    }
    return tipEl;
  }

  function showTip(evt, html) {
    const el = ensureTip();
    el.innerHTML = html;
    el.classList.remove("hidden");
    const rect = el.getBoundingClientRect();
    let left = evt.clientX + 14;
    let top = evt.clientY - rect.height - 12;
    if (left + rect.width > window.innerWidth - 12) left = evt.clientX - rect.width - 14;
    if (top < 12) top = evt.clientY + 14;
    el.style.left = `${Math.max(8, left)}px`;
    el.style.top = `${Math.max(8, top)}px`;
  }

  function hideTip() {
    if (tipEl) tipEl.classList.add("hidden");
  }

  function bindInteractive(container, handlers) {
    container.querySelectorAll("[data-tip]").forEach((el) => {
      el.addEventListener("mouseenter", (e) => showTip(e, el.dataset.tip));
      el.addEventListener("mousemove", (e) => showTip(e, el.dataset.tip));
      el.addEventListener("mouseleave", hideTip);
    });
    if (handlers && handlers.onClick) {
      container.querySelectorAll("[data-click]").forEach((el) => {
        el.style.cursor = "pointer";
        el.addEventListener("click", () => handlers.onClick(el.dataset.click));
      });
    }
  }

  function emptyChart(msg) {
    return `<div class="chart-empty">${esc(msg)}</div>`;
  }

  function fmtShortTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso).slice(0, 10);
    return `${d.toISOString().slice(5, 10)} ${d.toISOString().slice(11, 16)}`;
  }

  /* ------------------------------------------------------------------------
     1. Incident Activity Trend (Multi-series Area / Line Chart)
     ------------------------------------------------------------------------ */
  function bucketTrend(records) {
    const timed = records
      .map((r) => ({ ...r, ms: r.fired_at ? Date.parse(r.fired_at) : NaN }))
      .filter((r) => !Number.isNaN(r.ms))
      .sort((a, b) => a.ms - b.ms);
    if (!timed.length) return [];

    const spanHrs = (timed[timed.length - 1].ms - timed[0].ms) / 36e5;
    const mode = spanHrs > 48 ? "day" : "hour";
    const buckets = new Map();

    timed.forEach((r) => {
      const iso = new Date(r.ms).toISOString();
      const key = mode === "day" ? iso.slice(0, 10) : `${iso.slice(0, 13)}:00`;
      const label = mode === "day" ? iso.slice(5, 10) : `${iso.slice(5, 10)} ${iso.slice(11, 13)}h`;
      if (!buckets.has(key)) {
        buckets.set(key, { key, label, total: 0, critical: 0, warning: 0, resolved: 0, ids: [] });
      }
      const b = buckets.get(key);
      b.total += 1;
      if (r.severity === "critical" || r.severity === "high") b.critical += 1;
      if (r.severity === "medium") b.warning += 1;
      if (r.verdict === "conclusive") b.resolved += 1;
      b.ids.push(r.id);
    });
    return Array.from(buckets.values());
  }

  function renderTrendChart(container, records, hiddenSeries, handlers) {
    const data = bucketTrend(records);
    if (!data.length) {
      container.innerHTML = emptyChart("No timestamped incidents in the selected window.");
      return;
    }

    const seriesDefs = [
      { key: "total", label: "Total", color: PALETTE.rose, area: true },
      { key: "critical", label: "Critical / High", color: PALETTE.critical },
      { key: "warning", label: "Warning / Med", color: PALETTE.warning },
      { key: "resolved", label: "Conclusive", color: PALETTE.success }
    ];
    const active = seriesDefs.filter((s) => !hiddenSeries.has(s.key));
    const maxVal = Math.max(1, ...data.flatMap((d) => active.map((s) => d[s.key])));
    const yTicks = 4;
    const W = 620, H = 228, padL = 36, padR = 16, padT = 14, padB = 34;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const xAt = (i) => data.length === 1 ? padL + plotW / 2 : padL + (i / (data.length - 1)) * plotW;
    const yAt = (v) => padT + plotH - (v / maxVal) * plotH;

    let gridSvg = "";
    for (let i = 0; i <= yTicks; i++) {
      const val = (maxVal * i) / yTicks;
      const y = yAt(val);
      gridSvg += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="${PALETTE.grid}" stroke-dasharray="3 3" stroke-width="1"/>`;
      gridSvg += `<text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="${PALETTE.axis}" font-size="10.5" font-family="var(--font-mono)">${Number.isInteger(val) ? val : val.toFixed(1)}</text>`;
    }

    const labelStep = Math.max(1, Math.ceil(data.length / 7));
    const xLabels = data.map((d, i) => {
      if (i % labelStep !== 0 && i !== data.length - 1) return "";
      return `<text x="${xAt(i)}" y="${H - 10}" text-anchor="middle" fill="${PALETTE.axis}" font-size="10" font-family="var(--font-mono)">${esc(d.label)}</text>`;
    }).join("");

    const seriesSvg = active.map((s) => {
      const pts = data.map((d, i) => `${xAt(i).toFixed(1)},${yAt(d[s.key]).toFixed(1)}`);
      const areaPath = s.area && data.length > 1
        ? `<path d="M${xAt(0).toFixed(1)},${(padT + plotH).toFixed(1)} L${pts.join(" L")} L${xAt(data.length - 1).toFixed(1)},${(padT + plotH).toFixed(1)} Z" fill="${s.color}" fill-opacity="0.14"/>`
        : "";
      const linePath = data.length > 1
        ? `<polyline points="${pts.join(" ")}" fill="none" stroke="${s.color}" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>`
        : "";
      const dots = data.map((d, i) => {
        const tip = `<strong>${esc(d.label)} UTC</strong><br>${esc(s.label)}: <b>${d[s.key]}</b><br><span class="tip-muted">${esc(d.ids.slice(0, 5).join(", "))}${d.ids.length > 5 ? "…" : ""}</span>`;
        return `<circle cx="${xAt(i).toFixed(1)}" cy="${yAt(d[s.key]).toFixed(1)}" r="4.2" fill="${s.color}" stroke="${PALETTE.input}" stroke-width="1.5" class="chart-pt" data-tip="${esc(tip)}" data-click="${esc(d.ids[0] || "")}"/>`;
      }).join("");
      return `${areaPath}${linePath}${dots}`;
    }).join("");

    const legend = `<div class="chart-legend">
      ${seriesDefs.map((s) => {
        const off = hiddenSeries.has(s.key);
        return `<button type="button" class="leg-btn ${off ? "off" : ""}" data-series="${esc(s.key)}">
          <i style="background:${s.color}"></i>${esc(s.label)}
        </button>`;
      }).join("")}
    </div>`;

    container.innerHTML = `${legend}<div class="svg-wrap">
      <svg viewBox="0 0 ${W} ${H}" class="chart-svg" role="img" aria-label="Incident activity trend chart">
        ${gridSvg}${xLabels}${seriesSvg}
      </svg>
    </div>`;

    container.querySelectorAll("[data-series]").forEach((btn) => {
      btn.addEventListener("click", () => handlers.onToggleSeries && handlers.onToggleSeries(btn.dataset.series));
    });
    bindInteractive(container, handlers);
  }

  /* ------------------------------------------------------------------------
     2. Incident Severity Distribution (Interactive Donut Chart)
     ------------------------------------------------------------------------ */
  function renderDonutChart(container, dist, activeSeverity, handlers) {
    const items = [
      { key: "critical", label: "Critical", value: dist.critical || 0, color: PALETTE.critical },
      { key: "high", label: "High", value: dist.high || 0, color: PALETTE.softPink },
      { key: "medium", label: "Medium", value: dist.medium || 0, color: PALETTE.warning },
      { key: "low", label: "Low", value: dist.low || 0, color: PALETTE.success },
    ];
    if ((dist.unknown || 0) > 0) {
      items.push({ key: "unknown", label: "Unknown", value: dist.unknown, color: PALETTE.lavender });
    }
    const total = items.reduce((acc, x) => acc + x.value, 0);
    if (!total) {
      container.innerHTML = emptyChart("No incidents in the selected window.");
      return;
    }

    const r = 64, cx = 86, cy = 86, circ = 2 * Math.PI * r;
    let offset = 0;
    const arcs = items.map((it) => {
      if (!it.value) return "";
      const len = (it.value / total) * circ;
      const pct = ((it.value / total) * 100).toFixed(1);
      const faded = activeSeverity && activeSeverity !== it.key ? 0.3 : 1;
      const tip = `<strong>${esc(it.label)} Severity</strong><br>Count: <b>${it.value}</b> (${pct}%)<br><span class="tip-muted">Click to ${activeSeverity === it.key ? "clear" : "filter"}</span>`;
      const svg = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${it.color}" stroke-width="22" stroke-dasharray="${len.toFixed(2)} ${(circ - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" opacity="${faded}" class="chart-arc" data-tip="${esc(tip)}" data-click="${esc(it.key)}" transform="rotate(-90 ${cx} ${cy})"/>`;
      offset += len;
      return svg;
    }).join("");

    const legend = `<div class="donut-legend">
      ${items.map((it) => {
        const pct = total ? Math.round((it.value / total) * 100) : 0;
        const on = activeSeverity === it.key;
        return `<button type="button" class="donut-leg-row ${on ? "active" : ""}" data-click="${esc(it.key)}">
          <span class="leg-left"><i style="background:${it.color}"></i>${esc(it.label)}</span>
          <span class="mono"><b>${it.value}</b> <span class="muted">(${pct}%)</span></span>
        </button>`;
      }).join("")}
    </div>`;

    container.innerHTML = `<div class="donut-layout">
      <svg viewBox="0 0 172 172" class="donut-svg" role="img" aria-label="Incident severity distribution donut chart">
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${PALETTE.input}" stroke-width="22"/>
        ${arcs}
        <text x="${cx}" y="${cy - 4}" text-anchor="middle" fill="${PALETTE.text}" font-size="24" font-weight="700" font-family="var(--font-mono)">${total}</text>
        <text x="${cx}" y="${cy + 14}" text-anchor="middle" fill="${PALETTE.axis}" font-size="10" font-weight="600" letter-spacing="0.08em">TOTAL</text>
      </svg>
      ${legend}
    </div>`;

    bindInteractive(container, handlers);
  }

  /* ------------------------------------------------------------------------
     3. Anomaly Detection Monitoring (Real Observed vs Expected Ratio Chart)
     ------------------------------------------------------------------------ */
  function parseMetricPair(obs, exp) {
    if (obs == null || exp == null) return null;
    const oM = String(obs).trim().match(/^-?\d+(?:\.\d+)?/);
    const eM = String(exp).trim().match(/(\d+(?:\.\d+)?)/);
    if (!oM || !eM) return null;
    const ov = parseFloat(oM[0]);
    const ev = parseFloat(eM[1]);
    if (Number.isNaN(ov) || Number.isNaN(ev) || ev === 0) return null;
    const ratio = (ov / ev) * 100;
    const isUpper = String(exp).trim().startsWith("<");
    const isApprox = String(exp).trim().startsWith("~");
    return { ov, ev, ratio, capped: Math.min(ratio, 550), isUpper, isApprox };
  }

  function renderAnomalyChart(container, records, handlers) {
    const pts = records
      .map((r) => ({ r, parsed: parseMetricPair(r.observed, r.expected) }))
      .filter((x) => x.parsed !== null)
      .sort((a, b) => Date.parse(a.r.fired_at || 0) - Date.parse(b.r.fired_at || 0));

    if (!pts.length) {
      container.innerHTML = emptyChart("No numeric observed/expected metric pairs available in this window.");
      return;
    }

    const W = 760, H = 250, padL = 52, padR = 20, padT = 18, padB = 46;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const maxY = Math.max(150, ...pts.map((p) => p.parsed.capped)) * 1.1;
    const xAt = (i) => pts.length === 1 ? padL + plotW / 2 : padL + (i / (pts.length - 1)) * plotW;
    const yAt = (v) => padT + plotH - (v / maxY) * plotH;
    const baseY = yAt(100);

    let grid = "";
    for (let i = 0; i <= 4; i++) {
      const val = Math.round((maxY * i) / 4);
      const y = yAt(val);
      grid += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="${PALETTE.grid}" stroke-dasharray="3 3"/>`;
      grid += `<text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="${PALETTE.axis}" font-size="10.5" font-family="var(--font-mono)">${val}%</text>`;
    }

    // Highlight anomaly region above 100% baseline (subtle tint)
    const anomBand = `<rect x="${padL}" y="${padT}" width="${plotW}" height="${Math.max(0, baseY - padT)}" fill="${PALETTE.critical}" fill-opacity="0.06"/>`;
    const baseline = `<line x1="${padL}" y1="${baseY}" x2="${W - padR}" y2="${baseY}" stroke="${PALETTE.success}" stroke-width="1.8" stroke-dasharray="6 4"/>
      <text x="${W - padR - 4}" y="${baseY - 6}" text-anchor="end" fill="${PALETTE.success}" font-size="10" font-family="var(--font-mono)">100% expected baseline</text>`;

    const linePts = pts.map((p, i) => `${xAt(i).toFixed(1)},${yAt(p.parsed.capped).toFixed(1)}`).join(" ");
    const lineSvg = pts.length > 1
      ? `<polyline points="${linePts}" fill="none" stroke="${PALETTE.lavender}" stroke-width="2" stroke-linejoin="round"/>`
      : "";

    const stemsAndDots = pts.map((p, i) => {
      const x = xAt(i), y = yAt(p.parsed.capped);
      const severe = p.parsed.ratio >= 200 || p.parsed.ratio <= 25;
      const col = severe ? PALETTE.critical : PALETTE.warning;
      const label = `${p.r.id}`;
      const cappedNote = p.parsed.ratio > 550 ? " (plotted capped at 550%)" : "";
      const tip = `<strong>${esc(p.r.id)} · ${esc(p.r.metric || "metric")}</strong><br>` +
        `Observed: <b>${esc(p.r.observed)}</b> · Expected: <b>${esc(p.r.expected)}</b><br>` +
        `Ratio: <b>${p.parsed.ratio.toFixed(0)}%</b> of baseline${cappedNote}<br>` +
        `<span class="tip-muted">${esc(fmtShortTime(p.r.fired_at))} · Click to inspect</span>`;
      return `
        <line x1="${x.toFixed(1)}" y1="${baseY.toFixed(1)}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" stroke="${col}" stroke-opacity="0.45" stroke-width="1.6"/>
        <circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${severe ? 6 : 5}" fill="${col}" stroke="${PALETTE.input}" stroke-width="1.8" class="chart-pt" data-tip="${esc(tip)}" data-click="${esc(p.r.id)}"/>
        <text x="${x.toFixed(1)}" y="${H - 22}" text-anchor="middle" fill="${PALETTE.text}" font-size="10" font-family="var(--font-mono)">${esc(label)}</text>
        <text x="${x.toFixed(1)}" y="${H - 9}" text-anchor="middle" fill="${PALETTE.axis}" font-size="9" font-family="var(--font-mono)">${esc(fmtShortTime(p.r.fired_at).slice(0, 5))}</text>`;
    }).join("");

    container.innerHTML = `<div class="chart-legend">
      <span class="leg-static"><i style="background:${PALETTE.success}"></i>Expected baseline (100%)</span>
      <span class="leg-static"><i style="background:${PALETTE.critical}"></i>Severe deviation (&ge;200% or &le;25%)</span>
      <span class="leg-static"><i style="background:${PALETTE.warning}"></i>Moderate deviation</span>
      <span class="chip mono" style="margin-left:auto">${pts.length} numeric snapshot(s)</span>
    </div>
    <div class="svg-wrap">
      <svg viewBox="0 0 ${W} ${H}" class="chart-svg" role="img" aria-label="Anomaly detection monitoring chart comparing observed vs expected metric values">
        ${grid}${anomBand}${baseline}${lineSvg}${stemsAndDots}
      </svg>
    </div>`;

    bindInteractive(container, handlers);
  }

  /* ------------------------------------------------------------------------
     4. Horizontal Bar Chart (Failure Domains / Affected Services)
     ------------------------------------------------------------------------ */
  function renderHorizontalBarChart(container, countMap, activeKey, handlers, color = PALETTE.plum) {
    const entries = Object.entries(countMap || {}).sort((a, b) => b[1] - a[1]);
    if (!entries.length) {
      container.innerHTML = emptyChart("No matching records in the selected window.");
      return;
    }
    const maxVal = Math.max(1, ...entries.map((e) => e[1]));
    const total = entries.reduce((a, e) => a + e[1], 0);
    const barColors = [PALETTE.plum, PALETTE.rose, PALETTE.lavender, PALETTE.softPink, PALETTE.info, PALETTE.warning];

    container.innerHTML = `<div class="hbar-list">
      ${entries.map(([label, val], idx) => {
        const w = Math.max(4, Math.round((val / maxVal) * 100));
        const pct = Math.round((val / total) * 100);
        const col = activeKey && activeKey === label ? PALETTE.rose : (color === "multi" ? barColors[idx % barColors.length] : color);
        const tip = `<strong>${esc(label)}</strong><br>Count: <b>${val}</b> (${pct}%)`;
        return `<button type="button" class="hbar-row ${activeKey === label ? "active" : ""}" data-click="${esc(label)}" data-tip="${esc(tip)}">
          <span class="hbar-label">${esc(label)}</span>
          <span class="hbar-track"><i style="width:${w}%;background:${col}"></i></span>
          <span class="hbar-val mono">${val} <span class="muted">(${pct}%)</span></span>
        </button>`;
      }).join("")}
    </div>`;

    bindInteractive(container, handlers);
  }

  /* ------------------------------------------------------------------------
     5. Investigation Performance (Vertical Bar Chart)
     ------------------------------------------------------------------------ */
  function renderPerformanceChart(container, perf) {
    const items = [
      { label: "Total", value: perf.total_investigations || 0, color: PALETTE.plum },
      { label: "Conclusive", value: perf.conclusive || 0, color: PALETTE.success },
      { label: "Tentative", value: perf.tentative || 0, color: PALETTE.info },
      { label: "Inconclusive", value: perf.inconclusive || 0, color: PALETTE.warning },
      { label: "Failed Jobs", value: perf.failed_jobs || 0, color: PALETTE.critical }
    ];
    const maxVal = Math.max(1, ...items.map((x) => x.value));
    const W = 480, H = 215, padL = 34, padR = 14, padT = 22, padB = 38;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const slot = plotW / items.length;
    const barW = Math.min(48, slot * 0.56);

    let grid = "";
    for (let i = 0; i <= 4; i++) {
      const v = (maxVal * i) / 4;
      const y = padT + plotH - (v / maxVal) * plotH;
      grid += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="${PALETTE.grid}" stroke-dasharray="3 3"/>`;
      grid += `<text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="${PALETTE.axis}" font-size="10.5" font-family="var(--font-mono)">${Number.isInteger(v) ? v : v.toFixed(1)}</text>`;
    }

    const bars = items.map((it, i) => {
      const h = (it.value / maxVal) * plotH;
      const x = padL + slot * i + (slot - barW) / 2;
      const y = padT + plotH - h;
      const tip = `<strong>${esc(it.label)}</strong><br>Count: <b>${it.value}</b>`;
      return `<g data-tip="${esc(tip)}" class="chart-pt">
        <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(2, h).toFixed(1)}" rx="6" fill="${it.color}"/>
        <text x="${(x + barW / 2).toFixed(1)}" y="${(y - 6).toFixed(1)}" text-anchor="middle" fill="${PALETTE.text}" font-size="11.5" font-weight="700" font-family="var(--font-mono)">${it.value}</text>
        <text x="${(x + barW / 2).toFixed(1)}" y="${H - 14}" text-anchor="middle" fill="${PALETTE.axis}" font-size="10.5">${esc(it.label)}</text>
      </g>`;
    }).join("");

    container.innerHTML = `<div class="svg-wrap">
      <svg viewBox="0 0 ${W} ${H}" class="chart-svg" role="img" aria-label="Investigation performance bar chart">${grid}${bars}</svg>
    </div>`;

    bindInteractive(container, {});
  }

  /* ------------------------------------------------------------------------
     6. Agent Execution Analytics (Honest Activity Counts — No Fake Durations)
     ------------------------------------------------------------------------ */
  function renderAgentChart(container, agentExec) {
    const stages = (agentExec && agentExec.stages) || {};
    const rows = [
      { key: "recon", label: "Recon", runs: (stages.recon || {}).runs || 0, unit: (stages.recon || {}).files || 0, unitLabel: "files indexed", errs: (stages.recon || {}).errors || 0 },
      { key: "investigator", label: "Investigator", runs: (stages.investigator || {}).runs || 0, unit: (stages.investigator || {}).samples || 0, unitLabel: "samples run", errs: (stages.investigator || {}).errors || 0 },
      { key: "skeptic", label: "Skeptic", runs: (stages.skeptic || {}).runs || 0, unit: (stages.skeptic || {}).checks || 0, unitLabel: "checks executed", errs: (stages.skeptic || {}).errors || 0 },
      { key: "judge", label: "Judge", runs: (stages.judge || {}).runs || 0, unit: (stages.judge || {}).rounds || 0, unitLabel: "rounds scored", errs: (stages.judge || {}).errors || 0 }
    ];
    const maxRuns = Math.max(1, ...rows.map((r) => r.runs));

    container.innerHTML = `
      ${agentExec && agentExec.note ? `<div class="chart-note">${esc(agentExec.note)}</div>` : ""}
      <div class="hbar-list">
        ${rows.map((r) => {
          const w = r.runs ? Math.max(6, Math.round((r.runs / maxRuns) * 100)) : 0;
          const ew = r.errs ? Math.max(6, Math.round((r.errs / maxRuns) * 100)) : 0;
          const tip = `<strong>${esc(r.label)}</strong><br>Completed runs: <b>${r.runs}</b><br>Total volume: <b>${r.unit}</b> ${esc(r.unitLabel)}<br>Stage errors: <b>${r.errs}</b><br><span class="tip-muted">Execution duration: not recorded by backend</span>`;
          return `<div class="hbar-row static" data-tip="${esc(tip)}">
            <span class="hbar-label">${esc(r.label)}</span>
            <span class="hbar-track stacked">
              <i style="width:${w}%;background:${PALETTE.rose}"></i>
              ${r.errs ? `<i style="width:${ew}%;background:${PALETTE.critical}"></i>` : ""}
            </span>
            <span class="hbar-val mono">${r.runs} runs · ${r.unit} ${esc(r.unitLabel.split(" ")[0])}</span>
          </div>`;
        }).join("")}
      </div>
      <div class="chart-legend" style="margin-top:10px;margin-bottom:0">
        <span class="leg-static"><i style="background:${PALETTE.rose}"></i>Completed stage runs</span>
        <span class="leg-static"><i style="background:${PALETTE.critical}"></i>Stage errors</span>
        <span class="leg-static muted" style="margin-left:auto">Duration telemetry: Not available</span>
      </div>`;

    bindInteractive(container, {});
  }

  window.CourtCharts = {
    renderTrendChart,
    renderDonutChart,
    renderAnomalyChart,
    renderHorizontalBarChart,
    renderPerformanceChart,
    renderAgentChart,
    hideTip
  };
})();
