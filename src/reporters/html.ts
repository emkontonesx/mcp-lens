import type { AuditReport } from '../types.js';
import { sanitizeReportForExport } from './json.js';

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Generates a self-contained, zero-external-dependency interactive dark-mode HTML dashboard.
 */
export function formatHtmlReport(report: AuditReport): string {
  const safeReport = sanitizeReportForExport(report);
  const jsonPayload = JSON.stringify(safeReport).replace(/</g, '\\u003c');
  const { summary } = safeReport;
  const gradeColor =
    summary.grade === 'A'
      ? '#22c55e'
      : summary.grade === 'B'
        ? '#06b6d4'
        : summary.grade === 'C'
          ? '#eab308'
          : summary.grade === 'D'
            ? '#f97316'
            : '#ef4444';

  const circumference = 2 * Math.PI * 44;
  const dashOffset = circumference * (1 - summary.score / 100);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>mcp-lens Audit Report — Grade ${escapeHtml(summary.grade)} (${summary.score}/100)</title>
  <style>
    :root {
      --bg: #090d16;
      --panel: #111827;
      --panel-2: #161f33;
      --border: #23304a;
      --text: #e5ecf6;
      --muted: #8b9bb4;
      --accent: #38bdf8;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #38bdf8;
      --ok: #22c55e;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      background: radial-gradient(circle at top right, #13213c 0%, var(--bg) 45%);
      color: var(--text);
      line-height: 1.5;
      min-height: 100vh;
    }
    .wrap { max-width: 1180px; margin: 0 auto; padding: 28px 20px 64px; }
    .header {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 20px;
      padding: 24px; border-radius: 16px; background: rgba(17, 24, 39, 0.85);
      border: 1px solid var(--border); backdrop-filter: blur(10px);
    }
    .brand { display: flex; flex-direction: column; gap: 6px; }
    .brand h1 { margin: 0; font-size: 1.55rem; letter-spacing: -0.02em; display: flex; align-items: center; gap: 10px; }
    .brand h1 span.logo { color: var(--accent); }
    .pill {
      display: inline-flex; align-items: center; padding: 2px 10px; border-radius: 999px;
      font-size: 0.72rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em;
      background: rgba(56, 189, 248, 0.14); color: var(--accent); border: 1px solid rgba(56, 189, 248, 0.35);
    }
    .meta { color: var(--muted); font-size: 0.85rem; font-family: var(--mono); }
    .gauge-box { display: flex; align-items: center; gap: 16px; }
    .gauge { position: relative; width: 104px; height: 104px; }
    .gauge svg { transform: rotate(-90deg); width: 104px; height: 104px; }
    .gauge-label {
      position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center;
    }
    .gauge-grade { font-size: 1.7rem; font-weight: 800; line-height: 1; color: ${gradeColor}; }
    .gauge-score { font-size: 0.75rem; color: var(--muted); font-family: var(--mono); margin-top: 3px; }
    .grid-4 {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 14px; margin-top: 18px;
    }
    .card {
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 18px;
    }
    .card .k { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
    .card .v { font-size: 1.7rem; font-weight: 700; margin-top: 6px; font-family: var(--mono); }
    .card .sub { font-size: 0.82rem; color: var(--muted); margin-top: 4px; }
    h2 { font-size: 1.1rem; margin: 28px 0 12px; display: flex; align-items: center; justify-content: space-between; }
    .section { background: var(--panel); border: 1px solid var(--border); border-radius: 14px; overflow: hidden; }
    .server-row {
      border-bottom: 1px solid var(--border); padding: 14px 18px; transition: background 0.15s;
    }
    .server-row:last-child { border-bottom: none; }
    .server-head {
      display: grid; grid-template-columns: minmax(170px, 1.4fr) minmax(120px, 1fr) 90px 120px minmax(140px, 1.4fr) 100px;
      gap: 12px; align-items: center; cursor: pointer;
    }
    .server-head:hover { opacity: 0.92; }
    .server-name { font-weight: 700; font-family: var(--mono); font-size: 0.94rem; }
    .client-tag { font-size: 0.8rem; color: var(--muted); }
    .bar-track { height: 10px; background: #1e293b; border-radius: 999px; overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; }
    .status-ok { color: var(--ok); font-family: var(--mono); font-size: 0.82rem; }
    .status-err { color: var(--critical); font-family: var(--mono); font-size: 0.82rem; }
    .status-static { color: var(--muted); font-family: var(--mono); font-size: 0.82rem; }
    .server-details {
      display: none; margin-top: 14px; padding-top: 14px; border-top: 1px dashed var(--border);
    }
    .server-row.open .server-details { display: block; }
    .tool-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 10px; margin-top: 10px; }
    .tool-chip {
      background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px;
    }
    .tool-chip .tn { font-family: var(--mono); font-weight: 700; font-size: 0.84rem; display: flex; justify-content: space-between; gap: 8px; }
    .tool-chip .td { font-size: 0.78rem; color: var(--muted); margin-top: 4px; word-break: break-word; }
    .toolbar {
      display: flex; flex-wrap: wrap; gap: 10px; align-items: center; padding: 14px 18px;
      border-bottom: 1px solid var(--border); background: var(--panel-2);
    }
    .search {
      flex: 1; min-width: 220px; background: var(--bg); color: var(--text);
      border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 0.88rem;
    }
    .filter-btn {
      background: var(--bg); color: var(--muted); border: 1px solid var(--border);
      border-radius: 8px; padding: 7px 12px; font-size: 0.8rem; font-weight: 600; cursor: pointer;
    }
    .filter-btn.active { border-color: var(--accent); color: var(--text); background: rgba(56, 189, 248, 0.14); }
    .finding {
      padding: 16px 18px; border-bottom: 1px solid var(--border); display: flex; flex-direction: column; gap: 6px;
    }
    .finding:last-child { border-bottom: none; }
    .finding-top { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    .sev {
      font-size: 0.72rem; font-weight: 800; padding: 2px 8px; border-radius: 6px;
      text-transform: uppercase; font-family: var(--mono);
    }
    .sev-critical { background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.4); }
    .sev-high { background: rgba(249, 115, 22, 0.18); color: #fdba74; border: 1px solid rgba(249, 115, 22, 0.4); }
    .sev-medium { background: rgba(234, 179, 8, 0.18); color: #fde047; border: 1px solid rgba(234, 179, 8, 0.4); }
    .sev-low { background: rgba(56, 189, 248, 0.18); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.4); }
    .sev-info { background: rgba(148, 163, 184, 0.16); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.3); }
    .code {
      font-family: var(--mono); font-size: 0.82rem; background: var(--bg); border: 1px solid var(--border);
      padding: 6px 10px; border-radius: 8px; color: #fde68a; overflow-x: auto;
    }
    .fix { font-size: 0.86rem; color: #7dd3fc; }
    .footer { margin-top: 28px; text-align: center; color: var(--muted); font-size: 0.8rem; }
    @media (max-width: 780px) {
      .server-head { grid-template-columns: 1fr 1fr; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div class="brand">
        <h1><span class="logo">◈</span> mcp-lens <span class="pill">${escapeHtml(safeReport.mode)}</span></h1>
        <div class="meta">v${escapeHtml(safeReport.version)} · ${escapeHtml(safeReport.platform)} · Generated ${escapeHtml(safeReport.generatedAt)}</div>
      </div>
      <div class="gauge-box">
        <div class="gauge">
          <svg viewBox="0 0 104 104">
            <circle cx="52" cy="52" r="44" fill="none" stroke="#1e293b" stroke-width="9"></circle>
            <circle cx="52" cy="52" r="44" fill="none" stroke="${gradeColor}" stroke-width="9"
              stroke-linecap="round" stroke-dasharray="${circumference.toFixed(2)}" stroke-dashoffset="${dashOffset.toFixed(2)}"></circle>
          </svg>
          <div class="gauge-label">
            <span class="gauge-grade">${escapeHtml(summary.grade)}</span>
            <span class="gauge-score">${summary.score}/100</span>
          </div>
        </div>
      </div>
    </div>

    <div class="grid-4">
      <div class="card">
        <div class="k">Context Token Tax</div>
        <div class="v">${summary.tokenSource === 'live' ? '' : '~'}${summary.totalTokens.toLocaleString('en-US')}</div>
        <div class="sub">${summary.costEstimate.percentOfContext}% of ${Math.round(summary.costEstimate.contextWindow / 1000)}k context window</div>
      </div>
      <div class="card">
        <div class="k">Cost / 1,000 Turns</div>
        <div class="v">$${summary.costEstimate.costPer1kTurnsUsd.toFixed(2)}</div>
        <div class="sub">Uncached ($${summary.costEstimate.cachedCostPer1kTurnsUsd.toFixed(2)} with prompt caching)</div>
      </div>
      <div class="card">
        <div class="k">Servers &amp; Tools</div>
        <div class="v">${summary.totalServers} <span style="font-size:0.95rem;color:var(--muted)">/ ${summary.tokenSource === 'live' ? '' : '~'}${summary.totalTools} tools</span></div>
        <div class="sub">Across ${summary.totalClients} MCP client${summary.totalClients === 1 ? '' : 's'}</div>
      </div>
      <div class="card">
        <div class="k">Security Findings</div>
        <div class="v">${safeReport.findings.length}</div>
        <div class="sub">${summary.findingsBySeverity.critical} critical · ${summary.findingsBySeverity.high} high · ${summary.findingsBySeverity.medium} medium</div>
      </div>
    </div>

    <h2>
      <span>Servers &amp; Context Breakdown</span>
      <span style="font-size:0.8rem;color:var(--muted);font-weight:400">Click any server to inspect tools &amp; command</span>
    </h2>
    <div class="section" id="servers-list"></div>

    <h2><span>Security &amp; Hygiene Findings</span></h2>
    <div class="section">
      <div class="toolbar">
        <input id="search" class="search" type="search" placeholder="Search rules, servers, tools, messages..." />
        <button class="filter-btn active" data-sev="all">All (${safeReport.findings.length})</button>
        <button class="filter-btn" data-sev="critical">Critical (${summary.findingsBySeverity.critical})</button>
        <button class="filter-btn" data-sev="high">High (${summary.findingsBySeverity.high})</button>
        <button class="filter-btn" data-sev="medium">Medium (${summary.findingsBySeverity.medium})</button>
        <button class="filter-btn" data-sev="low">Low (${summary.findingsBySeverity.low})</button>
      </div>
      <div id="findings-list"></div>
    </div>

    <div class="footer">Generated locally by <strong>mcp-lens</strong> — zero external network requests, secrets automatically redacted.</div>
  </div>

  <script>
    const REPORT = ${jsonPayload};

    function esc(s) {
      return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }

    function renderServers() {
      const root = document.getElementById('servers-list');
      if (!REPORT.servers.length) {
        root.innerHTML = '<div class="server-row" style="color:var(--muted)">No MCP servers discovered.</div>';
        return;
      }
      const maxTok = Math.max(1, ...REPORT.servers.map(s => s.estimatedTokens));
      root.innerHTML = REPORT.servers.map((s, idx) => {
        const pct = Math.round((s.estimatedTokens / maxTok) * 100);
        const color = s.estimatedTokens >= 6000 ? '#ef4444' : s.estimatedTokens >= 3500 ? '#eab308' : '#38bdf8';
        const statusHtml = s.probe.status === 'ok'
          ? '<span class="status-ok">● ' + (s.probe.latencyMs ?? 0) + 'ms</span>'
          : s.probe.status === 'skipped'
            ? '<span class="status-static">○ static</span>'
            : '<span class="status-err">✕ ' + esc(s.probe.status) + '</span>';
        const prefix = s.tokenSource === 'live' ? '' : '~';
        const cmdLine = s.config.command
          ? [s.config.command, ...(s.config.args || [])].join(' ')
          : (s.config.url || 'unknown');
        const toolsHtml = (s.probe.tools && s.probe.tools.length)
          ? '<div class="tool-grid">' + s.probe.tools.slice().sort((a,b) => b.tokenCount - a.tokenCount).map(t =>
              '<div class="tool-chip"><div class="tn"><span>' + esc(t.name) + '</span><span style="color:var(--accent)">' + t.tokenCount + ' tok</span></div>' +
              '<div class="td">' + esc((t.description || 'No description').slice(0, 140)) + '</div></div>'
            ).join('') + '</div>'
          : '<div style="font-size:0.82rem;color:var(--muted);margin-top:8px">No live tool schemas captured (run with <code>--probe</code> to inspect live tools).</div>';

        return '<div class="server-row" id="srv-' + idx + '">' +
          '<div class="server-head" onclick="document.getElementById(\\'srv-' + idx + '\\').classList.toggle(\\'open\\')">' +
            '<div class="server-name">' + esc(s.config.name) + '</div>' +
            '<div class="client-tag">' + esc(s.config.clientName) + '</div>' +
            '<div style="font-family:var(--mono);font-size:0.85rem">' + prefix + s.toolCount + ' tools</div>' +
            '<div style="font-family:var(--mono);font-weight:700">' + prefix + s.estimatedTokens.toLocaleString() + ' tok</div>' +
            '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%;background:' + color + '"></div></div>' +
            '<div style="text-align:right">' + statusHtml + '</div>' +
          '</div>' +
          '<div class="server-details">' +
            '<div class="meta"><strong>Transport:</strong> ' + esc(s.config.transport) + ' · <strong>Source:</strong> ' + esc(s.config.sourceFile) + '</div>' +
            '<div class="code" style="margin-top:8px;color:#cbd5e1">' + esc(cmdLine) + '</div>' +
            toolsHtml +
          '</div>' +
        '</div>';
      }).join('');
    }

    let currentSev = 'all';
    function renderFindings() {
      const root = document.getElementById('findings-list');
      const q = (document.getElementById('search').value || '').toLowerCase().trim();
      const filtered = REPORT.findings.filter(f => {
        if (currentSev !== 'all' && f.severity !== currentSev) return false;
        if (!q) return true;
        return [f.ruleId, f.ruleName, f.serverName, f.toolName, f.clientName, f.message, f.evidence, f.remediation]
          .filter(Boolean).join(' ').toLowerCase().includes(q);
      });
      if (!filtered.length) {
        root.innerHTML = '<div class="finding" style="color:var(--muted)">No matching findings.</div>';
        return;
      }
      root.innerHTML = filtered.map(f => {
        const loc = [f.serverName, f.toolName ? 'tool:' + f.toolName : '', f.clientName].filter(Boolean).join(' · ');
        return '<div class="finding">' +
          '<div class="finding-top">' +
            '<span class="sev sev-' + esc(f.severity) + '">' + esc(f.severity) + '</span>' +
            '<strong>' + esc(f.ruleId) + ' — ' + esc(f.ruleName) + '</strong>' +
            (loc ? '<span class="client-tag">(' + esc(loc) + ')</span>' : '') +
          '</div>' +
          '<div>' + esc(f.message) + '</div>' +
          (f.evidence ? '<div class="code">' + esc(f.evidence) + '</div>' : '') +
          '<div class="fix"><strong>Fix:</strong> ' + esc(f.remediation) + '</div>' +
        '</div>';
      }).join('');
    }

    document.getElementById('search').addEventListener('input', renderFindings);
    document.querySelectorAll('.filter-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        currentSev = btn.dataset.sev;
        renderFindings();
      });
    });

    renderServers();
    renderFindings();
  </script>
</body>
</html>`;
}
