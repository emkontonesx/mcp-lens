import type { AuditReport, Finding, ServerAudit, Severity } from '../types.js';

interface StyleApi {
  reset: string;
  bold: (s: string) => string;
  dim: (s: string) => string;
  cyan: (s: string) => string;
  green: (s: string) => string;
  yellow: (s: string) => string;
  red: (s: string) => string;
  magenta: (s: string) => string;
  white: (s: string) => string;
  bgRed: (s: string) => string;
  bgYellow: (s: string) => string;
  bgCyan: (s: string) => string;
  bgGreen: (s: string) => string;
  bgMagenta: (s: string) => string;
}

function createStyle(useColor: boolean): StyleApi {
  const wrap = (code: string) => (s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
  return {
    reset: useColor ? '\x1b[0m' : '',
    bold: wrap('1'),
    dim: wrap('2'),
    cyan: wrap('36'),
    green: wrap('32'),
    yellow: wrap('33'),
    red: wrap('31'),
    magenta: wrap('35'),
    white: wrap('37'),
    bgRed: wrap('41;97;1'),
    bgYellow: wrap('43;30;1'),
    bgCyan: wrap('46;30;1'),
    bgGreen: wrap('42;30;1'),
    bgMagenta: wrap('45;97;1'),
  };
}

function padRight(str: string, len: number): string {
  if (str.length > len) {
    return len > 1 ? str.slice(0, len - 1) + '…' : str.slice(0, len);
  }
  return str + ' '.repeat(len - str.length);
}

function padLeft(str: string, len: number): string {
  return str.length >= len ? str : ' '.repeat(len - str.length) + str;
}

function formatTokens(n: number): string {
  return n.toLocaleString('en-US');
}

function renderBar(ratio: number, width: number, colorFn: (s: string) => string, dimFn: (s: string) => string): string {
  const clamped = Math.max(0, Math.min(1, ratio));
  const filled = Math.round(clamped * width);
  const empty = width - filled;
  return colorFn('█'.repeat(filled)) + dimFn('░'.repeat(empty));
}

function severityPill(sev: Severity, st: StyleApi): string {
  switch (sev) {
    case 'critical':
      return st.bgRed(' CRITICAL ');
    case 'high':
      return st.bgMagenta('   HIGH   ');
    case 'medium':
      return st.bgYellow('  MEDIUM  ');
    case 'low':
      return st.bgCyan('   LOW    ');
    case 'info':
      return st.dim('   INFO   ');
  }
}

function gradeBadge(grade: AuditReport['summary']['grade'], score: number, st: StyleApi): string {
  const label = ` GRADE ${grade} (${score}/100) `;
  switch (grade) {
    case 'A':
      return st.bgGreen(label);
    case 'B':
      return st.bgCyan(label);
    case 'C':
      return st.bgYellow(label);
    case 'D':
      return st.bgMagenta(label);
    case 'F':
      return st.bgRed(label);
  }
}

function serverStatusText(server: ServerAudit, st: StyleApi): string {
  if (server.config.disabled) return st.dim('○ disabled');
  switch (server.probe.status) {
    case 'ok':
      return st.green(`● ${server.probe.latencyMs ?? 0}ms`);
    case 'timeout':
      return st.red('✕ timeout');
    case 'error':
      return st.red('✕ error');
    case 'skipped':
      return st.dim('○ static');
  }
}

export function formatTerminalReport(
  report: AuditReport,
  options: { color?: boolean; maxFindings?: number } = {}
): string {
  const useColor =
    options.color ??
    (process.env['NO_COLOR'] === undefined &&
      (process.env['FORCE_COLOR'] !== undefined || Boolean(process.stdout.isTTY)));
  const st = createStyle(useColor);
  const lines: string[] = [];

  const modeTag =
    report.mode === 'demo'
      ? st.bgCyan(' DEMO ')
      : report.mode === 'probe'
        ? st.bgGreen(' LIVE PROBE ')
        : st.dim('[STATIC]');

  lines.push('');
  lines.push(
    `  ${st.bold(st.cyan('◈ mcp-lens'))} ${st.dim(`v${report.version}`)}  ${modeTag}   ${gradeBadge(
      report.summary.grade,
      report.summary.score,
      st
    )}`
  );
  lines.push(st.dim('  MCP Context Token Tax, Tool Poisoning & Security Auditor'));
  lines.push(st.dim('  ────────────────────────────────────────────────────────────────────────────'));

  if (report.servers.length === 0) {
    lines.push('');
    lines.push(`  ${st.yellow('No MCP server configurations were found on this machine or workspace.')}`);
    if (report.findings.length > 0) {
      lines.push('');
      lines.push(`  ${st.bold(`Config & Parse Errors (${report.findings.length})`)}`);
      lines.push('');
      for (const f of report.findings) {
        renderFinding(f, st, lines);
      }
    } else {
      lines.push('');
    }
    lines.push(`  ${st.dim('Tips:')}`);
    lines.push(`    • Try ${st.cyan('mcp-lens demo')} to preview a full interactive audit report.`);
    lines.push(`    • Pass a custom file with ${st.cyan('mcp-lens --config ./mcp.json')}.`);
    lines.push('');
    return lines.join('\n');
  }

  const { summary } = report;
  const sev = summary.findingsBySeverity;
  const tokenPrefix = summary.tokenSource === 'live' ? '' : '~';

  lines.push('');
  lines.push(
    `  ${st.bold('Overview')}   Clients: ${st.bold(String(summary.totalClients))}  ·  Servers: ${st.bold(
      String(summary.totalServers)
    )}  ·  Tools: ${st.bold(`${tokenPrefix}${summary.totalTools}`)}`
  );
  lines.push(
    `  ${st.bold('Token Tax')}  ${st.bold(
      st.yellow(`${tokenPrefix}${formatTokens(summary.totalTokens)} tokens`)
    )} / turn  ${st.dim(
      `(${summary.costEstimate.percentOfContext}% of ${Math.round(
        summary.costEstimate.contextWindow / 1000
      )}k context · ~$${summary.costEstimate.costPer1kTurnsUsd}/1k turns uncached, ~$${
        summary.costEstimate.cachedCostPer1kTurnsUsd
      } cached)`
    )}`
  );
  lines.push(
    `  ${st.bold('Findings')}   ${
      sev.critical > 0 ? st.red(`${sev.critical} critical`) : st.dim('0 critical')
    }  ·  ${sev.high > 0 ? st.magenta(`${sev.high} high`) : st.dim('0 high')}  ·  ${
      sev.medium > 0 ? st.yellow(`${sev.medium} medium`) : st.dim('0 medium')
    }  ·  ${sev.low > 0 ? st.cyan(`${sev.low} low`) : st.dim('0 low')}`
  );

  // Server Token Breakdown Table
  lines.push('');
  lines.push(`  ${st.bold('Context Token Tax by Server')}`);
  lines.push(
    st.dim(
      '  Server                 Client              Tools    Tokens    Budget Share              Status'
    )
  );
  lines.push(st.dim('  ──────────────────────────────────────────────────────────────────────────────────────────────'));

  const maxServerTokens = Math.max(1, ...report.servers.map((s) => s.estimatedTokens));

  for (const s of report.servers) {
    const nameCol = padRight(s.config.name, 21);
    const clientCol = padRight(s.config.clientName, 18);
    const toolsPrefix = s.tokenSource === 'live' ? '' : '~';
    const toolsCol = padLeft(`${toolsPrefix}${s.toolCount}`, 5);
    const tokCol = padLeft(`${toolsPrefix}${formatTokens(s.estimatedTokens)}`, 9);
    const ratio = s.estimatedTokens / maxServerTokens;
    const barColor =
      s.estimatedTokens >= 6000 ? st.red : s.estimatedTokens >= 3500 ? st.yellow : st.cyan;
    const bar = renderBar(ratio, 18, barColor, st.dim);
    const pct =
      summary.totalTokens > 0
        ? padLeft(`${Math.round((s.estimatedTokens / summary.totalTokens) * 100)}%`, 4)
        : '  0%';
    const status = serverStatusText(s, st);

    lines.push(`  ${st.bold(nameCol)}  ${st.dim(clientCol)}  ${toolsCol}  ${tokCol}  ${bar} ${st.dim(pct)}  ${status}`);
  }

  // Top heaviest unique tools (if probed / demo)
  const seenTools = new Set<string>();
  const allLiveTools = report.servers
    .flatMap((s) =>
      s.probe.tools.map((t) => ({
        serverName: s.config.name,
        toolName: t.name,
        tokenCount: t.tokenCount,
      }))
    )
    .sort((a, b) => b.tokenCount - a.tokenCount)
    .filter((item) => {
      const key = `${item.serverName}::${item.toolName}`;
      if (seenTools.has(key)) return false;
      seenTools.add(key);
      return true;
    })
    .slice(0, 5);

  if (allLiveTools.length > 0) {
    lines.push('');
    lines.push(`  ${st.bold('Top Token-Heavy Tools')}`);
    const maxToolTokens = Math.max(1, allLiveTools[0]!.tokenCount);
    for (const item of allLiveTools) {
      const label = padRight(`${item.serverName} › ${item.toolName}`, 40);
      const tok = padLeft(`${formatTokens(item.tokenCount)} tok`, 10);
      const bar = renderBar(
        item.tokenCount / maxToolTokens,
        16,
        item.tokenCount >= 900 ? st.red : st.yellow,
        st.dim
      );
      lines.push(`  ${label}  ${tok}  ${bar}`);
    }
  }

  // Security & Hygiene Findings
  lines.push('');
  if (report.findings.length === 0) {
    lines.push(`  ${st.green('✔ No security or hygiene issues detected. Clean setup!')}`);
  } else {
    const limit = options.maxFindings ?? 25;
    const shown = report.findings.slice(0, limit);
    lines.push(`  ${st.bold(`Security & Hygiene Findings (${report.findings.length})`)}`);
    lines.push('');

    for (const f of shown) {
      renderFinding(f, st, lines);
    }

    if (report.findings.length > shown.length) {
      lines.push(
        st.dim(
          `  … and ${report.findings.length - shown.length} more findings. Export full report with --html or --json.`
        )
      );
      lines.push('');
    }
  }

  // Footer tips
  lines.push(st.dim('  ────────────────────────────────────────────────────────────────────────────'));
  if (report.mode === 'static') {
    lines.push(
      `  ${st.dim('Next:')} Run ${st.cyan('mcp-lens --probe')} to inspect live tool schemas & detect tool poisoning, or ${st.cyan(
        'mcp-lens --html report.html'
      )} for an interactive dashboard.`
    );
  } else {
    lines.push(
      `  ${st.dim('Export:')} ${st.cyan('--html report.html')}  ·  ${st.cyan('--sarif mcp-lens.sarif')}  ·  ${st.cyan(
        '--markdown'
      )}  ·  ${st.cyan('--json')}`
    );
  }
  lines.push('');

  return lines.join('\n');
}

function renderFinding(f: Finding, st: StyleApi, lines: string[]): void {
  const loc = [f.serverName, f.toolName ? `tool:${f.toolName}` : undefined, f.clientName]
    .filter(Boolean)
    .join(' · ');

  lines.push(`  ${severityPill(f.severity, st)} ${st.bold(f.ruleId)} ${st.bold(f.ruleName)} ${st.dim(loc ? `(${loc})` : '')}`);
  lines.push(`             ${f.message}`);
  if (f.evidence) {
    lines.push(`             ${st.dim('Evidence:')} ${st.yellow(f.evidence)}`);
  }
  lines.push(`             ${st.dim('Fix:')}      ${st.cyan(f.remediation)}`);
  lines.push('');
}
