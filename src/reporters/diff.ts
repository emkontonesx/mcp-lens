import type { AuditDiffResult } from '../analyzer/diff.js';

export function formatDiffReport(
  diff: AuditDiffResult,
  version: string,
  options: { color?: boolean } = {}
): string {
  const useColor =
    options.color ??
    (process.env['NO_COLOR'] === undefined &&
      (process.env['FORCE_COLOR'] !== undefined || Boolean(process.stdout.isTTY)));

  const wrap = (code: string) => (s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
  const bold = wrap('1');
  const dim = wrap('2');
  const cyan = wrap('36');
  const green = wrap('32');
  const red = wrap('31');
  const yellow = wrap('33');

  const signed = (n: number, suffix = '') =>
    n > 0 ? `+${n.toLocaleString('en-US')}${suffix}` : `${n.toLocaleString('en-US')}${suffix}`;

  const tokenColor = diff.tokenDelta > 0 ? red : diff.tokenDelta < 0 ? green : dim;
  const scoreColor = diff.scoreDelta > 0 ? green : diff.scoreDelta < 0 ? red : dim;

  const lines: string[] = [];
  lines.push('');
  lines.push(`  ${bold(cyan('◈ mcp-lens diff'))} ${dim(`v${version}`)}`);
  lines.push(dim('  ────────────────────────────────────────────────────────────────────────────'));
  lines.push('');
  lines.push(
    `  ${bold('Health')}    ${diff.baselineGrade} (${diff.baselineScore}) → ${bold(
      `${diff.currentGrade} (${diff.currentScore})`
    )}  ${scoreColor(`(${signed(diff.scoreDelta)} pts)`)}`
  );
  lines.push(
    `  ${bold('Tokens')}    ${diff.baselineTokens.toLocaleString('en-US')} → ${bold(
      diff.currentTokens.toLocaleString('en-US')
    )}  ${tokenColor(`(${signed(diff.tokenDelta, ' tok')})`)}`
  );
  lines.push(
    `  ${bold('Surface')}   Servers: ${signed(diff.serverDelta)}  ·  Tools: ${signed(diff.toolDelta)}`
  );
  lines.push(
    `  ${bold('Findings')}  ${
      diff.newFindings.length > 0 ? red(`+${diff.newFindings.length} new`) : green('0 new')
    }  ·  ${
      diff.resolvedFindings.length > 0
        ? green(`-${diff.resolvedFindings.length} resolved`)
        : dim('0 resolved')
    }  ·  ${dim(`${diff.unchangedFindingsCount} unchanged`)}`
  );

  if (diff.addedServers.length > 0) {
    lines.push('');
    lines.push(`  ${bold('Added Servers')}`);
    for (const s of diff.addedServers) lines.push(`    ${green('+')} ${s}`);
  }

  if (diff.removedServers.length > 0) {
    lines.push('');
    lines.push(`  ${bold('Removed Servers')}`);
    for (const s of diff.removedServers) lines.push(`    ${red('-')} ${s}`);
  }

  if (diff.newFindings.length > 0) {
    lines.push('');
    lines.push(`  ${bold(red(`New Findings (${diff.newFindings.length})`))}`);
    for (const f of diff.newFindings) {
      lines.push(
        `    ${red('+')} [${f.severity.toUpperCase()}] ${bold(f.ruleId)} ${f.message}`
      );
    }
  }

  if (diff.resolvedFindings.length > 0) {
    lines.push('');
    lines.push(`  ${bold(green(`Resolved Findings (${diff.resolvedFindings.length})`))}`);
    for (const f of diff.resolvedFindings) {
      lines.push(
        `    ${green('✔')} [${f.severity.toUpperCase()}] ${bold(f.ruleId)} ${f.message}`
      );
    }
  }

  if (
    diff.addedServers.length === 0 &&
    diff.removedServers.length === 0 &&
    diff.newFindings.length === 0 &&
    diff.resolvedFindings.length === 0 &&
    diff.tokenDelta === 0
  ) {
    lines.push('');
    lines.push(`  ${green('✔ No drift or regressions compared to baseline.')}`);
  } else if (diff.hasRegression) {
    lines.push('');
    lines.push(`  ${yellow('▲ Regression detected relative to baseline.')}`);
  }

  lines.push('');
  return lines.join('\n');
}
