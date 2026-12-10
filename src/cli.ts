#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { diffAuditReports } from './analyzer/diff.js';
import { APP_VERSION, loadRcConfig, runAudit } from './analyzer/index.js';
import { severityRank } from './analyzer/scoring.js';
import { SECURITY_RULES } from './analyzer/security.js';
import { buildDemoReport } from './demo/fixture.js';
import { formatDiffReport } from './reporters/diff.js';
import { formatHtmlReport } from './reporters/html.js';
import { formatJsonReport } from './reporters/json.js';
import { formatMarkdownReport } from './reporters/markdown.js';
import { formatSarifReport } from './reporters/sarif.js';
import { formatTerminalReport } from './reporters/terminal.js';
import type { AuditReport, Severity } from './types.js';

interface ParsedCliArgs {
  command: 'scan' | 'probe' | 'demo' | 'rules' | 'diff' | 'help' | 'version';
  configPaths: string[];
  diffFiles: string[];
  cwd?: string;
  probe: boolean;
  timeoutMs: number;
  concurrency: number;
  includeGlobal: boolean;
  includeWorkspace: boolean;
  contextWindow: number;
  json: boolean;
  markdown: boolean;
  sarifPath?: string;
  sarifStdout: boolean;
  htmlPath?: string;
  failOn?: Severity;
  failOnRegression: boolean;
  ignoreRules: string[];
  maxTokens?: number;
  noColor: boolean;
}

const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);

export function parseCliArgs(argv: string[]): ParsedCliArgs {
  const args: ParsedCliArgs = {
    command: 'scan',
    configPaths: [],
    diffFiles: [],
    probe: false,
    timeoutMs: 6000,
    concurrency: 4,
    includeGlobal: true,
    includeWorkspace: true,
    contextWindow: 200_000,
    json: false,
    markdown: false,
    sarifStdout: false,
    failOnRegression: false,
    ignoreRules: [],
    noColor: false,
  };

  let positionalSet = false;

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;

    if (token === '-h' || token === '--help') {
      args.command = 'help';
      return args;
    }
    if (token === '-v' || token === '--version') {
      args.command = 'version';
      return args;
    }

    if (!token.startsWith('-') && !positionalSet) {
      positionalSet = true;
      if (token === 'demo') {
        args.command = 'demo';
        continue;
      }
      if (token === 'probe') {
        args.command = 'probe';
        args.probe = true;
        continue;
      }
      if (token === 'scan') {
        args.command = 'scan';
        continue;
      }
      if (token === 'rules') {
        args.command = 'rules';
        continue;
      }
      if (token === 'diff') {
        args.command = 'diff';
        continue;
      }
      // Treat an unrecognized positional path that looks like a file as --config
      args.configPaths.push(token);
      continue;
    }

    if (!token.startsWith('-') && args.command === 'diff') {
      args.diffFiles.push(token);
      continue;
    }

    if (token === '--demo') {
      args.command = 'demo';
    } else if (token === '--probe' || token === '-p') {
      args.probe = true;
    } else if (token === '--config' || token === '-c') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value for --config');
      args.configPaths.push(next);
    } else if (token === '--cwd') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value for --cwd');
      args.cwd = next;
    } else if (token === '--timeout') {
      const next = Number(argv[++i]);
      if (!Number.isFinite(next) || next < 500) {
        throw new Error('--timeout must be a number >= 500 (milliseconds)');
      }
      args.timeoutMs = next;
    } else if (token === '--concurrency') {
      const next = Number(argv[++i]);
      if (!Number.isFinite(next) || next < 1) {
        throw new Error('--concurrency must be a positive integer');
      }
      args.concurrency = Math.floor(next);
    } else if (token === '--context-window') {
      const next = Number(argv[++i]);
      if (!Number.isFinite(next) || next < 1000) {
        throw new Error('--context-window must be a number >= 1000');
      }
      args.contextWindow = Math.floor(next);
    } else if (token === '--no-global') {
      args.includeGlobal = false;
    } else if (token === '--no-workspace') {
      args.includeWorkspace = false;
    } else if (token === '--json') {
      args.json = true;
    } else if (token === '--markdown' || token === '--md') {
      args.markdown = true;
    } else if (token === '--sarif') {
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) {
        args.sarifPath = next;
        i++;
      } else {
        args.sarifStdout = true;
      }
    } else if (token === '--html') {
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) {
        args.htmlPath = next;
        i++;
      } else {
        args.htmlPath = 'mcp-lens-report.html';
      }
    } else if (token === '--fail-on') {
      const next = (argv[++i] ?? '').toLowerCase() as Severity;
      if (!VALID_SEVERITIES.has(next)) {
        throw new Error(`Invalid --fail-on value "${next}". Expected: critical, high, medium, low, info`);
      }
      args.failOn = next;
    } else if (token === '--fail-on-regression') {
      args.failOnRegression = true;
    } else if (token === '--ignore' || token === '--ignore-rule') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value for --ignore (e.g. --ignore ML002,ML008)');
      for (const r of next.split(',')) {
        const cleaned = r.trim().toUpperCase();
        if (cleaned) args.ignoreRules.push(cleaned);
      }
    } else if (token === '--max-tokens') {
      const next = Number(argv[++i]);
      if (!Number.isFinite(next) || next < 0) {
        throw new Error('--max-tokens must be a non-negative number');
      }
      args.maxTokens = Math.floor(next);
    } else if (token === '--no-color') {
      args.noColor = true;
    } else {
      throw new Error(`Unknown option: ${token}. Run "mcp-lens --help" for usage.`);
    }
  }

  return args;
}

function printHelp(): void {
  const help = `
◈ mcp-lens v${APP_VERSION} — Audit MCP servers for context token tax, tool poisoning, secrets & health

USAGE
  mcp-lens [command] [options]

COMMANDS
  scan                  Discover and statically audit all MCP configs (default)
  probe                 Discover configs and run live MCP JSON-RPC tool/health probes
  diff <base> [curr]    Compare a baseline JSON report against another JSON file or live scan
  demo                  Run a realistic showcase audit (no local MCP configs required)
  rules                 List all built-in security, token, and hygiene audit rules

OPTIONS
  -p, --probe           Enable live MCP handshake & exact per-tool token measurement
  -c, --config <path>   Audit specific MCP config file(s) (repeatable)
  --cwd <dir>           Workspace directory to inspect for project MCP configs
  --no-global           Skip global user-level MCP client configs
  --no-workspace        Skip workspace-level MCP configs
  --timeout <ms>        Per-server live probe timeout in ms (default: 6000)
  --context-window <n>  LLM context window size for % calculations (default: 200000)

OUTPUT & CI GATES
  --html [file]         Write self-contained interactive dark-mode HTML dashboard
  --sarif [file]        Output SARIF 2.1.0 (to stdout or file) for GitHub Code Scanning
  --markdown, --md      Output GitHub-flavored Markdown summary
  --json                Output sanitized JSON report (secrets automatically redacted)
  --fail-on <severity>  Exit code 1 if any finding >= severity (critical|high|medium|low|info)
  --fail-on-regression  Exit code 1 in diff mode if new findings appear or score drops
  --ignore <rules>      Comma-separated rule IDs to suppress (e.g., ML002,ML008)
  --max-tokens <n>      Exit code 1 if total MCP context token tax exceeds <n>
  --no-color            Disable ANSI terminal colors
  -v, --version         Show version number
  -h, --help            Show this help message

EXAMPLES
  npx mcp-lens
  npx mcp-lens --probe --html report.html
  npx mcp-lens demo --html demo-report.html
  npx mcp-lens --config .mcp.json --fail-on high --max-tokens 12000
  npx mcp-lens --sarif mcp-lens.sarif
`;
  process.stdout.write(help.trimStart());
}

function printRules(): void {
  const lines = [
    '',
    `◈ mcp-lens Audit Rules (${Object.keys(SECURITY_RULES).length} built-in)`,
    '──────────────────────────────────────────────────────────────────────────────',
  ];
  for (const rule of Object.values(SECURITY_RULES)) {
    lines.push(
      `  ${rule.id}  [${rule.defaultSeverity.toUpperCase().padEnd(8)}]  ${rule.name}`
    );
    lines.push(`         ${rule.shortDescription}`);
  }
  lines.push('');
  process.stdout.write(lines.join('\n'));
}

function checkCiGates(report: AuditReport, args: ParsedCliArgs): string[] {
  const failures: string[] = [];

  if (args.failOn) {
    const threshold = severityRank(args.failOn);
    const matching = report.findings.filter((f) => severityRank(f.severity) >= threshold);
    if (matching.length > 0) {
      failures.push(
        `CI gate failed: found ${matching.length} finding(s) with severity >= ${args.failOn}.`
      );
    }
  }

  if (args.maxTokens !== undefined && report.summary.totalTokens > args.maxTokens) {
    failures.push(
      `CI gate failed: total MCP token tax (${report.summary.totalTokens.toLocaleString(
        'en-US'
      )}) exceeded --max-tokens budget (${args.maxTokens.toLocaleString('en-US')}).`
    );
  }

  return failures;
}

export async function runCli(argv: string[]): Promise<number> {
  let args: ParsedCliArgs;
  try {
    args = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  if (args.command === 'help') {
    printHelp();
    return 0;
  }

  if (args.command === 'version') {
    process.stdout.write(`${APP_VERSION}\n`);
    return 0;
  }

  if (args.command === 'rules') {
    printRules();
    return 0;
  }

  if (args.command === 'diff') {
    if (args.diffFiles.length === 0) {
      process.stderr.write('Error: diff requires a baseline JSON file path (e.g., "mcp-lens diff baseline.json [current.json]").\n');
      return 2;
    }
    const baselinePath = path.resolve(args.diffFiles[0]!);
    if (!fs.existsSync(baselinePath)) {
      process.stderr.write(`Error: Baseline file not found: ${baselinePath}\n`);
      return 2;
    }
    const baseline = JSON.parse(fs.readFileSync(baselinePath, 'utf8')) as AuditReport;
    let current: AuditReport;
    if (args.diffFiles[1]) {
      const currentPath = path.resolve(args.diffFiles[1]);
      if (!fs.existsSync(currentPath)) {
        process.stderr.write(`Error: Comparison file not found: ${currentPath}\n`);
        return 2;
      }
      current = JSON.parse(fs.readFileSync(currentPath, 'utf8')) as AuditReport;
    } else {
      current = await runAudit({
        cwd: args.cwd,
        configPaths: args.configPaths.length > 0 ? args.configPaths : undefined,
        probe: args.probe,
        probeTimeoutMs: args.timeoutMs,
        probeConcurrency: args.concurrency,
        includeGlobal: args.includeGlobal,
        includeWorkspace: args.includeWorkspace,
        contextWindow: args.contextWindow,
      });
    }

    const diff = diffAuditReports(baseline, current);
    if (args.json) {
      process.stdout.write(JSON.stringify(diff, null, 2) + '\n');
    } else {
      process.stdout.write(
        formatDiffReport(diff, APP_VERSION, { color: args.noColor ? false : undefined })
      );
    }

    if (args.failOnRegression && diff.hasRegression) {
      process.stderr.write(
        `CI regression gate failed: +${diff.newFindings.length} new finding(s), score delta ${diff.scoreDelta}.\n`
      );
      return 1;
    }
    return 0;
  }

  const rc = loadRcConfig(path.resolve(args.cwd ?? process.cwd()));
  if (args.maxTokens === undefined && rc.maxTokens !== undefined) {
    args.maxTokens = rc.maxTokens;
  }

  const report =
    args.command === 'demo'
      ? buildDemoReport(args.contextWindow, args.ignoreRules)
      : await runAudit({
          cwd: args.cwd,
          configPaths: args.configPaths.length > 0 ? args.configPaths : undefined,
          probe: args.probe,
          probeTimeoutMs: args.timeoutMs,
          probeConcurrency: args.concurrency,
          includeGlobal: args.includeGlobal,
          includeWorkspace: args.includeWorkspace,
          contextWindow: args.contextWindow,
          ignoreRules: args.ignoreRules,
        });

  if (args.htmlPath) {
    const outPath = path.resolve(args.htmlPath);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, formatHtmlReport(report), 'utf8');
    if (!args.json && !args.sarifStdout && !args.markdown) {
      process.stderr.write(`HTML dashboard written to ${outPath}\n`);
    }
  }

  if (args.sarifPath) {
    const outPath = path.resolve(args.sarifPath);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, formatSarifReport(report), 'utf8');
    if (!args.json && !args.sarifStdout && !args.markdown) {
      process.stderr.write(`SARIF report written to ${outPath}\n`);
    }
  }

  if (args.json) {
    process.stdout.write(formatJsonReport(report) + '\n');
  } else if (args.sarifStdout) {
    process.stdout.write(formatSarifReport(report) + '\n');
  } else if (args.markdown) {
    process.stdout.write(formatMarkdownReport(report));
  } else {
    process.stdout.write(
      formatTerminalReport(report, { color: args.noColor ? false : undefined })
    );
  }

  const gateFailures = checkCiGates(report, args);
  if (gateFailures.length > 0) {
    for (const msg of gateFailures) {
      process.stderr.write(`${msg}\n`);
    }
    return 1;
  }

  return 0;
}

const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith('cli.js') ||
    process.argv[1].endsWith('cli.ts') ||
    process.argv[1].endsWith('mcp-lens'));

if (isMain) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(`Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    });
}
