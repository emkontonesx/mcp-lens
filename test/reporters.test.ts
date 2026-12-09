import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { buildAuditReportFromData } from '../src/analyzer/index.js';
import { parseCliArgs } from '../src/cli.js';
import { buildDemoReport } from '../src/demo/fixture.js';
import { formatHtmlReport } from '../src/reporters/html.js';
import { formatJsonReport } from '../src/reporters/json.js';
import { formatMarkdownReport } from '../src/reporters/markdown.js';
import { formatSarifReport } from '../src/reporters/sarif.js';
import { formatTerminalReport } from '../src/reporters/terminal.js';

describe('Demo Report, Reporters & CLI Args', () => {
  it('builds a rich demo report and redacts secrets in every export format', () => {
    const report = buildDemoReport();
    assert.equal(report.mode, 'demo');
    assert.ok(report.summary.totalServers >= 6);
    assert.ok(report.summary.totalTokens > 8000);
    assert.ok(report.findings.some((f) => f.ruleId === 'ML001'));
    assert.ok(report.findings.some((f) => f.ruleId === 'ML006'));

    const rawSecret = 'ghp_DemoTokenForShowcaseOnly1234567890abcd';
    const rawDbPass = 'Sup3rS3cretProdPass';

    const term = formatTerminalReport(report, { color: false });
    assert.ok(term.includes('mcp-lens'));
    assert.ok(term.includes('Context Token Tax by Server'));
    assert.ok(!term.includes(rawSecret));
    assert.ok(!term.includes(rawDbPass));

    const jsonStr = formatJsonReport(report);
    const parsedJson = JSON.parse(jsonStr) as { mode: string };
    assert.equal(parsedJson.mode, 'demo');
    assert.ok(!jsonStr.includes(rawSecret), 'JSON export must redact secrets');
    assert.ok(!jsonStr.includes(rawDbPass), 'JSON export must redact DB passwords');

    const html = formatHtmlReport(report);
    assert.ok(html.includes('<!DOCTYPE html>'));
    assert.ok(html.includes('mcp-lens Audit Report'));
    assert.ok(!html.includes(rawSecret), 'HTML dashboard must redact secrets');
    assert.ok(!html.includes(rawDbPass), 'HTML dashboard must redact DB passwords');

    const sarifStr = formatSarifReport(report);
    const sarif = JSON.parse(sarifStr) as { version: string; runs: Array<{ results: unknown[]; tool: { driver: { rules: unknown[] } } }> };
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.runs[0]!.tool.driver.rules.length >= 10);
    assert.ok(sarif.runs[0]!.results.length === report.findings.length);
    assert.ok(!sarifStr.includes(rawSecret));

    const md = formatMarkdownReport(report);
    assert.ok(md.includes('# ◈ mcp-lens Audit Report'));
    assert.ok(md.includes('## Security & Hygiene Findings'));
    assert.ok(!md.includes(rawSecret));
  });

  it('parses CLI flags accurately', () => {
    const parsed = parseCliArgs([
      'probe',
      '--config',
      './a.json',
      '-c',
      './b.json',
      '--html',
      'out.html',
      '--sarif',
      'out.sarif',
      '--fail-on',
      'high',
      '--max-tokens',
      '15000',
      '--timeout',
      '4000',
    ]);
    assert.equal(parsed.command, 'probe');
    assert.equal(parsed.probe, true);
    assert.deepEqual(parsed.configPaths, ['./a.json', './b.json']);
    assert.equal(parsed.htmlPath, 'out.html');
    assert.equal(parsed.sarifPath, 'out.sarif');
    assert.equal(parsed.failOn, 'high');
    assert.equal(parsed.maxTokens, 15000);
    assert.equal(parsed.timeoutMs, 4000);
  });

  it('displays config parse error findings in terminal output even when zero servers are parsed', () => {
    const report = buildAuditReportFromData({
      mode: 'static',
      cwd: '/tmp',
      configs: [
        {
          clientId: 'custom',
          clientName: 'Custom (bad.json)',
          filePath: '/tmp/bad.json',
          scope: 'custom',
          servers: [],
          parseError: 'Unexpected end of JSON input',
        },
      ],
      probeMap: new Map(),
    });
    const out = formatTerminalReport(report, { color: false });
    assert.ok(out.includes('Config & Parse Errors (1)'));
    assert.ok(out.includes('Unexpected end of JSON input'));
  });
});
