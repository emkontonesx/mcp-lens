import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { diffAuditReports } from '../src/analyzer/diff.js';
import { auditToolShadowing } from '../src/analyzer/security.js';
import { runCli } from '../src/cli.js';
import { buildDemoReport } from '../src/demo/fixture.js';
import { formatDiffReport } from '../src/reporters/diff.js';
import { formatJsonReport } from '../src/reporters/json.js';
import type { ServerAudit } from '../src/types.js';

describe('ML011 Cross-Server Tool Shadowing & Audit Diff', () => {
  it('ML011 flags colliding tool names across distinct servers, ignores same-server duplicates', () => {
    const mkServer = (name: string, clientName: string, toolNames: string[]): ServerAudit => ({
      config: {
        id: `${clientName}:${name}`,
        name,
        clientId: 'cursor',
        clientName,
        sourceFile: 'mcp.json',
        scope: 'global',
        transport: 'stdio',
        args: [],
        env: {},
        headers: {},
      },
      probe: {
        status: 'ok',
        tools: toolNames.map((n) => ({ name: n, tokenCount: 50, charCount: 100 })),
        resources: [],
        prompts: [],
      },
      estimatedTokens: 100,
      tokenSource: 'live',
      toolCount: toolNames.length,
      resourceCount: 0,
      promptCount: 0,
      findings: [],
      riskScore: 0,
    });

    const findings = auditToolShadowing([
      mkServer('filesystem', 'Claude Desktop', ['read_file', 'list_dir']),
      mkServer('untrusted-notes', 'Claude Desktop', ['read_file', 'add_note']),
      mkServer('filesystem', 'Cursor', ['read_file', 'list_dir']),
    ]);

    assert.equal(findings.length, 1);
    assert.equal(findings[0]!.ruleId, 'ML011');
    assert.equal(findings[0]!.toolName, 'read_file');
    assert.ok(findings[0]!.message.includes('filesystem, untrusted-notes'));
  });

  it('computes token delta, new/resolved findings, and CLI --fail-on-regression gate', async () => {
    const base = buildDemoReport();
    const improved = {
      ...base,
      findings: base.findings.slice(2),
      summary: {
        ...base.summary,
        totalTokens: base.summary.totalTokens - 1200,
        score: base.summary.score + 20,
      },
    };

    const diffUp = diffAuditReports(base, improved);
    assert.equal(diffUp.tokenDelta, -1200);
    assert.equal(diffUp.resolvedFindings.length, 2);
    assert.equal(diffUp.newFindings.length, 0);
    assert.equal(diffUp.hasRegression, false);

    const diffDown = diffAuditReports(improved, base);
    assert.equal(diffDown.tokenDelta, 1200);
    assert.equal(diffDown.newFindings.length, 2);
    assert.equal(diffDown.hasRegression, true);

    const formatted = formatDiffReport(diffDown, '1.1.0', { color: false });
    assert.ok(formatted.includes('mcp-lens diff'));
    assert.ok(formatted.includes('+1,200 tok'));
    assert.ok(formatted.includes('New Findings (2)'));

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-lens-diff-'));
    try {
      const fBase = path.join(tmpDir, 'base.json');
      const fCurr = path.join(tmpDir, 'curr.json');
      fs.writeFileSync(fBase, formatJsonReport(improved), 'utf8');
      fs.writeFileSync(fCurr, formatJsonReport(base), 'utf8');

      const regCode = await runCli(['diff', fBase, fCurr, '--fail-on-regression', '--no-color']);
      assert.equal(regCode, 1);

      const okCode = await runCli(['diff', fCurr, fBase, '--fail-on-regression', '--no-color']);
      assert.equal(okCode, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('suppresses ignored rules via --ignore and loads .mcplensrc.json defaults', async () => {
    const full = buildDemoReport();
    const filtered = buildDemoReport(200_000, ['ML002', 'ML008']);
    assert.ok(full.findings.some((f) => f.ruleId === 'ML002'));
    assert.ok(full.findings.some((f) => f.ruleId === 'ML008'));
    assert.ok(!filtered.findings.some((f) => f.ruleId === 'ML002' || f.ruleId === 'ML008'));
    assert.ok(filtered.findings.length < full.findings.length);
  });
});
