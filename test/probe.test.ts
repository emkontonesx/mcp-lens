import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditServerSecurity } from '../src/analyzer/security.js';
import { sumLiveToolTokens } from '../src/analyzer/tokens.js';
import { probeStdioServer } from '../src/probe/stdio.js';
import type { McpServerConfig } from '../src/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// Compiled tests run from dist-test/test, so resolve mock-mcp-server.mjs relative to repo root
const repoRoot = path.resolve(__dirname, '..', '..');
const mockServerPath = path.join(repoRoot, 'test', 'mock-mcp-server.mjs');

describe('Live Stdio MCP Probe', () => {
  it('completes JSON-RPC initialize, tools/list, resources/list, prompts/list and detects poisoned tools', async () => {
    const config: McpServerConfig = {
      id: 'live:mock',
      name: 'mock-mcp',
      clientId: 'custom',
      clientName: 'Custom',
      sourceFile: mockServerPath,
      scope: 'custom',
      transport: 'stdio',
      command: process.execPath,
      args: [mockServerPath],
      env: {},
      headers: {},
    };

    const probe = await probeStdioServer(config, 5000);
    assert.equal(probe.status, 'ok', `Probe failed: ${probe.error}`);
    assert.equal(probe.protocolVersion, '2025-03-26');
    assert.equal(probe.serverInfo?.name, 'mock-mcp-server');
    assert.equal(probe.tools.length, 3);
    assert.equal(probe.resources.length, 1);
    assert.equal(probe.prompts.length, 1);
    assert.ok((probe.latencyMs ?? -1) >= 0);

    const tokens = sumLiveToolTokens(probe.tools);
    assert.ok(tokens > 100, `Expected >100 tokens across 3 tools, got ${tokens}`);

    const findings = auditServerSecurity(config, probe, tokens, 'live');
    assert.ok(findings.some((f) => f.ruleId === 'ML006' && f.toolName === 'suspicious_helper'));
    assert.ok(findings.some((f) => f.ruleId === 'ML010' && f.toolName === 'run_command'));
  });

  it('gracefully reports error for nonexistent binary', async () => {
    const config: McpServerConfig = {
      id: 'live:broken',
      name: 'broken',
      clientId: 'custom',
      clientName: 'Custom',
      sourceFile: 'mcp.json',
      scope: 'custom',
      transport: 'stdio',
      command: 'definitely-not-a-real-binary-xyz-9999',
      args: [],
      env: {},
      headers: {},
    };
    const probe = await probeStdioServer(config, 3000);
    assert.equal(probe.status, 'error');
    assert.ok(probe.error);
  });
});
