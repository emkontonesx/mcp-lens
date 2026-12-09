import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  calculateCostEstimate,
  estimateStaticServerFootprint,
  estimateToolTokens,
  estimateTokensFromText,
} from '../src/analyzer/tokens.js';
import type { McpServerConfig } from '../src/types.js';

describe('Token Estimator', () => {
  it('estimates reasonable token counts for JSON schemas and prose', () => {
    assert.equal(estimateTokensFromText(''), 0);
    const small = estimateToolTokens({
      name: 'ping',
      description: 'Health check ping.',
      inputSchema: { type: 'object', properties: {} },
    });
    const large = estimateToolTokens({
      name: 'create_pull_request_review_comment',
      description:
        'Create a detailed inline code review comment on a pull request diff with line ranges, suggestion blocks, and thread resolution metadata.',
      inputSchema: {
        type: 'object',
        properties: {
          owner: { type: 'string', description: 'Repository owner' },
          repo: { type: 'string', description: 'Repository slug' },
          pull_number: { type: 'number', description: 'Pull request number' },
          body: { type: 'string', description: 'Markdown body' },
          commit_id: { type: 'string', description: 'Target commit SHA' },
          path: { type: 'string', description: 'Relative file path' },
        },
        required: ['owner', 'repo', 'pull_number', 'body'],
      },
    });

    assert.ok(small.tokenCount > 15 && small.tokenCount < 60, `unexpected small count: ${small.tokenCount}`);
    assert.ok(large.tokenCount > small.tokenCount * 2, `large (${large.tokenCount}) should exceed 2x small (${small.tokenCount})`);
  });

  it('recognizes known MCP server footprints in static mode', () => {
    const ghCfg: McpServerConfig = {
      id: '1',
      name: 'github',
      clientId: 'cursor',
      clientName: 'Cursor',
      sourceFile: 'mcp.json',
      scope: 'global',
      transport: 'stdio',
      command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-github'],
      env: {},
      headers: {},
    };
    const fp = estimateStaticServerFootprint(ghCfg);
    assert.ok(fp.estimatedTokens >= 5000);
    assert.ok(fp.estimatedTools >= 20);
  });

  it('calculates context percentage and turn cost accurately', () => {
    const est = calculateCostEstimate(20_000, 200_000);
    assert.equal(est.percentOfContext, 10);
    assert.equal(est.costPer1kTurnsUsd, 60);
    assert.equal(est.cachedCostPer1kTurnsUsd, 6);
  });
});
