import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  parseJsonMcpConfig,
  parseTomlMcpConfig,
  stripJsonCommentsAndTrailingCommas,
} from '../src/discovery/parsers.js';

describe('Config Parsers', () => {
  it('strips JSONC comments and trailing commas while preserving URLs inside strings', () => {
    const raw = `{
      // line comment
      "mcpServers": {
        "remote": {
          "url": "https://example.com/mcp", /* inline block */
        },
      },
    }`;
    const cleaned = stripJsonCommentsAndTrailingCommas(raw);
    const parsed = JSON.parse(cleaned) as { mcpServers: { remote: { url: string } } };
    assert.equal(parsed.mcpServers.remote.url, 'https://example.com/mcp');
  });

  it('parses Claude Desktop, VS Code, Zed, and Claude Code per-project shapes', () => {
    const meta = {
      clientId: 'vscode' as const,
      clientName: 'VS Code',
      sourceFile: '/tmp/mcp.json',
      scope: 'workspace' as const,
    };

    const json = JSON.stringify({
      servers: {
        fs: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', './src'] },
      },
      context_servers: {
        zedSrv: { command: { path: '/usr/local/bin/my-mcp', args: ['--stdio'], env: { FOO: 'bar' } } },
      },
      projects: {
        '/Users/dev/webapp': {
          mcpServers: {
            db: { command: 'node', args: ['db-mcp.js'] },
          },
        },
      },
    });

    const servers = parseJsonMcpConfig(json, meta);
    assert.equal(servers.length, 3);
    assert.equal(servers[0]!.name, 'fs');
    assert.equal(servers[0]!.transport, 'stdio');
    assert.equal(servers[1]!.name, 'zedSrv');
    assert.equal(servers[1]!.command, '/usr/local/bin/my-mcp');
    assert.equal(servers[1]!.env['FOO'], 'bar');
    assert.equal(servers[2]!.name, 'db (webapp)');
  });

  it('parses Codex TOML mcp_servers blocks with env subtables', () => {
    const toml = `
model = "gpt-5"

[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github@0.6.2"] # inline comment

[mcp_servers.github.env]
GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnop"

[mcp_servers.remote_api]
url = "https://mcp.example.com/v1"
`;
    const servers = parseTomlMcpConfig(toml, {
      clientId: 'codex',
      clientName: 'Codex CLI',
      sourceFile: '~/.codex/config.toml',
      scope: 'global',
    });

    assert.equal(servers.length, 2);
    const gh = servers.find((s) => s.name === 'github');
    assert.ok(gh);
    assert.equal(gh.command, 'npx');
    assert.deepEqual(gh.args, ['-y', '@modelcontextprotocol/server-github@0.6.2']);
    assert.equal(gh.env['GITHUB_TOKEN'], 'ghp_1234567890abcdefghijklmnop');

    const remote = servers.find((s) => s.name === 'remote_api');
    assert.ok(remote);
    assert.equal(remote.transport, 'http');
    assert.equal(remote.url, 'https://mcp.example.com/v1');
  });
});
