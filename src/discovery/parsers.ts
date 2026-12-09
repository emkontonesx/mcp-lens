import type { ClientId, McpServerConfig, TransportType } from '../types.js';

/**
 * Strips // and /* * / comments and trailing commas from JSONC while respecting string literals.
 */
export function stripJsonCommentsAndTrailingCommas(input: string): string {
  let out = '';
  let inString = false;
  let escape = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    const next = input[i + 1];

    if (inLineComment) {
      if (ch === '\n' || ch === '\r') {
        inLineComment = false;
        out += ch;
      }
      continue;
    }

    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i++;
      }
      continue;
    }

    if (inString) {
      out += ch;
      if (escape) {
        escape = false;
      } else if (ch === '\\') {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === '/' && next === '/') {
      inLineComment = true;
      i++;
      continue;
    }

    if (ch === '/' && next === '*') {
      inBlockComment = true;
      i++;
      continue;
    }

    out += ch;
  }

  // Remove trailing commas outside of strings
  let cleaned = '';
  inString = false;
  escape = false;
  for (let i = 0; i < out.length; i++) {
    const ch = out[i]!;
    if (inString) {
      cleaned += ch;
      if (escape) {
        escape = false;
      } else if (ch === '\\') {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ',') {
      let j = i + 1;
      while (j < out.length && /\s/.test(out[j]!)) j++;
      if (out[j] === '}' || out[j] === ']') {
        continue;
      }
    }
    cleaned += ch;
  }

  return cleaned;
}

function asStringRecord(value: unknown): Record<string, string> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  const result: Record<string, string> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (typeof v === 'string') {
      result[k] = v;
    } else if (typeof v === 'number' || typeof v === 'boolean') {
      result[k] = String(v);
    }
  }
  return result;
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string');
}

function detectTransport(raw: Record<string, unknown>, command?: string, url?: string): TransportType {
  const explicit = typeof raw['type'] === 'string'
    ? raw['type'].toLowerCase()
    : typeof raw['transport'] === 'string'
      ? raw['transport'].toLowerCase()
      : '';

  if (explicit === 'stdio') return 'stdio';
  if (explicit === 'sse') return 'sse';
  if (explicit === 'http' || explicit === 'streamable-http' || explicit === 'streamablehttp') return 'http';
  if (command) return 'stdio';
  if (url) {
    if (url.toLowerCase().includes('sse')) return 'sse';
    return 'http';
  }
  return 'unknown';
}

function normalizeServerEntry(
  name: string,
  rawValue: unknown,
  meta: {
    clientId: ClientId;
    clientName: string;
    sourceFile: string;
    scope: 'global' | 'workspace' | 'custom';
  }
): McpServerConfig | null {
  if (!rawValue || typeof rawValue !== 'object' || Array.isArray(rawValue)) return null;
  const raw = rawValue as Record<string, unknown>;

  // Support Zed's nested { command: { path, args, env } } shape as well as flat { command, args, env }
  let command: string | undefined;
  let args: string[] = [];
  let env: Record<string, string> = {};

  if (typeof raw['command'] === 'string') {
    command = raw['command'];
    args = asStringArray(raw['args']);
    env = asStringRecord(raw['env']);
  } else if (raw['command'] && typeof raw['command'] === 'object' && !Array.isArray(raw['command'])) {
    const cmdObj = raw['command'] as Record<string, unknown>;
    if (typeof cmdObj['path'] === 'string') command = cmdObj['path'];
    else if (typeof cmdObj['command'] === 'string') command = cmdObj['command'];
    args = asStringArray(cmdObj['args']);
    env = { ...asStringRecord(raw['env']), ...asStringRecord(cmdObj['env']) };
  } else {
    args = asStringArray(raw['args']);
    env = asStringRecord(raw['env']);
  }

  const url =
    typeof raw['url'] === 'string'
      ? raw['url']
      : typeof raw['serverUrl'] === 'string'
        ? raw['serverUrl']
        : typeof raw['httpUrl'] === 'string'
          ? raw['httpUrl']
          : typeof raw['endpoint'] === 'string'
            ? raw['endpoint']
            : undefined;

  const headers = asStringRecord(raw['headers']);
  const disabled = Boolean(raw['disabled'] === true || raw['enabled'] === false);
  const transport = detectTransport(raw, command, url);

  // Skip entries that clearly aren't MCP servers
  if (!command && !url && transport === 'unknown') {
    return null;
  }

  return {
    id: `${meta.clientId}:${name}:${meta.sourceFile}`,
    name,
    clientId: meta.clientId,
    clientName: meta.clientName,
    sourceFile: meta.sourceFile,
    scope: meta.scope,
    transport,
    command,
    args,
    env,
    url,
    headers,
    disabled,
    raw,
  };
}

/**
 * Extracts MCP server definitions from any supported JSON/JSONC client config file.
 * Handles Claude Desktop, Claude Code (~/.claude.json including per-project mcpServers),
 * Cursor, Windsurf, VS Code (`servers` or `mcp.servers`), Gemini CLI, Antigravity, and Zed (`context_servers`).
 */
export function parseJsonMcpConfig(
  content: string,
  meta: {
    clientId: ClientId;
    clientName: string;
    sourceFile: string;
    scope: 'global' | 'workspace' | 'custom';
  }
): McpServerConfig[] {
  const cleaned = stripJsonCommentsAndTrailingCommas(content).trim();
  if (!cleaned) return [];
  const parsed = JSON.parse(cleaned) as Record<string, unknown>;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return [];

  const servers: McpServerConfig[] = [];

  const collectMap = (mapObj: unknown, suffix = '') => {
    if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) return;
    for (const [name, entry] of Object.entries(mapObj as Record<string, unknown>)) {
      const displayName = suffix ? `${name} (${suffix})` : name;
      const normalized = normalizeServerEntry(displayName, entry, meta);
      if (normalized) servers.push(normalized);
    }
  };

  // Standard mcpServers (Claude Desktop, Cursor, Windsurf, Gemini CLI, Antigravity, Claude Code)
  collectMap(parsed['mcpServers']);

  // VS Code .vscode/mcp.json uses top-level "servers" or settings.json "mcp": { "servers": ... }
  collectMap(parsed['servers']);
  if (parsed['mcp'] && typeof parsed['mcp'] === 'object') {
    const mcpSection = parsed['mcp'] as Record<string, unknown>;
    collectMap(mcpSection['servers']);
    collectMap(mcpSection['mcpServers']);
  }

  // Zed uses "context_servers"
  collectMap(parsed['context_servers']);

  // Claude Code ~/.claude.json also stores project-level mcpServers under "projects": { "<path>": { "mcpServers": ... } }
  if (parsed['projects'] && typeof parsed['projects'] === 'object' && !Array.isArray(parsed['projects'])) {
    for (const [projectPath, projectVal] of Object.entries(parsed['projects'] as Record<string, unknown>)) {
      if (projectVal && typeof projectVal === 'object') {
        const proj = projectVal as Record<string, unknown>;
        if (proj['mcpServers'] && typeof proj['mcpServers'] === 'object') {
          const shortProj = projectPath.split(/[\\/]/).filter(Boolean).pop() ?? projectPath;
          collectMap(proj['mcpServers'], shortProj);
        }
      }
    }
  }

  return servers;
}

/**
 * Minimal zero-dependency TOML parser specifically for `[mcp_servers.<name>]`
 * and `[mcp_servers.<name>.env]` blocks (e.g., OpenAI Codex CLI `~/.codex/config.toml`).
 */
export function parseTomlMcpConfig(
  content: string,
  meta: {
    clientId: ClientId;
    clientName: string;
    sourceFile: string;
    scope: 'global' | 'workspace' | 'custom';
  }
): McpServerConfig[] {
  const lines = content.split(/\r?\n/);
  const serverMap = new Map<string, Record<string, unknown>>();
  let currentServer: string | null = null;
  let currentSubtable: 'env' | 'headers' | null = null;

  const parseTomlValue = (rawVal: string): unknown => {
    const val = rawVal.trim();
    if (val === 'true') return true;
    if (val === 'false') return false;
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      return val.slice(1, -1);
    }
    if (val.startsWith('[') && val.endsWith(']')) {
      const inner = val.slice(1, -1).trim();
      if (!inner) return [];
      const items: string[] = [];
      let cur = '';
      let quote: string | null = null;
      for (let i = 0; i < inner.length; i++) {
        const ch = inner[i]!;
        if (quote) {
          if (ch === quote && inner[i - 1] !== '\\') {
            quote = null;
          } else {
            cur += ch;
          }
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === ',') {
          if (cur.trim()) items.push(cur.trim());
          cur = '';
        } else {
          cur += ch;
        }
      }
      if (cur.trim()) items.push(cur.trim());
      return items;
    }
    if (val.startsWith('{') && val.endsWith('}')) {
      const obj: Record<string, string> = {};
      const inner = val.slice(1, -1).trim();
      for (const pair of inner.split(',')) {
        const eq = pair.indexOf('=');
        if (eq > 0) {
          const k = pair.slice(0, eq).trim().replace(/^["']|["']$/g, '');
          const v = String(parseTomlValue(pair.slice(eq + 1)));
          if (k) obj[k] = v;
        }
      }
      return obj;
    }
    return val;
  };

  for (const rawLine of lines) {
    // Strip inline comments outside quotes
    let line = '';
    let quote: string | null = null;
    for (let i = 0; i < rawLine.length; i++) {
      const ch = rawLine[i]!;
      if (quote) {
        line += ch;
        if (ch === quote && rawLine[i - 1] !== '\\') quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
        line += ch;
      } else if (ch === '#') {
        break;
      } else {
        line += ch;
      }
    }
    line = line.trim();
    if (!line) continue;

    const sectionMatch = /^\[([^\]]+)\]$/.exec(line);
    if (sectionMatch) {
      const section = sectionMatch[1]!.trim();
      const mcpMatch = /^mcp_servers\.["']?([^."']+)["']?(?:\.(env|headers))?$/.exec(section);
      if (mcpMatch) {
        currentServer = mcpMatch[1]!;
        currentSubtable = (mcpMatch[2] as 'env' | 'headers' | undefined) ?? null;
        if (!serverMap.has(currentServer)) {
          serverMap.set(currentServer, { env: {}, headers: {} });
        }
      } else {
        currentServer = null;
        currentSubtable = null;
      }
      continue;
    }

    if (!currentServer) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim().replace(/^["']|["']$/g, '');
    const value = parseTomlValue(line.slice(eqIdx + 1));
    const entry = serverMap.get(currentServer)!;

    if (currentSubtable === 'env') {
      (entry['env'] as Record<string, string>)[key] = String(value);
    } else if (currentSubtable === 'headers') {
      (entry['headers'] as Record<string, string>)[key] = String(value);
    } else {
      entry[key] = value;
    }
  }

  const servers: McpServerConfig[] = [];
  for (const [name, raw] of serverMap.entries()) {
    const normalized = normalizeServerEntry(name, raw, meta);
    if (normalized) servers.push(normalized);
  }
  return servers;
}
