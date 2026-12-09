import os from 'node:os';
import path from 'node:path';
import type { ClientId } from '../types.js';

export interface ClientConfigCandidate {
  clientId: ClientId;
  clientName: string;
  filePath: string;
  scope: 'global' | 'workspace';
  format: 'json' | 'jsonc' | 'toml';
}

export function getKnownConfigCandidates(
  cwd: string,
  options: { includeGlobal?: boolean; includeWorkspace?: boolean; platform?: NodeJS.Platform; homeDir?: string; appData?: string } = {}
): ClientConfigCandidate[] {
  const includeGlobal = options.includeGlobal ?? true;
  const includeWorkspace = options.includeWorkspace ?? true;
  const platform = options.platform ?? process.platform;
  const home = options.homeDir ?? os.homedir();
  const appData =
    options.appData ??
    process.env['APPDATA'] ??
    path.join(home, 'AppData', 'Roaming');
  const xdgConfig = process.env['XDG_CONFIG_HOME'] ?? path.join(home, '.config');

  const candidates: ClientConfigCandidate[] = [];

  if (includeWorkspace) {
    candidates.push(
      {
        clientId: 'claude-code',
        clientName: 'Claude Code (Workspace)',
        filePath: path.join(cwd, '.mcp.json'),
        scope: 'workspace',
        format: 'jsonc',
      },
      {
        clientId: 'cursor',
        clientName: 'Cursor (Workspace)',
        filePath: path.join(cwd, '.cursor', 'mcp.json'),
        scope: 'workspace',
        format: 'jsonc',
      },
      {
        clientId: 'vscode',
        clientName: 'VS Code (Workspace)',
        filePath: path.join(cwd, '.vscode', 'mcp.json'),
        scope: 'workspace',
        format: 'jsonc',
      },
      {
        clientId: 'gemini-cli',
        clientName: 'Gemini CLI (Workspace)',
        filePath: path.join(cwd, '.gemini', 'settings.json'),
        scope: 'workspace',
        format: 'jsonc',
      }
    );
  }

  if (includeGlobal) {
    // Claude Desktop
    const claudeDesktopPath =
      platform === 'darwin'
        ? path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json')
        : platform === 'win32'
          ? path.join(appData, 'Claude', 'claude_desktop_config.json')
          : path.join(xdgConfig, 'Claude', 'claude_desktop_config.json');

    candidates.push({
      clientId: 'claude-desktop',
      clientName: 'Claude Desktop',
      filePath: claudeDesktopPath,
      scope: 'global',
      format: 'jsonc',
    });

    // Claude Code global
    candidates.push({
      clientId: 'claude-code',
      clientName: 'Claude Code',
      filePath: path.join(home, '.claude.json'),
      scope: 'global',
      format: 'jsonc',
    });

    // Cursor global
    candidates.push({
      clientId: 'cursor',
      clientName: 'Cursor',
      filePath: path.join(home, '.cursor', 'mcp.json'),
      scope: 'global',
      format: 'jsonc',
    });

    // Windsurf
    candidates.push({
      clientId: 'windsurf',
      clientName: 'Windsurf',
      filePath: path.join(home, '.codeium', 'windsurf', 'mcp_config.json'),
      scope: 'global',
      format: 'jsonc',
    });

    // VS Code user mcp.json
    const vscodeUserPath =
      platform === 'darwin'
        ? path.join(home, 'Library', 'Application Support', 'Code', 'User', 'mcp.json')
        : platform === 'win32'
          ? path.join(appData, 'Code', 'User', 'mcp.json')
          : path.join(xdgConfig, 'Code', 'User', 'mcp.json');

    candidates.push({
      clientId: 'vscode',
      clientName: 'VS Code',
      filePath: vscodeUserPath,
      scope: 'global',
      format: 'jsonc',
    });

    // Gemini CLI global
    candidates.push({
      clientId: 'gemini-cli',
      clientName: 'Gemini CLI',
      filePath: path.join(home, '.gemini', 'settings.json'),
      scope: 'global',
      format: 'jsonc',
    });

    // Antigravity
    candidates.push({
      clientId: 'antigravity',
      clientName: 'Antigravity',
      filePath: path.join(home, '.gemini', 'antigravity', 'mcp_config.json'),
      scope: 'global',
      format: 'jsonc',
    });

    // Zed
    const zedSettingsPath =
      platform === 'win32'
        ? path.join(appData, 'Zed', 'settings.json')
        : path.join(xdgConfig, 'zed', 'settings.json');

    candidates.push({
      clientId: 'zed',
      clientName: 'Zed',
      filePath: zedSettingsPath,
      scope: 'global',
      format: 'jsonc',
    });

    // Codex CLI
    candidates.push({
      clientId: 'codex',
      clientName: 'Codex CLI',
      filePath: path.join(home, '.codex', 'config.toml'),
      scope: 'global',
      format: 'toml',
    });
  }

  // Deduplicate normalized paths
  const seen = new Set<string>();
  return candidates.filter((c) => {
    const key = path.resolve(c.filePath).toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
