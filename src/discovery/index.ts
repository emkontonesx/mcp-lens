import fs from 'node:fs';
import path from 'node:path';
import type { DiscoveredConfig } from '../types.js';
import { getKnownConfigCandidates } from './clients.js';
import { parseJsonMcpConfig, parseTomlMcpConfig } from './parsers.js';

export interface DiscoverOptions {
  cwd?: string;
  configPaths?: string[];
  includeGlobal?: boolean;
  includeWorkspace?: boolean;
}

export function discoverMcpConfigs(options: DiscoverOptions = {}): DiscoveredConfig[] {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const results: DiscoveredConfig[] = [];

  if (options.configPaths && options.configPaths.length > 0) {
    for (const rawPath of options.configPaths) {
      const filePath = path.resolve(cwd, rawPath);
      if (!fs.existsSync(filePath)) {
        results.push({
          clientId: 'custom',
          clientName: 'Custom Config',
          filePath,
          scope: 'custom',
          servers: [],
          parseError: `File not found: ${filePath}`,
        });
        continue;
      }
      const isToml = filePath.toLowerCase().endsWith('.toml');
      const meta = {
        clientId: 'custom' as const,
        clientName: `Custom (${path.basename(filePath)})`,
        sourceFile: filePath,
        scope: 'custom' as const,
      };
      try {
        const content = fs.readFileSync(filePath, 'utf8');
        const servers = isToml
          ? parseTomlMcpConfig(content, meta)
          : parseJsonMcpConfig(content, meta);
        results.push({
          clientId: meta.clientId,
          clientName: meta.clientName,
          filePath,
          scope: 'custom',
          servers,
        });
      } catch (err) {
        results.push({
          clientId: meta.clientId,
          clientName: meta.clientName,
          filePath,
          scope: 'custom',
          servers: [],
          parseError: err instanceof Error ? err.message : String(err),
        });
      }
    }
    return results;
  }

  const candidates = getKnownConfigCandidates(cwd, {
    includeGlobal: options.includeGlobal ?? true,
    includeWorkspace: options.includeWorkspace ?? true,
  });

  for (const candidate of candidates) {
    if (!fs.existsSync(candidate.filePath)) continue;
    const meta = {
      clientId: candidate.clientId,
      clientName: candidate.clientName,
      sourceFile: candidate.filePath,
      scope: candidate.scope,
    };
    try {
      const content = fs.readFileSync(candidate.filePath, 'utf8');
      const servers =
        candidate.format === 'toml'
          ? parseTomlMcpConfig(content, meta)
          : parseJsonMcpConfig(content, meta);

      if (servers.length > 0) {
        results.push({
          clientId: candidate.clientId,
          clientName: candidate.clientName,
          filePath: candidate.filePath,
          scope: candidate.scope,
          servers,
        });
      }
    } catch (err) {
      results.push({
        clientId: candidate.clientId,
        clientName: candidate.clientName,
        filePath: candidate.filePath,
        scope: candidate.scope,
        servers: [],
        parseError: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return results;
}
