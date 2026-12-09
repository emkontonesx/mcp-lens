import type { McpServerConfig, ProbeResult } from '../types.js';
import { probeHttpServer } from './http.js';
import { probeStdioServer } from './stdio.js';

export async function probeServer(
  config: McpServerConfig,
  timeoutMs = 6000
): Promise<ProbeResult> {
  if (config.disabled) {
    return {
      status: 'skipped',
      tools: [],
      resources: [],
      prompts: [],
      error: 'Server is disabled in configuration.',
    };
  }

  if (config.transport === 'stdio') {
    return probeStdioServer(config, timeoutMs);
  }

  if (config.transport === 'http' || config.transport === 'sse') {
    return probeHttpServer(config, timeoutMs);
  }

  return {
    status: 'skipped',
    tools: [],
    resources: [],
    prompts: [],
    error: `Unsupported transport: ${config.transport}`,
  };
}

export async function probeServersConcurrently(
  configs: McpServerConfig[],
  options: { timeoutMs?: number; concurrency?: number } = {}
): Promise<Map<string, ProbeResult>> {
  const timeoutMs = options.timeoutMs ?? 6000;
  const concurrency = Math.max(1, options.concurrency ?? 4);
  const results = new Map<string, ProbeResult>();

  let index = 0;
  const worker = async () => {
    while (index < configs.length) {
      const current = configs[index++]!;
      const res = await probeServer(current, timeoutMs);
      results.set(current.id, res);
    }
  };

  const workers = Array.from({ length: Math.min(concurrency, configs.length) }, () => worker());
  await Promise.all(workers);
  return results;
}
