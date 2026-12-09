import { estimateToolTokens } from '../analyzer/tokens.js';
import type { McpServerConfig, McpToolSchema, ProbeResult } from '../types.js';

/**
 * Probes an HTTP / Streamable-HTTP / SSE MCP endpoint.
 * Attempts an MCP JSON-RPC `initialize` + `tools/list` POST (Streamable HTTP);
 * falls back cleanly to reporting endpoint reachability & HTTP status if the server requires OAuth or SSE-only handshake.
 */
export async function probeHttpServer(
  config: McpServerConfig,
  timeoutMs = 6000
): Promise<ProbeResult> {
  if (!config.url) {
    return {
      status: 'error',
      tools: [],
      resources: [],
      prompts: [],
      error: 'No URL configured for HTTP/SSE MCP server.',
    };
  }

  const startedAt = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref();

  try {
    const baseHeaders: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...config.headers,
    };

    const initResp = await fetch(config.url, {
      method: 'POST',
      headers: baseHeaders,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'mcp-lens', version: '1.0.0' },
        },
      }),
      signal: controller.signal,
    });

    const latencyMs = Date.now() - startedAt;
    const sessionId = initResp.headers.get('mcp-session-id');

    if (initResp.status === 401 || initResp.status === 403) {
      return {
        status: 'error',
        latencyMs,
        httpStatus: initResp.status,
        tools: [],
        resources: [],
        prompts: [],
        error: `Endpoint reachable (HTTP ${initResp.status}) — authentication required.`,
      };
    }

    if (!initResp.ok) {
      return {
        status: 'error',
        latencyMs,
        httpStatus: initResp.status,
        tools: [],
        resources: [],
        prompts: [],
        error: `Endpoint returned HTTP ${initResp.status} ${initResp.statusText}.`,
      };
    }

    const contentType = initResp.headers.get('content-type') ?? '';
    let initJson: Record<string, unknown> | null = null;
    if (contentType.includes('application/json')) {
      initJson = (await initResp.json()) as Record<string, unknown>;
    } else if (contentType.includes('text/event-stream')) {
      const text = await initResp.text();
      const dataLine = text.split(/\r?\n/).find((l) => l.startsWith('data:'));
      if (dataLine) {
        try {
          initJson = JSON.parse(dataLine.slice(5).trim()) as Record<string, unknown>;
        } catch {
          // ignore
        }
      }
    }

    const resultObj = (initJson?.['result'] as Record<string, unknown> | undefined) ?? {};
    const protocolVersion =
      typeof resultObj['protocolVersion'] === 'string' ? resultObj['protocolVersion'] : undefined;
    const serverInfoRaw = resultObj['serverInfo'] as Record<string, unknown> | undefined;
    const serverInfo = serverInfoRaw
      ? {
          name: typeof serverInfoRaw['name'] === 'string' ? serverInfoRaw['name'] : undefined,
          version: typeof serverInfoRaw['version'] === 'string' ? serverInfoRaw['version'] : undefined,
        }
      : undefined;

    // Attempt tools/list
    const tools: McpToolSchema[] = [];
    const reqHeaders = sessionId ? { ...baseHeaders, 'mcp-session-id': sessionId } : baseHeaders;
    try {
      const toolsResp = await fetch(config.url, {
        method: 'POST',
        headers: reqHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/list',
          params: {},
        }),
        signal: controller.signal,
      });
      if (toolsResp.ok) {
        const ct = toolsResp.headers.get('content-type') ?? '';
        let payload: Record<string, unknown> | null = null;
        if (ct.includes('application/json')) {
          payload = (await toolsResp.json()) as Record<string, unknown>;
        } else if (ct.includes('text/event-stream')) {
          const text = await toolsResp.text();
          const dataLine = text.split(/\r?\n/).find((l) => l.startsWith('data:'));
          if (dataLine) {
            payload = JSON.parse(dataLine.slice(5).trim()) as Record<string, unknown>;
          }
        }
        const toolsRes = payload?.['result'] as Record<string, unknown> | undefined;
        if (Array.isArray(toolsRes?.['tools'])) {
          for (const rawTool of toolsRes['tools'] as Array<Record<string, unknown>>) {
            const name = typeof rawTool['name'] === 'string' ? rawTool['name'] : 'unnamed_tool';
            const description = typeof rawTool['description'] === 'string' ? rawTool['description'] : undefined;
            const inputSchema =
              rawTool['inputSchema'] && typeof rawTool['inputSchema'] === 'object'
                ? (rawTool['inputSchema'] as Record<string, unknown>)
                : undefined;
            const annotations =
              rawTool['annotations'] && typeof rawTool['annotations'] === 'object'
                ? (rawTool['annotations'] as Record<string, unknown>)
                : undefined;
            const { tokenCount, charCount } = estimateToolTokens({ name, description, inputSchema });
            tools.push({ name, description, inputSchema, annotations, tokenCount, charCount });
          }
        }
      }
    } catch {
      // reachable even if tools/list failed
    }

    return {
      status: 'ok',
      latencyMs: Date.now() - startedAt,
      httpStatus: initResp.status,
      protocolVersion,
      serverInfo,
      tools,
      resources: [],
      prompts: [],
    };
  } catch (err) {
    const isAbort = err instanceof Error && err.name === 'AbortError';
    return {
      status: isAbort ? 'timeout' : 'error',
      latencyMs: Date.now() - startedAt,
      tools: [],
      resources: [],
      prompts: [],
      error: isAbort
        ? `HTTP probe timed out after ${timeoutMs}ms.`
        : err instanceof Error
          ? err.message
          : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}
