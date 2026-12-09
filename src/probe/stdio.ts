import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { estimateToolTokens } from '../analyzer/tokens.js';
import type {
  McpPromptSchema,
  McpResourceSchema,
  McpServerConfig,
  McpToolSchema,
  ProbeResult,
} from '../types.js';

interface JsonRpcResponse {
  jsonrpc?: string;
  id?: number | string | null;
  result?: Record<string, unknown>;
  error?: { code?: number; message?: string };
}

const WINDOWS_CMD_SHIMS = new Set(['npx', 'npm', 'pnpm', 'pnpx', 'yarn', 'bunx', 'dlx']);

function resolveSpawnInvocation(command: string, args: string[]): { cmd: string; args: string[] } {
  if (process.platform !== 'win32') {
    return { cmd: command, args };
  }
  const lower = command.toLowerCase();
  const base = lower.replace(/^.*[\\/]/, '');
  const isCmdFile = lower.endsWith('.cmd') || lower.endsWith('.bat');
  const isKnownShim = !lower.includes('\\') && !lower.includes('/') && WINDOWS_CMD_SHIMS.has(base);

  if (isCmdFile || isKnownShim) {
    // Invoke cmd.exe directly with shell: false to avoid Node DEP0190 warnings on Windows
    const comspec = process.env['ComSpec'] || 'cmd.exe';
    return { cmd: comspec, args: ['/d', '/s', '/c', command, ...args] };
  }
  return { cmd: command, args };
}

function killChildSafely(child: ChildProcessWithoutNullStreams): void {
  try {
    child.stdin.end();
  } catch {
    // ignore
  }
  try {
    if (!child.killed) {
      child.kill('SIGTERM');
    }
  } catch {
    // ignore
  }
  const forceTimer = setTimeout(() => {
    try {
      if (!child.killed) child.kill('SIGKILL');
    } catch {
      // ignore
    }
  }, 500);
  forceTimer.unref();
}

export async function probeStdioServer(
  config: McpServerConfig,
  timeoutMs = 6000
): Promise<ProbeResult> {
  if (!config.command) {
    return {
      status: 'error',
      tools: [],
      resources: [],
      prompts: [],
      error: 'No command specified for stdio server.',
    };
  }

  const startedAt = Date.now();

  return new Promise<ProbeResult>((resolve) => {
    let settled = false;
    let nextId = 1;
    let stderrBuf = '';
    let stdoutBuf = '';
    const pending = new Map<
      number,
      {
        resolve: (value: JsonRpcResponse) => void;
        reject: (err: Error) => void;
      }
    >();

    let child: ChildProcessWithoutNullStreams;
    try {
      const invocation = resolveSpawnInvocation(config.command!, config.args);
      child = spawn(invocation.cmd, invocation.args, {
        env: { ...process.env, ...config.env },
        stdio: ['pipe', 'pipe', 'pipe'],
        shell: false,
        windowsHide: true,
      });
    } catch (err) {
      resolve({
        status: 'error',
        latencyMs: Date.now() - startedAt,
        tools: [],
        resources: [],
        prompts: [],
        error: err instanceof Error ? err.message : String(err),
      });
      return;
    }

    const finish = (result: ProbeResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(globalTimer);
      for (const [, handler] of pending) {
        handler.reject(new Error('Probe terminated'));
      }
      pending.clear();
      killChildSafely(child);
      resolve(result);
    };

    const globalTimer = setTimeout(() => {
      finish({
        status: 'timeout',
        latencyMs: Date.now() - startedAt,
        tools: [],
        resources: [],
        prompts: [],
        error: `Timed out after ${timeoutMs}ms waiting for MCP handshake.${stderrBuf ? ` stderr: ${stderrBuf.trim().slice(0, 160)}` : ''}`,
      });
    }, timeoutMs);
    globalTimer.unref();

    const handleParsedMessage = (msg: JsonRpcResponse) => {
      if (typeof msg.id === 'number' && pending.has(msg.id)) {
        const waiter = pending.get(msg.id)!;
        pending.delete(msg.id);
        waiter.resolve(msg);
      }
    };

    const drainStdoutBuffer = () => {
      // Support both LSP Content-Length framing and newline-delimited JSON-RPC
      while (stdoutBuf.length > 0) {
        const trimmedStart = stdoutBuf.trimStart();
        if (trimmedStart.startsWith('Content-Length:')) {
          const headerEnd = stdoutBuf.indexOf('\r\n\r\n');
          if (headerEnd === -1) return;
          const headerPart = stdoutBuf.slice(0, headerEnd);
          const match = /Content-Length:\s*(\d+)/i.exec(headerPart);
          if (!match) {
            stdoutBuf = stdoutBuf.slice(headerEnd + 4);
            continue;
          }
          const bodyLen = Number(match[1]);
          const bodyStart = headerEnd + 4;
          if (Buffer.byteLength(stdoutBuf.slice(bodyStart), 'utf8') < bodyLen) return;
          const body = stdoutBuf.slice(bodyStart, bodyStart + bodyLen);
          stdoutBuf = stdoutBuf.slice(bodyStart + bodyLen);
          try {
            handleParsedMessage(JSON.parse(body) as JsonRpcResponse);
          } catch {
            // ignore malformed frame
          }
          continue;
        }

        const nlIdx = stdoutBuf.indexOf('\n');
        if (nlIdx === -1) return;
        const line = stdoutBuf.slice(0, nlIdx).trim();
        stdoutBuf = stdoutBuf.slice(nlIdx + 1);
        if (!line || !line.startsWith('{')) continue;
        try {
          handleParsedMessage(JSON.parse(line) as JsonRpcResponse);
        } catch {
          // ignore non-JSON log lines printed to stdout
        }
      }
    };

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      stdoutBuf += chunk;
      drainStdoutBuffer();
    });

    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (chunk: string) => {
      if (stderrBuf.length < 1024) {
        stderrBuf += chunk;
      }
    });

    child.on('error', (err) => {
      finish({
        status: 'error',
        latencyMs: Date.now() - startedAt,
        tools: [],
        resources: [],
        prompts: [],
        error: `Failed to spawn "${config.command}": ${err.message}`,
      });
    });

    child.on('exit', (code, signal) => {
      if (!settled) {
        finish({
          status: 'error',
          latencyMs: Date.now() - startedAt,
          tools: [],
          resources: [],
          prompts: [],
          error: `Server exited early (code=${code ?? 'null'}, signal=${signal ?? 'none'})${stderrBuf ? `: ${stderrBuf.trim().slice(0, 160)}` : ''}`,
        });
      }
    });

    const sendRequest = (method: string, params: Record<string, unknown> = {}): Promise<JsonRpcResponse> => {
      const id = nextId++;
      const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n';
      return new Promise<JsonRpcResponse>((res, rej) => {
        pending.set(id, { resolve: res, reject: rej });
        try {
          child.stdin.write(payload);
        } catch (err) {
          pending.delete(id);
          rej(err instanceof Error ? err : new Error(String(err)));
        }
      });
    };

    const sendNotification = (method: string, params: Record<string, unknown> = {}) => {
      const payload = JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n';
      try {
        child.stdin.write(payload);
      } catch {
        // ignore
      }
    };

    void (async () => {
      try {
        const initRes = await sendRequest('initialize', {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'mcp-lens', version: '1.0.0' },
        });

        if (initRes.error) {
          finish({
            status: 'error',
            latencyMs: Date.now() - startedAt,
            tools: [],
            resources: [],
            prompts: [],
            error: `Initialize rejected: ${initRes.error.message ?? 'unknown error'}`,
          });
          return;
        }

        const initResult = initRes.result ?? {};
        const protocolVersion =
          typeof initResult['protocolVersion'] === 'string'
            ? initResult['protocolVersion']
            : undefined;
        const serverInfoRaw = initResult['serverInfo'] as Record<string, unknown> | undefined;
        const serverInfo = serverInfoRaw
          ? {
              name: typeof serverInfoRaw['name'] === 'string' ? serverInfoRaw['name'] : undefined,
              version: typeof serverInfoRaw['version'] === 'string' ? serverInfoRaw['version'] : undefined,
            }
          : undefined;

        sendNotification('notifications/initialized', {});

        // Fetch tools (handling optional pagination up to 10 pages)
        const tools: McpToolSchema[] = [];
        let cursor: string | undefined;
        for (let page = 0; page < 10; page++) {
          const toolsRes = await sendRequest('tools/list', cursor ? { cursor } : {});
          if (toolsRes.error) break;
          const rawTools = Array.isArray(toolsRes.result?.['tools'])
            ? (toolsRes.result?.['tools'] as Array<Record<string, unknown>>)
            : [];

          for (const rawTool of rawTools) {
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
            tools.push({
              name,
              description,
              inputSchema,
              annotations,
              tokenCount,
              charCount,
            });
          }

          const nextCursor = toolsRes.result?.['nextCursor'];
          if (typeof nextCursor === 'string' && nextCursor.length > 0) {
            cursor = nextCursor;
          } else {
            break;
          }
        }

        // Best-effort resources/list and prompts/list
        const resources: McpResourceSchema[] = [];
        try {
          const resResp = await sendRequest('resources/list', {});
          if (!resResp.error && Array.isArray(resResp.result?.['resources'])) {
            for (const r of resResp.result['resources'] as Array<Record<string, unknown>>) {
              if (typeof r['uri'] === 'string') {
                resources.push({
                  uri: r['uri'],
                  name: typeof r['name'] === 'string' ? r['name'] : r['uri'],
                  description: typeof r['description'] === 'string' ? r['description'] : undefined,
                  mimeType: typeof r['mimeType'] === 'string' ? r['mimeType'] : undefined,
                });
              }
            }
          }
        } catch {
          // optional capability
        }

        const prompts: McpPromptSchema[] = [];
        try {
          const promptResp = await sendRequest('prompts/list', {});
          if (!promptResp.error && Array.isArray(promptResp.result?.['prompts'])) {
            for (const p of promptResp.result['prompts'] as Array<Record<string, unknown>>) {
              if (typeof p['name'] === 'string') {
                prompts.push({
                  name: p['name'],
                  description: typeof p['description'] === 'string' ? p['description'] : undefined,
                });
              }
            }
          }
        } catch {
          // optional capability
        }

        finish({
          status: 'ok',
          latencyMs: Date.now() - startedAt,
          protocolVersion,
          serverInfo,
          tools,
          resources,
          prompts,
        });
      } catch (err) {
        finish({
          status: 'error',
          latencyMs: Date.now() - startedAt,
          tools: [],
          resources: [],
          prompts: [],
          error: err instanceof Error ? err.message : String(err),
        });
      }
    })();
  });
}
