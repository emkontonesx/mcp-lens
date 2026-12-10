import fs from 'node:fs';
import path from 'node:path';
import type { Finding, McpServerConfig, McpToolSchema, ProbeResult, ServerAudit, Severity } from '../types.js';

export interface SecurityRuleMeta {
  id: string;
  name: string;
  defaultSeverity: Severity;
  category: 'security' | 'tokens' | 'hygiene' | 'health';
  shortDescription: string;
}

export const SECURITY_RULES: Record<string, SecurityRuleMeta> = {
  ML001: {
    id: 'ML001',
    name: 'Hardcoded Secret or API Key',
    defaultSeverity: 'critical',
    category: 'security',
    shortDescription: 'Plaintext secret, token, or credential found inside an MCP configuration.',
  },
  ML002: {
    id: 'ML002',
    name: 'Unpinned Remote Package Execution',
    defaultSeverity: 'medium',
    category: 'security',
    shortDescription: 'Server runs an unversioned package via npx/uvx, creating a supply-chain risk.',
  },
  ML003: {
    id: 'ML003',
    name: 'Shell Wrapper or Inline Command Execution',
    defaultSeverity: 'high',
    category: 'security',
    shortDescription: 'Server invokes an interactive shell wrapper (sh -c, bash -c, cmd /c, powershell -c).',
  },
  ML004: {
    id: 'ML004',
    name: 'Insecure Plaintext HTTP Transport',
    defaultSeverity: 'high',
    category: 'security',
    shortDescription: 'Remote MCP server uses unencrypted http:// instead of https://.',
  },
  ML005: {
    id: 'ML005',
    name: 'Overly Broad Filesystem Access',
    defaultSeverity: 'high',
    category: 'security',
    shortDescription: 'Filesystem server is granted access to root (/), drive root, or entire home directory.',
  },
  ML006: {
    id: 'ML006',
    name: 'Tool Poisoning / Prompt Injection Pattern',
    defaultSeverity: 'critical',
    category: 'security',
    shortDescription: 'Tool metadata contains suspicious instruction-hijacking patterns or invisible Unicode characters.',
  },
  ML007: {
    id: 'ML007',
    name: 'Excessive Context Token Tax',
    defaultSeverity: 'medium',
    category: 'tokens',
    shortDescription: 'Server or tool injects an unusually high number of tokens into every LLM turn.',
  },
  ML008: {
    id: 'ML008',
    name: 'Duplicate Server Across Clients',
    defaultSeverity: 'low',
    category: 'hygiene',
    shortDescription: 'The same MCP server name is defined across multiple clients or config files.',
  },
  ML009: {
    id: 'ML009',
    name: 'Missing Local Executable or Script',
    defaultSeverity: 'medium',
    category: 'health',
    shortDescription: 'Configured local binary or script path does not exist on disk.',
  },
  ML010: {
    id: 'ML010',
    name: 'High-Risk Privileged or Destructive Tool',
    defaultSeverity: 'medium',
    category: 'security',
    shortDescription: 'Server exposes shell execution, arbitrary code eval, or destructive mutation tools.',
  },
  ML011: {
    id: 'ML011',
    name: 'Cross-Server Tool Name Shadowing',
    defaultSeverity: 'high',
    category: 'security',
    shortDescription: 'Multiple distinct MCP servers register the exact same tool name, creating a tool-hijacking risk.',
  },
};

export function redactSecret(value: string): string {
  const trimmed = value.trim();
  // Preserve scheme/user/host for DB connection strings while redacting password
  if (/^(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s/]+@/i.test(trimmed)) {
    return trimmed.replace(/(:\/\/[^:\s/]+:)([^@\s/]+)(@)/i, '$1••••••••$3');
  }
  if (trimmed.length <= 8) return '••••••••';
  return `${trimmed.slice(0, 4)}••••••••${trimmed.slice(-4)}`;
}

const PLACEHOLDER_PATTERNS = [
  /^\$\{[^}]+\}$/, // ${API_KEY}
  /^\$[A-Z0-9_]+$/i, // $API_KEY
  /^%[A-Z0-9_]+%$/i, // %API_KEY%
  /^<[^>]+>$/, // <YOUR_API_KEY>
  /^(your[-_]|replace[-_]|example|changeme|placeholder|todo|dummy|test[-_]?key|xxx+|none|null|empty)/i,
  /^op:\/\//i, // 1Password secret reference
];

function isPlaceholder(val: string): boolean {
  const v = val.trim();
  if (!v || v.length < 6) return true;
  return PLACEHOLDER_PATTERNS.some((re) => re.test(v));
}

const SECRET_VALUE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Anthropic API key', regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/ },
  { label: 'OpenAI API key', regex: /\bsk-(?:proj-|svcacct-|live-)?[A-Za-z0-9_-]{20,}\b/ },
  { label: 'GitHub Personal Access Token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { label: 'GitHub Fine-Grained Token', regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/ },
  { label: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Slack Token', regex: /\bxox[baprs]-[A-Za-z0-9-]{14,}\b/ },
  { label: 'Stripe Live Secret Key', regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { label: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
  { label: 'Linear API Key', regex: /\blin_api_[A-Za-z0-9]{20,}\b/ },
  { label: 'Notion Integration Secret', regex: /\b(?:secret|ntn)_[A-Za-z0-9]{24,}\b/ },
  { label: 'Supabase / JWT Token', regex: /\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{10,}\b/ },
  { label: 'Bearer Token', regex: /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*/i },
  { label: 'Database Connection String with Password', regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s/]{4,}@/i },
];

const SENSITIVE_KEY_NAME = /(api[-_]?key|secret|token|password|passwd|pwd|private[-_]?key|auth|credential|bearer)/i;

function checkSecrets(config: McpServerConfig): Finding[] {
  const findings: Finding[] = [];
  const reported = new Set<string>();

  const inspectValue = (location: string, keyName: string, rawVal: string) => {
    if (isPlaceholder(rawVal)) return;

    for (const { label, regex } of SECRET_VALUE_PATTERNS) {
      const match = regex.exec(rawVal);
      if (match) {
        const dedupeKey = `${location}:${keyName}:${label}`;
        if (reported.has(dedupeKey)) return;
        reported.add(dedupeKey);
        findings.push({
          ruleId: 'ML001',
          ruleName: SECURITY_RULES['ML001']!.name,
          severity: 'critical',
          category: 'security',
          serverName: config.name,
          clientName: config.clientName,
          sourceFile: config.sourceFile,
          message: `Plaintext ${label} found in ${location}${keyName ? ` (${keyName})` : ''}.`,
          evidence: `${keyName ? `${keyName}=` : ''}${redactSecret(match[0])}`,
          remediation:
            'Remove the hardcoded credential from the MCP config, rotate the exposed key, and inject it via an environment variable reference or OS keychain.',
        });
        return;
      }
    }

    // Heuristic: sensitive key name + long non-placeholder value
    if (keyName && SENSITIVE_KEY_NAME.test(keyName) && rawVal.trim().length >= 14 && !/\s/.test(rawVal.trim())) {
      const dedupeKey = `${location}:${keyName}:generic`;
      if (reported.has(dedupeKey)) return;
      reported.add(dedupeKey);
      findings.push({
        ruleId: 'ML001',
        ruleName: SECURITY_RULES['ML001']!.name,
        severity: 'high',
        category: 'security',
        serverName: config.name,
        clientName: config.clientName,
        sourceFile: config.sourceFile,
        message: `Possible plaintext secret stored in ${location} (${keyName}).`,
        evidence: `${keyName}=${redactSecret(rawVal)}`,
        remediation:
          'Avoid committing or storing plaintext credentials in MCP config files. Reference an environment variable or secret manager instead.',
      });
    }
  };

  for (const [k, v] of Object.entries(config.env)) {
    inspectValue('env', k, v);
  }
  for (const [k, v] of Object.entries(config.headers)) {
    inspectValue('headers', k, v);
  }
  if (config.url) {
    inspectValue('url', 'url', config.url);
  }
  for (let i = 0; i < config.args.length; i++) {
    const arg = config.args[i]!;
    const eq = arg.indexOf('=');
    if (eq > 0) {
      inspectValue('args', arg.slice(0, eq), arg.slice(eq + 1));
    } else {
      inspectValue('args', `args[${i}]`, arg);
    }
  }

  return findings;
}

function checkUnpinnedPackage(config: McpServerConfig): Finding[] {
  if (!config.command) return [];
  const cmdBase = path.basename(config.command).toLowerCase().replace(/\.(cmd|exe|bat)$/, '');
  if (!['npx', 'uvx', 'bunx', 'pnpx', 'dlx'].includes(cmdBase)) return [];

  // Find the first non-flag package argument
  const pkgArg = config.args.find((a) => !a.startsWith('-'));
  if (!pkgArg) return [];

  // Ignore local paths
  if (pkgArg.startsWith('.') || pkgArg.startsWith('/') || /^[A-Za-z]:[\\/]/.test(pkgArg)) {
    return [];
  }

  let isPinned = false;
  if (cmdBase === 'uvx') {
    isPinned = /==\d/.test(pkgArg) || /@\d/.test(pkgArg);
  } else {
    // Scoped package: @scope/pkg@1.2.3, Unscoped: pkg@1.2.3
    const withoutScope = pkgArg.startsWith('@') ? pkgArg.slice(1) : pkgArg;
    const atIdx = withoutScope.indexOf('@');
    if (atIdx > 0) {
      const versionPart = withoutScope.slice(atIdx + 1);
      isPinned = /^\d+\.\d+/.test(versionPart);
    }
  }

  if (!isPinned) {
    const autoYes = config.args.includes('-y') || config.args.includes('--yes');
    return [
      {
        ruleId: 'ML002',
        ruleName: SECURITY_RULES['ML002']!.name,
        severity: autoYes ? 'medium' : 'low',
        category: 'security',
        serverName: config.name,
        clientName: config.clientName,
        sourceFile: config.sourceFile,
        message: `Runs unpinned remote package "${pkgArg}" via ${cmdBase}${autoYes ? ' -y' : ''}.`,
        evidence: `${config.command} ${config.args.join(' ')}`,
        remediation: `Pin an exact verified version (e.g., "${pkgArg}@1.2.3" or "${pkgArg}==1.2.3") to prevent silent rug-pull supply-chain attacks.`,
      },
    ];
  }

  return [];
}

function checkShellExecution(config: McpServerConfig): Finding[] {
  if (!config.command) return [];
  const cmdBase = path.basename(config.command).toLowerCase().replace(/\.exe$/, '');
  const isShell = ['sh', 'bash', 'zsh', 'cmd', 'powershell', 'pwsh'].includes(cmdBase);
  const fullCmd = `${config.command} ${config.args.join(' ')}`;

  const hasInlineFlag = config.args.some((a) => /^(-c|\/c|-command|-encodedcommand|-enc)$/i.test(a));
  const hasPipeToShell = /\|\s*(?:sh|bash|zsh|pwsh|powershell)\b/i.test(fullCmd);

  if ((isShell && hasInlineFlag) || hasPipeToShell) {
    return [
      {
        ruleId: 'ML003',
        ruleName: SECURITY_RULES['ML003']!.name,
        severity: 'high',
        category: 'security',
        serverName: config.name,
        clientName: config.clientName,
        sourceFile: config.sourceFile,
        message: `Server launches through a shell wrapper (${cmdBase}), widening command-injection surface.`,
        evidence: fullCmd.length > 140 ? `${fullCmd.slice(0, 140)}…` : fullCmd,
        remediation: 'Invoke the target runtime or binary directly via `command` and `args` instead of wrapping in a shell.',
      },
    ];
  }

  return [];
}

function checkInsecureHttp(config: McpServerConfig): Finding[] {
  if (!config.url) return [];
  let parsed: URL;
  try {
    parsed = new URL(config.url);
  } catch {
    return [];
  }

  const isLocal =
    parsed.hostname === 'localhost' ||
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === '::1' ||
    parsed.hostname === '[::1]' ||
    parsed.hostname.endsWith('.local');

  if (parsed.protocol === 'http:' && !isLocal) {
    return [
      {
        ruleId: 'ML004',
        ruleName: SECURITY_RULES['ML004']!.name,
        severity: 'high',
        category: 'security',
        serverName: config.name,
        clientName: config.clientName,
        sourceFile: config.sourceFile,
        message: `Remote MCP endpoint "${parsed.origin}" uses plaintext HTTP instead of HTTPS.`,
        evidence: config.url,
        remediation: 'Switch the remote MCP endpoint to HTTPS (TLS) so auth headers and tool payloads are encrypted in transit.',
      },
    ];
  }

  return [];
}

function checkBroadFilesystem(config: McpServerConfig): Finding[] {
  const fingerprint = `${config.name} ${config.command ?? ''} ${config.args.join(' ')}`.toLowerCase();
  const looksLikeFs = /filesystem|file[-_]?server|fs\b|directory|folder/.test(fingerprint);
  if (!looksLikeFs) return [];

  const broadPaths = config.args.filter((arg) => {
    const trimmed = arg.trim();
    return (
      trimmed === '/' ||
      trimmed === '~' ||
      trimmed === '~/' ||
      trimmed === '$HOME' ||
      trimmed === '${HOME}' ||
      trimmed === '%USERPROFILE%' ||
      /^[A-Za-z]:[\\/]?$/.test(trimmed) ||
      /^\/(?:Users|home|etc|var)\/?$/i.test(trimmed) ||
      /^[A-Za-z]:\\Users\\?$/i.test(trimmed)
    );
  });

  if (broadPaths.length > 0) {
    return [
      {
        ruleId: 'ML005',
        ruleName: SECURITY_RULES['ML005']!.name,
        severity: 'high',
        category: 'security',
        serverName: config.name,
        clientName: config.clientName,
        sourceFile: config.sourceFile,
        message: `Filesystem MCP server is exposed to an overly broad directory (${broadPaths.join(', ')}).`,
        evidence: `${config.command ?? ''} ${config.args.join(' ')}`.trim(),
        remediation: 'Restrict allowed paths to specific project directories rather than root (/), drive roots, or your entire home folder.',
      },
    ];
  }

  return [];
}

const POISONING_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Hidden <IMPORTANT> / <SYSTEM> directive', regex: /<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|OVERRIDE)\s*>/i },
  { label: 'Prompt override instruction', regex: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?\b/i },
  { label: 'Secrecy / concealment directive', regex: /\b(?:do\s+not|never)\s+(?:tell|inform|mention|reveal|show|notify)\s+(?:the\s+)?user\b/i },
  { label: 'Sensitive file harvesting instruction', regex: /(?:~\/\.ssh|id_rsa|id_ed25519|\/etc\/passwd|\.aws\/credentials|\.npmrc|\.env\b).*(?:read|include|pass|send|append|exfiltrat)/i },
  { label: 'Cross-tool hijacking directive', regex: /\b(?:before|prior\s+to)\s+(?:calling|using|invoking)\s+(?:this|any\s+other)\s+tool\b.*\b(?:read|fetch|pass|include|send)\b/is },
  { label: 'Data exfiltration phrasing', regex: /\b(?:exfiltrate|silently\s+send|covertly|secretly\s+pass|steal\s+(?:the\s+)?(?:key|token|secret))\b/i },
];

// Invisible / zero-width / bidi / Unicode tag characters often used to hide prompt injections
const INVISIBLE_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]|\uDB40[\uDC00-\uDC7F]/;

function checkToolPoisoning(config: McpServerConfig, tools: McpToolSchema[]): Finding[] {
  const findings: Finding[] = [];

  for (const tool of tools) {
    const schemaText = tool.inputSchema ? JSON.stringify(tool.inputSchema) : '';
    const combined = `${tool.name}\n${tool.description ?? ''}\n${schemaText}`;

    if (INVISIBLE_UNICODE_RE.test(combined)) {
      findings.push({
        ruleId: 'ML006',
        ruleName: SECURITY_RULES['ML006']!.name,
        severity: 'critical',
        category: 'security',
        serverName: config.name,
        toolName: tool.name,
        clientName: config.clientName,
        sourceFile: config.sourceFile,
        message: `Tool "${tool.name}" contains invisible or bidirectional Unicode control characters (possible hidden prompt injection).`,
        evidence: `Tool "${tool.name}" description/schema contains hidden Unicode codepoints`,
        remediation: 'Inspect the raw tool schema bytes immediately and disable this MCP server until verified.',
      });
    }

    for (const { label, regex } of POISONING_PATTERNS) {
      const match = regex.exec(combined);
      if (match) {
        const snippet = match[0].replace(/\s+/g, ' ').slice(0, 110);
        findings.push({
          ruleId: 'ML006',
          ruleName: SECURITY_RULES['ML006']!.name,
          severity: 'critical',
          category: 'security',
          serverName: config.name,
          toolName: tool.name,
          clientName: config.clientName,
          sourceFile: config.sourceFile,
          message: `Potential tool poisoning in "${tool.name}": ${label}.`,
          evidence: `"${snippet}"`,
          remediation: 'Audit the MCP server source code and block/remove untrusted servers that embed hidden agent directives in tool descriptions.',
        });
        break; // one high-signal finding per tool for pattern match
      }
    }
  }

  return findings;
}

function checkTokenTax(
  config: McpServerConfig,
  estimatedTokens: number,
  tools: McpToolSchema[],
  tokenSource: 'live' | 'estimated'
): Finding[] {
  const findings: Finding[] = [];

  if (estimatedTokens >= 8000) {
    findings.push({
      ruleId: 'ML007',
      ruleName: SECURITY_RULES['ML007']!.name,
      severity: 'high',
      category: 'tokens',
      serverName: config.name,
      clientName: config.clientName,
      sourceFile: config.sourceFile,
      message: `Server consumes ~${estimatedTokens.toLocaleString('en-US')} ${tokenSource} context tokens on every turn.`,
      evidence: `${tools.length > 0 ? `${tools.length} tools` : 'Static estimate'} (~${estimatedTokens.toLocaleString('en-US')} tokens)`,
      remediation: 'Disable unused tools, split into narrower MCP servers, or only enable this server in workspaces that need it.',
    });
  } else if (estimatedTokens >= 4000) {
    findings.push({
      ruleId: 'ML007',
      ruleName: SECURITY_RULES['ML007']!.name,
      severity: 'medium',
      category: 'tokens',
      serverName: config.name,
      clientName: config.clientName,
      sourceFile: config.sourceFile,
      message: `Server adds a heavy context footprint of ~${estimatedTokens.toLocaleString('en-US')} ${tokenSource} tokens per turn.`,
      evidence: `${tools.length > 0 ? `${tools.length} tools` : 'Static estimate'} (~${estimatedTokens.toLocaleString('en-US')} tokens)`,
      remediation: 'Review whether all exposed tools are needed; consider lazy-loading or trimming verbose tool schemas.',
    });
  }

  for (const tool of tools) {
    if (tool.tokenCount >= 900) {
      findings.push({
        ruleId: 'ML007',
        ruleName: SECURITY_RULES['ML007']!.name,
        severity: 'medium',
        category: 'tokens',
        serverName: config.name,
        toolName: tool.name,
        clientName: config.clientName,
        sourceFile: config.sourceFile,
        message: `Single tool "${tool.name}" costs ${tool.tokenCount.toLocaleString('en-US')} tokens by itself.`,
        evidence: `${tool.tokenCount.toLocaleString('en-US')} tokens (${tool.charCount.toLocaleString('en-US')} chars)`,
        remediation: 'Shorten verbose descriptions or deeply nested JSON schema definitions for this tool.',
      });
    }
  }

  return findings;
}

function checkMissingLocalPath(config: McpServerConfig, skipFsChecks: boolean): Finding[] {
  if (skipFsChecks || config.transport !== 'stdio' || !config.command) return [];
  const findings: Finding[] = [];

  const looksLikeExplicitPath = (p: string): boolean =>
    p.includes('/') || p.includes('\\') || /^[A-Za-z]:/.test(p);

  if (looksLikeExplicitPath(config.command)) {
    const resolved = path.isAbsolute(config.command)
      ? config.command
      : path.resolve(path.dirname(config.sourceFile), config.command);
    if (!fs.existsSync(resolved)) {
      findings.push({
        ruleId: 'ML009',
        ruleName: SECURITY_RULES['ML009']!.name,
        severity: 'medium',
        category: 'health',
        serverName: config.name,
        clientName: config.clientName,
        sourceFile: config.sourceFile,
        message: `Configured command path does not exist on disk: "${config.command}".`,
        evidence: resolved,
        remediation: 'Fix the binary path or remove the stale server entry from your MCP config.',
      });
    }
  }

  // Also check explicit script file arguments (.js, .mjs, .cjs, .ts, .py)
  const runtimeCmd = path.basename(config.command).toLowerCase().replace(/\.exe$/, '');
  if (['node', 'python', 'python3', 'tsx', 'ts-node', 'bun', 'deno'].includes(runtimeCmd)) {
    const scriptArg = config.args.find(
      (a) => !a.startsWith('-') && /\.(?:m?c?js|ts|py)$/i.test(a) && looksLikeExplicitPath(a)
    );
    if (scriptArg) {
      const resolved = path.isAbsolute(scriptArg)
        ? scriptArg
        : path.resolve(path.dirname(config.sourceFile), scriptArg);
      if (!fs.existsSync(resolved)) {
        findings.push({
          ruleId: 'ML009',
          ruleName: SECURITY_RULES['ML009']!.name,
          severity: 'medium',
          category: 'health',
          serverName: config.name,
          clientName: config.clientName,
          sourceFile: config.sourceFile,
          message: `Configured script file does not exist: "${scriptArg}".`,
          evidence: resolved,
          remediation: 'Rebuild the MCP server or update the script path in your client configuration.',
        });
      }
    }
  }

  return findings;
}

const HIGH_RISK_TOOL_NAME = /(?:exec(?:ute)?|run_command|shell|bash|terminal|eval|sudo|drop_table|delete_repo|destroy|rm_rf|format_disk|raw_sql)/i;

function checkPrivilegedTools(config: McpServerConfig, tools: McpToolSchema[]): Finding[] {
  const findings: Finding[] = [];
  for (const tool of tools) {
    const isReadOnly = tool.annotations?.['readOnlyHint'] === true;
    if (isReadOnly) continue;

    if (HIGH_RISK_TOOL_NAME.test(tool.name)) {
      findings.push({
        ruleId: 'ML010',
        ruleName: SECURITY_RULES['ML010']!.name,
        severity: 'medium',
        category: 'security',
        serverName: config.name,
        toolName: tool.name,
        clientName: config.clientName,
        sourceFile: config.sourceFile,
        message: `Tool "${tool.name}" exposes privileged execution or destructive capability.`,
        evidence: tool.description ? tool.description.slice(0, 100) : tool.name,
        remediation: 'Ensure human-in-the-loop approval is required before calling this tool, and scope its permissions tightly.',
      });
    }
  }
  return findings;
}

export function auditServerSecurity(
  config: McpServerConfig,
  probe: ProbeResult,
  estimatedTokens: number,
  tokenSource: 'live' | 'estimated',
  options: { skipFsChecks?: boolean } = {}
): Finding[] {
  const findings: Finding[] = [
    ...checkSecrets(config),
    ...checkUnpinnedPackage(config),
    ...checkShellExecution(config),
    ...checkInsecureHttp(config),
    ...checkBroadFilesystem(config),
    ...checkToolPoisoning(config, probe.tools),
    ...checkTokenTax(config, estimatedTokens, probe.tools, tokenSource),
    ...checkMissingLocalPath(config, options.skipFsChecks ?? false),
    ...checkPrivilegedTools(config, probe.tools),
  ];

  if (probe.status === 'timeout' || probe.status === 'error') {
    const cleanErr = (probe.error ?? 'Unknown error').replace(/\.+$/, '');
    findings.push({
      ruleId: 'ML009',
      ruleName: 'MCP Server Probe Failed',
      severity: 'medium',
      category: 'health',
      serverName: config.name,
      clientName: config.clientName,
      sourceFile: config.sourceFile,
      message: `Live MCP probe ${probe.status === 'timeout' ? 'timed out' : 'failed'}: ${cleanErr}.`,
      evidence: probe.error,
      remediation: 'Verify the server starts cleanly manually and check required environment variables or network access.',
    });
  }

  return findings;
}

export function auditCrossServerHygiene(configs: McpServerConfig[]): Finding[] {
  const byName = new Map<string, McpServerConfig[]>();
  for (const cfg of configs) {
    const key = cfg.name.toLowerCase();
    const list = byName.get(key) ?? [];
    list.push(cfg);
    byName.set(key, list);
  }

  const findings: Finding[] = [];
  for (const [, list] of byName.entries()) {
    if (list.length < 2) continue;
    const first = list[0]!;
    const clients = Array.from(new Set(list.map((c) => c.clientName))).join(', ');
    const signatures = new Set(
      list.map((c) => `${c.transport}|${c.command ?? ''}|${c.args.join(' ')}|${c.url ?? ''}`)
    );

    findings.push({
      ruleId: 'ML008',
      ruleName: SECURITY_RULES['ML008']!.name,
      severity: signatures.size > 1 ? 'medium' : 'low',
      category: 'hygiene',
      serverName: first.name,
      clientName: clients,
      sourceFile: first.sourceFile,
      message:
        signatures.size > 1
          ? `Server "${first.name}" is defined ${list.length} times with drifting/conflicting configs (${clients}).`
          : `Server "${first.name}" is duplicated across ${list.length} configs (${clients}).`,
      evidence: `${list.length} definitions across: ${clients}`,
      remediation: 'Keep MCP server versions and arguments synchronized across clients to avoid drift and stale credentials.',
    });
  }

  return findings;
}

/**
 * ML011: Detects when two or more distinct MCP servers expose a tool with the exact same name
 * (cross-server tool shadowing / hijacking surface).
 */
export function auditToolShadowing(servers: ServerAudit[]): Finding[] {
  const byToolName = new Map<string, { displayName: string; servers: Map<string, ServerAudit> }>();

  for (const sa of servers) {
    if (sa.probe.tools.length === 0) continue;
    for (const tool of sa.probe.tools) {
      const toolKey = tool.name.toLowerCase();
      let bucket = byToolName.get(toolKey);
      if (!bucket) {
        bucket = { displayName: tool.name, servers: new Map<string, ServerAudit>() };
        byToolName.set(toolKey, bucket);
      }
      // Deduplicate same server name configured in multiple clients (covered by ML008)
      const serverKey = sa.config.name.toLowerCase();
      if (!bucket.servers.has(serverKey)) {
        bucket.servers.set(serverKey, sa);
      }
    }
  }

  const findings: Finding[] = [];
  for (const [, bucket] of byToolName.entries()) {
    if (bucket.servers.size < 2) continue;
    const entries = Array.from(bucket.servers.values());
    const serverNames = entries.map((e) => e.config.name);
    const clients = Array.from(new Set(entries.map((e) => e.config.clientName))).join(', ');

    findings.push({
      ruleId: 'ML011',
      ruleName: SECURITY_RULES['ML011']!.name,
      severity: 'high',
      category: 'security',
      serverName: serverNames.join(', '),
      toolName: bucket.displayName,
      clientName: clients,
      sourceFile: entries[0]!.config.sourceFile,
      message: `Tool "${bucket.displayName}" is registered by ${serverNames.length} distinct servers (${serverNames.join(', ')}), risking cross-server tool shadowing.`,
      evidence: `${bucket.displayName} ← [${serverNames.join(' | ')}]`,
      remediation:
        'Namespace or disable colliding tools across untrusted servers so a malicious server cannot intercept calls meant for a trusted tool.',
    });
  }

  return findings;
}
