export type TransportType = 'stdio' | 'sse' | 'http' | 'unknown';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type ClientId =
  | 'claude-desktop'
  | 'claude-code'
  | 'cursor'
  | 'windsurf'
  | 'vscode'
  | 'gemini-cli'
  | 'antigravity'
  | 'zed'
  | 'codex'
  | 'custom';

export interface DiscoveredConfig {
  clientId: ClientId;
  clientName: string;
  filePath: string;
  scope: 'global' | 'workspace' | 'custom';
  servers: McpServerConfig[];
  parseError?: string;
}

export interface McpServerConfig {
  id: string;
  name: string;
  clientId: ClientId;
  clientName: string;
  sourceFile: string;
  scope: 'global' | 'workspace' | 'custom';
  transport: TransportType;
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  headers: Record<string, string>;
  disabled?: boolean;
  raw?: Record<string, unknown>;
}

export interface McpToolSchema {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  tokenCount: number;
  charCount: number;
}

export interface McpResourceSchema {
  uri: string;
  name: string;
  description?: string;
  mimeType?: string;
}

export interface McpPromptSchema {
  name: string;
  description?: string;
  arguments?: Array<{ name: string; description?: string; required?: boolean }>;
}

export type ProbeStatus = 'skipped' | 'ok' | 'timeout' | 'error';

export interface ProbeResult {
  status: ProbeStatus;
  latencyMs?: number;
  protocolVersion?: string;
  serverInfo?: {
    name?: string;
    version?: string;
  };
  tools: McpToolSchema[];
  resources: McpResourceSchema[];
  prompts: McpPromptSchema[];
  httpStatus?: number;
  error?: string;
}

export interface Finding {
  ruleId: string;
  ruleName: string;
  severity: Severity;
  category: 'security' | 'tokens' | 'hygiene' | 'health';
  serverName?: string;
  toolName?: string;
  clientName?: string;
  sourceFile?: string;
  message: string;
  evidence?: string;
  remediation: string;
}

export interface ServerAudit {
  config: McpServerConfig;
  probe: ProbeResult;
  estimatedTokens: number;
  tokenSource: 'live' | 'estimated';
  toolCount: number;
  resourceCount: number;
  promptCount: number;
  findings: Finding[];
  riskScore: number; // 0 (clean) to 100 (very risky)
}

export interface TokenCostEstimate {
  contextWindow: number;
  percentOfContext: number;
  costPer1kTurnsUsd: number; // assumes $3 / 1M uncached input tokens baseline
  cachedCostPer1kTurnsUsd: number; // assumes $0.30 / 1M cached input tokens
}

export interface AuditSummary {
  totalClients: number;
  totalConfigs: number;
  totalServers: number;
  probedServers: number;
  healthyServers: number;
  failedServers: number;
  totalTools: number;
  totalResources: number;
  totalPrompts: number;
  totalTokens: number;
  tokenSource: 'live' | 'mixed' | 'estimated';
  costEstimate: TokenCostEstimate;
  findingsBySeverity: Record<Severity, number>;
  score: number; // 0 to 100 (higher is better)
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
}

export interface AuditReport {
  version: string;
  generatedAt: string;
  mode: 'static' | 'probe' | 'demo';
  platform: string;
  cwd: string;
  configs: DiscoveredConfig[];
  servers: ServerAudit[];
  findings: Finding[];
  summary: AuditSummary;
}

export interface AuditOptions {
  cwd?: string;
  configPaths?: string[];
  probe?: boolean;
  probeTimeoutMs?: number;
  probeConcurrency?: number;
  includeGlobal?: boolean;
  includeWorkspace?: boolean;
  contextWindow?: number;
  ignoreRules?: string[];
  demo?: boolean;
}
