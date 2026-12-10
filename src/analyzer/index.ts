import fs from 'node:fs';
import path from 'node:path';
import { discoverMcpConfigs } from '../discovery/index.js';
import { probeServersConcurrently } from '../probe/index.js';
import type {
  AuditOptions,
  AuditReport,
  DiscoveredConfig,
  Finding,
  McpServerConfig,
  ProbeResult,
  ServerAudit,
  Severity,
} from '../types.js';
import { calculateOverallScore, calculateServerRiskScore, sortFindings } from './scoring.js';
import { auditCrossServerHygiene, auditServerSecurity, auditToolShadowing } from './security.js';
import { calculateCostEstimate, estimateStaticServerFootprint, sumLiveToolTokens } from './tokens.js';

export const APP_VERSION = '1.2.0';

export interface RcConfig {
  ignoreRules?: string[];
  maxTokens?: number;
  contextWindow?: number;
  timeoutMs?: number;
}

export function loadRcConfig(cwd: string): RcConfig {
  const rcPath = path.join(cwd, '.mcplensrc.json');
  if (!fs.existsSync(rcPath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(rcPath, 'utf8')) as RcConfig;
    return {
      ignoreRules: Array.isArray(parsed.ignoreRules)
        ? parsed.ignoreRules.map((r) => String(r).toUpperCase().trim()).filter(Boolean)
        : undefined,
      maxTokens: typeof parsed.maxTokens === 'number' ? parsed.maxTokens : undefined,
      contextWindow: typeof parsed.contextWindow === 'number' ? parsed.contextWindow : undefined,
      timeoutMs: typeof parsed.timeoutMs === 'number' ? parsed.timeoutMs : undefined,
    };
  } catch {
    return {};
  }
}

export function buildAuditReportFromData(params: {
  mode: 'static' | 'probe' | 'demo';
  cwd: string;
  configs: DiscoveredConfig[];
  probeMap: Map<string, ProbeResult>;
  contextWindow?: number;
  ignoreRules?: string[];
  skipFsChecks?: boolean;
}): AuditReport {
  const contextWindow = params.contextWindow ?? 200_000;
  const ignoredSet = new Set(
    (params.ignoreRules ?? []).map((r) => r.toUpperCase().trim()).filter(Boolean)
  );
  const allConfigs: McpServerConfig[] = params.configs.flatMap((c) => c.servers);

  const serverAudits: ServerAudit[] = [];
  const allFindings: Finding[] = [];

  // Record parse errors as findings
  for (const cfg of params.configs) {
    if (cfg.parseError) {
      allFindings.push({
        ruleId: 'ML009',
        ruleName: 'Malformed MCP Config File',
        severity: 'medium',
        category: 'health',
        clientName: cfg.clientName,
        sourceFile: cfg.filePath,
        message: `Failed to parse ${cfg.clientName} config: ${cfg.parseError}`,
        evidence: cfg.filePath,
        remediation: 'Fix the JSON/TOML syntax error in the configuration file.',
      });
    }
  }

  let liveCount = 0;
  let estCount = 0;

  for (const serverCfg of allConfigs) {
    const probe: ProbeResult = params.probeMap.get(serverCfg.id) ?? {
      status: 'skipped',
      tools: [],
      resources: [],
      prompts: [],
    };

    let estimatedTokens: number;
    let tokenSource: 'live' | 'estimated';
    let toolCount: number;

    if (probe.status === 'ok' && probe.tools.length > 0) {
      estimatedTokens = sumLiveToolTokens(probe.tools);
      tokenSource = 'live';
      toolCount = probe.tools.length;
      liveCount++;
    } else if (probe.status === 'ok' && probe.tools.length === 0) {
      estimatedTokens = 0;
      tokenSource = 'live';
      toolCount = 0;
      liveCount++;
    } else {
      const footprint = estimateStaticServerFootprint(serverCfg);
      estimatedTokens = serverCfg.disabled ? 0 : footprint.estimatedTokens;
      tokenSource = 'estimated';
      toolCount = serverCfg.disabled ? 0 : footprint.estimatedTools;
      estCount++;
    }

    const serverFindings = sortFindings(
      auditServerSecurity(serverCfg, probe, estimatedTokens, tokenSource, {
        skipFsChecks: params.skipFsChecks ?? false,
      }).filter((f) => !ignoredSet.has(f.ruleId.toUpperCase()))
    );

    const riskScore = calculateServerRiskScore(serverFindings);
    allFindings.push(...serverFindings);

    serverAudits.push({
      config: serverCfg,
      probe,
      estimatedTokens,
      tokenSource,
      toolCount,
      resourceCount: probe.resources.length,
      promptCount: probe.prompts.length,
      findings: serverFindings,
      riskScore,
    });
  }

  // Cross-server duplicate/drift detection & tool shadowing detection (ML008, ML011)
  const crossFindings = auditCrossServerHygiene(allConfigs);
  const shadowingFindings = auditToolShadowing(serverAudits);
  allFindings.push(
    ...[...crossFindings, ...shadowingFindings].filter(
      (f) => !ignoredSet.has(f.ruleId.toUpperCase())
    )
  );

  const sortedFindings = sortFindings(
    allFindings.filter((f) => !ignoredSet.has(f.ruleId.toUpperCase()))
  );

  // Sort servers by token tax descending
  serverAudits.sort((a, b) => b.estimatedTokens - a.estimatedTokens);

  const totalTokens = serverAudits.reduce((sum, s) => sum + s.estimatedTokens, 0);
  const totalTools = serverAudits.reduce((sum, s) => sum + s.toolCount, 0);
  const totalResources = serverAudits.reduce((sum, s) => sum + s.resourceCount, 0);
  const totalPrompts = serverAudits.reduce((sum, s) => sum + s.promptCount, 0);

  const probedServers = serverAudits.filter((s) => s.probe.status !== 'skipped').length;
  const healthyServers = serverAudits.filter((s) => s.probe.status === 'ok').length;
  const failedServers = serverAudits.filter(
    (s) => s.probe.status === 'error' || s.probe.status === 'timeout'
  ).length;

  const findingsBySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of sortedFindings) {
    findingsBySeverity[f.severity]++;
  }

  const { score, grade } = calculateOverallScore(sortedFindings, totalTokens, contextWindow);
  const costEstimate = calculateCostEstimate(totalTokens, contextWindow);

  const uniqueClients = new Set(params.configs.map((c) => c.clientName));
  const summaryTokenSource: 'live' | 'mixed' | 'estimated' =
    liveCount > 0 && estCount === 0
      ? 'live'
      : liveCount > 0 && estCount > 0
        ? 'mixed'
        : 'estimated';

  return {
    version: APP_VERSION,
    generatedAt: new Date().toISOString(),
    mode: params.mode,
    platform: `${process.platform}/${process.arch}`,
    cwd: params.cwd,
    configs: params.configs,
    servers: serverAudits,
    findings: sortedFindings,
    summary: {
      totalClients: uniqueClients.size,
      totalConfigs: params.configs.length,
      totalServers: serverAudits.length,
      probedServers,
      healthyServers,
      failedServers,
      totalTools,
      totalResources,
      totalPrompts,
      totalTokens,
      tokenSource: summaryTokenSource,
      costEstimate,
      findingsBySeverity,
      score,
      grade,
    },
  };
}

export async function runAudit(options: AuditOptions = {}): Promise<AuditReport> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const rc = loadRcConfig(cwd);
  const configs = discoverMcpConfigs({
    cwd,
    configPaths: options.configPaths,
    includeGlobal: options.includeGlobal ?? true,
    includeWorkspace: options.includeWorkspace ?? true,
  });

  const allServers = configs.flatMap((c) => c.servers);
  const probeMap = options.probe
    ? await probeServersConcurrently(allServers, {
        timeoutMs: options.probeTimeoutMs ?? rc.timeoutMs ?? 6000,
        concurrency: options.probeConcurrency ?? 4,
      })
    : new Map<string, ProbeResult>();

  const mergedIgnore = Array.from(
    new Set([...(rc.ignoreRules ?? []), ...(options.ignoreRules ?? [])])
  );

  return buildAuditReportFromData({
    mode: options.probe ? 'probe' : 'static',
    cwd,
    configs,
    probeMap,
    contextWindow: options.contextWindow ?? rc.contextWindow ?? 200_000,
    ignoreRules: mergedIgnore,
  });
}
