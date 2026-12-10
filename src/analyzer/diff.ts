import type { AuditReport, Finding } from '../types.js';

export interface AuditDiffResult {
  baselineGeneratedAt: string;
  currentGeneratedAt: string;
  tokenDelta: number;
  baselineTokens: number;
  currentTokens: number;
  toolDelta: number;
  serverDelta: number;
  scoreDelta: number;
  baselineGrade: AuditReport['summary']['grade'];
  currentGrade: AuditReport['summary']['grade'];
  baselineScore: number;
  currentScore: number;
  addedServers: string[];
  removedServers: string[];
  newFindings: Finding[];
  resolvedFindings: Finding[];
  unchangedFindingsCount: number;
  hasRegression: boolean;
}

function findingFingerprint(f: Finding): string {
  return [
    f.ruleId,
    f.severity,
    (f.serverName ?? '').toLowerCase(),
    (f.toolName ?? '').toLowerCase(),
    f.message,
  ].join('|');
}

export function diffAuditReports(
  baseline: AuditReport,
  current: AuditReport
): AuditDiffResult {
  const baseServers = new Set(baseline.servers.map((s) => `${s.config.name} (${s.config.clientName})`));
  const currServers = new Set(current.servers.map((s) => `${s.config.name} (${s.config.clientName})`));

  const addedServers = Array.from(currServers).filter((s) => !baseServers.has(s)).sort();
  const removedServers = Array.from(baseServers).filter((s) => !currServers.has(s)).sort();

  const baseFindingMap = new Map<string, Finding>();
  for (const f of baseline.findings) {
    baseFindingMap.set(findingFingerprint(f), f);
  }

  const currFindingMap = new Map<string, Finding>();
  for (const f of current.findings) {
    currFindingMap.set(findingFingerprint(f), f);
  }

  const newFindings: Finding[] = [];
  let unchangedFindingsCount = 0;
  for (const [key, f] of currFindingMap.entries()) {
    if (baseFindingMap.has(key)) {
      unchangedFindingsCount++;
    } else {
      newFindings.push(f);
    }
  }

  const resolvedFindings: Finding[] = [];
  for (const [key, f] of baseFindingMap.entries()) {
    if (!currFindingMap.has(key)) {
      resolvedFindings.push(f);
    }
  }

  const tokenDelta = current.summary.totalTokens - baseline.summary.totalTokens;
  const toolDelta = current.summary.totalTools - baseline.summary.totalTools;
  const serverDelta = current.summary.totalServers - baseline.summary.totalServers;
  const scoreDelta = current.summary.score - baseline.summary.score;

  const hasRegression = newFindings.length > 0 || scoreDelta < 0;

  return {
    baselineGeneratedAt: baseline.generatedAt,
    currentGeneratedAt: current.generatedAt,
    tokenDelta,
    baselineTokens: baseline.summary.totalTokens,
    currentTokens: current.summary.totalTokens,
    toolDelta,
    serverDelta,
    scoreDelta,
    baselineGrade: baseline.summary.grade,
    currentGrade: current.summary.grade,
    baselineScore: baseline.summary.score,
    currentScore: current.summary.score,
    addedServers,
    removedServers,
    newFindings,
    resolvedFindings,
    unchangedFindingsCount,
    hasRegression,
  };
}
