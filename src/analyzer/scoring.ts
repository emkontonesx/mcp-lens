import type { Finding, Severity } from '../types.js';

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 25,
  high: 12,
  medium: 5,
  low: 2,
  info: 0,
};

export function calculateServerRiskScore(findings: Finding[]): number {
  let risk = 0;
  for (const f of findings) {
    risk += SEVERITY_WEIGHT[f.severity];
  }
  return Math.min(100, risk);
}

export function calculateOverallScore(
  findings: Finding[],
  totalTokens: number,
  contextWindow: number
): { score: number; grade: 'A' | 'B' | 'C' | 'D' | 'F' } {
  let penalty = 0;
  for (const f of findings) {
    penalty += SEVERITY_WEIGHT[f.severity];
  }

  // Additional mild penalty if total token tax exceeds 10% or 20% of context window
  const ratio = contextWindow > 0 ? totalTokens / contextWindow : 0;
  if (ratio > 0.25) penalty += 15;
  else if (ratio > 0.15) penalty += 8;
  else if (ratio > 0.08) penalty += 3;

  const score = Math.max(0, Math.min(100, 100 - penalty));

  let grade: 'A' | 'B' | 'C' | 'D' | 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 75) grade = 'B';
  else if (score >= 60) grade = 'C';
  else if (score >= 40) grade = 'D';
  else grade = 'F';

  return { score, grade };
}

export function severityRank(severity: Severity): number {
  switch (severity) {
    case 'critical':
      return 5;
    case 'high':
      return 4;
    case 'medium':
      return 3;
    case 'low':
      return 2;
    case 'info':
      return 1;
  }
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const rankDiff = severityRank(b.severity) - severityRank(a.severity);
    if (rankDiff !== 0) return rankDiff;
    return a.ruleId.localeCompare(b.ruleId);
  });
}
