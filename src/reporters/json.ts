import { redactSecret } from '../analyzer/security.js';
import type { AuditReport } from '../types.js';

/**
 * Produces a sanitized copy of the AuditReport with env/header values redacted
 * so exported JSON and HTML artifacts never leak raw secrets.
 */
export function sanitizeReportForExport(report: AuditReport): AuditReport {
  const redactMap = (rec: Record<string, string>): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(rec)) {
      if (/key|secret|token|pass|auth|bearer|cred/i.test(k) || /^(sk-|ghp_|github_pat_|AKIA|xox|AIza|eyJ|Bearer\s)/i.test(v)) {
        out[k] = redactSecret(v);
      } else {
        out[k] = v;
      }
    }
    return out;
  };

  const redactArg = (arg: string): string => {
    if (/(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s/]+@/i.test(arg)) {
      return arg.replace(/(:\/\/[^:\s/]+:)([^@\s/]+)(@)/i, '$1••••••••$3');
    }
    if (/^(sk-|ghp_|github_pat_|AKIA|xox|AIza|eyJ)/i.test(arg)) {
      return redactSecret(arg);
    }
    return arg;
  };

  return {
    ...report,
    configs: report.configs.map((c) => ({
      ...c,
      servers: c.servers.map((s) => ({
        ...s,
        env: redactMap(s.env),
        headers: redactMap(s.headers),
        args: s.args.map(redactArg),
        raw: undefined,
      })),
    })),
    servers: report.servers.map((sa) => ({
      ...sa,
      config: {
        ...sa.config,
        env: redactMap(sa.config.env),
        headers: redactMap(sa.config.headers),
        args: sa.config.args.map(redactArg),
        raw: undefined,
      },
    })),
  };
}

export function formatJsonReport(report: AuditReport): string {
  return JSON.stringify(sanitizeReportForExport(report), null, 2);
}
