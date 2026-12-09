import { SECURITY_RULES } from '../analyzer/security.js';
import type { AuditReport, Severity } from '../types.js';

function mapSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
    case 'info':
      return 'note';
  }
}

function mapSecuritySeverity(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.5';
    case 'medium':
      return '5.0';
    case 'low':
      return '2.5';
    case 'info':
      return '1.0';
  }
}

/**
 * Generates a SARIF 2.1.0 report compatible with GitHub Code Scanning (`upload-sarif`).
 */
export function formatSarifReport(report: AuditReport): string {
  const rules = Object.values(SECURITY_RULES).map((r) => ({
    id: r.id,
    name: r.name.replace(/[^A-Za-z0-9]/g, ''),
    shortDescription: { text: r.name },
    fullDescription: { text: r.shortDescription },
    defaultConfiguration: { level: mapSarifLevel(r.defaultSeverity) },
    properties: {
      category: r.category,
      'security-severity': mapSecuritySeverity(r.defaultSeverity),
      tags: ['mcp', 'ai-security', r.category],
    },
  }));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: mapSarifLevel(f.severity),
    message: {
      text: `${f.message}${f.evidence ? ` Evidence: ${f.evidence}` : ''} Remediation: ${f.remediation}`,
    },
    locations: f.sourceFile
      ? [
          {
            physicalLocation: {
              artifactLocation: {
                uri: f.sourceFile.replace(/\\/g, '/'),
              },
            },
          },
        ]
      : [],
    properties: {
      severity: f.severity,
      category: f.category,
      serverName: f.serverName,
      toolName: f.toolName,
      clientName: f.clientName,
    },
  }));

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcp-lens',
            version: report.version,
            informationUri: 'https://github.com/emkontonesx/mcp-lens',
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
