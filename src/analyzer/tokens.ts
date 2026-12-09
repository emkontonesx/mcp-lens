import type { McpServerConfig, McpToolSchema, TokenCostEstimate } from '../types.js';

/**
 * Calibrated zero-dependency token estimator tuned for JSON tool schemas & English prose
 * (closely approximates cl100k_base / o200k_base / Claude tokenizers without native WASM deps).
 */
export function estimateTokensFromText(text: string): number {
  if (!text) return 0;

  let tokens = 0;
  // Split into runs of alphanumerics, whitespace, and punctuation
  const chunks = text.match(/[A-Za-z0-9_]+|[^\sA-Za-z0-9_]+|\s+/g);
  if (!chunks) return 0;

  for (const chunk of chunks) {
    if (/^\s+$/.test(chunk)) {
      // Single spaces are usually merged into adjacent tokens; newlines & indentation add tokens
      const newlines = (chunk.match(/\n/g) ?? []).length;
      tokens += newlines;
      if (chunk.length > 4) {
        tokens += Math.ceil((chunk.length - newlines) / 4);
      }
      continue;
    }

    if (/^[A-Za-z0-9_]+$/.test(chunk)) {
      // Split camelCase and snake_case identifiers into sub-words
      const subwords = chunk
        .replace(/([a-z])([A-Z])/g, '$1 $2')
        .split(/[_\s]+/)
        .filter(Boolean);

      for (const word of subwords) {
        if (word.length <= 4) {
          tokens += 1;
        } else if (word.length <= 10) {
          tokens += Math.ceil(word.length / 4.2);
        } else {
          tokens += Math.ceil(word.length / 3.5);
        }
      }
      // Underscores in identifiers occasionally add sub-token overhead
      const underscores = (chunk.match(/_/g) ?? []).length;
      if (underscores > 1) tokens += Math.floor(underscores / 2);
      continue;
    }

    // Punctuation / JSON syntax runs like `": "`, `{"`, `},`
    tokens += Math.max(1, Math.ceil(chunk.length * 0.65));
  }

  return Math.max(1, Math.round(tokens));
}

/**
 * Estimates exact context tokens consumed by a single MCP tool definition
 * when injected into an LLM's system/tools prompt.
 */
export function estimateToolTokens(tool: {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}): { tokenCount: number; charCount: number } {
  const payload = JSON.stringify({
    name: tool.name,
    description: tool.description ?? '',
    input_schema: tool.inputSchema ?? { type: 'object', properties: {} },
  });
  // Add small per-tool wrapper overhead (~12 tokens for role/tool framing)
  return {
    tokenCount: estimateTokensFromText(payload) + 12,
    charCount: payload.length,
  };
}

interface KnownServerProfile {
  pattern: RegExp;
  estimatedTools: number;
  estimatedTokens: number;
}

/**
 * Empirical baseline footprints for popular MCP servers when running in static (non-probe) mode.
 */
const KNOWN_SERVER_PROFILES: KnownServerProfile[] = [
  { pattern: /github/i, estimatedTools: 26, estimatedTokens: 6800 },
  { pattern: /playwright/i, estimatedTools: 22, estimatedTokens: 5400 },
  { pattern: /puppeteer/i, estimatedTools: 10, estimatedTokens: 2400 },
  { pattern: /filesystem/i, estimatedTools: 11, estimatedTokens: 2150 },
  { pattern: /supabase/i, estimatedTools: 24, estimatedTokens: 5900 },
  { pattern: /notion/i, estimatedTools: 19, estimatedTokens: 4800 },
  { pattern: /linear/i, estimatedTools: 18, estimatedTokens: 4300 },
  { pattern: /stripe/i, estimatedTools: 17, estimatedTokens: 4500 },
  { pattern: /jira|atlassian|confluence/i, estimatedTools: 28, estimatedTokens: 7400 },
  { pattern: /slack/i, estimatedTools: 12, estimatedTokens: 2900 },
  { pattern: /postgres|postgresql|mysql|sqlite/i, estimatedTools: 7, estimatedTokens: 1450 },
  { pattern: /sentry/i, estimatedTools: 14, estimatedTokens: 3400 },
  { pattern: /cloudflare/i, estimatedTools: 20, estimatedTokens: 5100 },
  { pattern: /figma/i, estimatedTools: 11, estimatedTokens: 2800 },
  { pattern: /\b(?:brave[-_]?search|tavily|exa|firecrawl)\b/i, estimatedTools: 6, estimatedTokens: 1600 },
  { pattern: /memory|knowledge/i, estimatedTools: 9, estimatedTokens: 1850 },
  { pattern: /git\b/i, estimatedTools: 12, estimatedTokens: 2600 },
  { pattern: /docker|kubernetes|k8s/i, estimatedTools: 16, estimatedTokens: 4100 },
  { pattern: /fetch|browser/i, estimatedTools: 5, estimatedTokens: 1100 },
  { pattern: /sequential[-_]?thinking/i, estimatedTools: 1, estimatedTokens: 650 },
  { pattern: /context7/i, estimatedTools: 2, estimatedTokens: 620 },
];

export function estimateStaticServerFootprint(config: McpServerConfig): {
  estimatedTools: number;
  estimatedTokens: number;
} {
  const fingerprint = [config.name, config.command ?? '', ...config.args, config.url ?? ''].join(' ');
  for (const profile of KNOWN_SERVER_PROFILES) {
    if (profile.pattern.test(fingerprint)) {
      return {
        estimatedTools: profile.estimatedTools,
        estimatedTokens: profile.estimatedTokens,
      };
    }
  }
  // Conservative average for an unknown MCP server (~8 tools, ~240 tokens/tool)
  return {
    estimatedTools: 8,
    estimatedTokens: 1920,
  };
}

export function sumLiveToolTokens(tools: McpToolSchema[]): number {
  return tools.reduce((sum, t) => sum + t.tokenCount, 0);
}

export function calculateCostEstimate(totalTokens: number, contextWindow = 200_000): TokenCostEstimate {
  const safeWindow = contextWindow > 0 ? contextWindow : 200_000;
  const percentOfContext = Number(((totalTokens / safeWindow) * 100).toFixed(2));
  // Baseline: $3.00 / 1M uncached input tokens, $0.30 / 1M cached input tokens (typical frontier pricing)
  const costPer1kTurnsUsd = Number(((totalTokens * 1000 * 3.0) / 1_000_000).toFixed(2));
  const cachedCostPer1kTurnsUsd = Number(((totalTokens * 1000 * 0.3) / 1_000_000).toFixed(2));

  return {
    contextWindow: safeWindow,
    percentOfContext,
    costPer1kTurnsUsd,
    cachedCostPer1kTurnsUsd,
  };
}
