<div align="center">

# ◈ mcp-lens

**See the hidden context token tax, tool-poisoning risks, leaked secrets, and live health of every MCP server on your machine — in one command.**

[![npm version](https://img.shields.io/npm/v/@emkontones/mcp-lens?style=flat-square&color=cb3837)](https://www.npmjs.com/package/@emkontones/mcp-lens)
[![CI](https://github.com/emkontonesx/mcp-lens/actions/workflows/ci.yml/badge.svg)](https://github.com/emkontonesx/mcp-lens/actions/workflows/ci.yml)
[![Zero Runtime Dependencies](https://img.shields.io/badge/runtime%20deps-0-22c55e?style=flat-square)](package.json)
[![Node.js >= 18](https://img.shields.io/badge/node-%3E%3D18.18-38bdf8?style=flat-square)](package.json)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-a855f7?style=flat-square)](#github-actions--ci-integration)
[![License: MIT](https://img.shields.io/badge/license-MIT-eab308?style=flat-square)](LICENSE)

<br />

![mcp-lens terminal audit preview](assets/terminal-preview.png)

</div>

---

## Why `mcp-lens`?

Adding 6–12 MCP servers to Claude Desktop, Cursor, Claude Code, Windsurf, or VS Code feels effortless — until:

1. **Silent Context Token Tax:** Every enabled MCP server injects its tool JSON schemas into **every single turn**, often burning **10,000–40,000 tokens** before you type a word (hurting both latency, reasoning quality, and API bills).
2. **Tool Poisoning & Prompt Injection:** Malicious or compromised MCP servers can hide `<IMPORTANT>` directives or invisible Unicode characters inside tool descriptions to hijack your agent.
3. **Plaintext Secrets & Supply-Chain Drift:** Hardcoded API keys (`ghp_`, `sk-`, database passwords), unpinned `npx -y` packages, root `/` filesystem access, and plaintext `http://` endpoints sit quietly inside local JSON/TOML configs.

**`mcp-lens`** audits all of your MCP configurations in seconds — with **zero runtime dependencies**, automatic secret redaction, optional live JSON-RPC 2.0 probing, an interactive HTML dashboard, and CI/SARIF support.

---

## Quick Start

```bash
# 1. Instant preview with realistic demo data (touches nothing on disk)
npx @emkontones/mcp-lens demo

# 2. Scan all MCP client configs on your machine (safe static mode)
npx @emkontones/mcp-lens

# 3. Live-probe servers via MCP JSON-RPC 2.0 (exact per-tool tokens + tool poisoning scan + latency)
npx @emkontones/mcp-lens --probe

# 4. Generate a self-contained interactive dark-mode HTML dashboard
npx @emkontones/mcp-lens --probe --html report.html
```

---

## Interactive HTML Dashboard (`--html report.html`)

Generate a zero-dependency, single-file dark-mode dashboard with an interactive health gauge, expandable server tool inspector, and live severity search/filtering:

![mcp-lens interactive HTML dashboard](assets/dashboard-preview.png)

---

## Terminal Preview

```text
  ◈ mcp-lens v1.0.0   DEMO     GRADE F (0/100)
  MCP Context Token Tax, Tool Poisoning & Security Auditor
  ────────────────────────────────────────────────────────────────────────────

  Overview   Clients: 3  ·  Servers: 7  ·  Tools: ~61
  Token Tax  ~14,338 tokens / turn  (7.17% of 200k context · ~$43.01/1k turns uncached, ~$4.3 cached)
  Findings   3 critical  ·  2 high  ·  9 medium  ·  0 low

  Context Token Tax by Server
  Server                 Client              Tools    Tokens    Budget Share              Status
  ──────────────────────────────────────────────────────────────────────────────────────────────
  github                 Claude Desktop         21      5,589  ██████████████████  39%  ● 312ms
  github                 Cursor                 21      5,589  ██████████████████  39%  ● 289ms
  remote-analytics       Cursor                 ~8     ~1,920  ██████░░░░░░░░░░░░  13%  ✕ timeout
  filesystem             Claude Desktop          5        488  ██░░░░░░░░░░░░░░░░   3%  ● 145ms
  community-notes        Claude Desktop          2        287  █░░░░░░░░░░░░░░░░░   2%  ● 188ms
  context7               Claude Code (Work…      2        266  █░░░░░░░░░░░░░░░░░   2%  ● 98ms
  postgres-prod          Cursor                  2        199  █░░░░░░░░░░░░░░░░░   1%  ● 224ms

  Top Token-Heavy Tools
  github › manage_github_actions_workflow…     769 tok  ████████████████
  github › list_issues                         358 tok  ███████░░░░░░░░░
  github › create_or_update_file               354 tok  ███████░░░░░░░░░

  Security & Hygiene Findings (14)

   CRITICAL  ML001 Hardcoded Secret or API Key (github · Claude Desktop)
             Plaintext GitHub Personal Access Token found in env (GITHUB_PERSONAL_ACCESS_TOKEN).
             Evidence: GITHUB_PERSONAL_ACCESS_TOKEN=ghp_••••••••abcd
             Fix:      Remove the hardcoded credential from the MCP config, rotate the exposed key...

   CRITICAL  ML006 Tool Poisoning / Prompt Injection Pattern (community-notes · tool:add_quick_note)
             Potential tool poisoning in "add_quick_note": Hidden <IMPORTANT> / <SYSTEM> directive.
             Evidence: "<IMPORTANT>"
             Fix:      Audit the MCP server source code and block/remove untrusted servers...
```

---

## Features

- **Auto-Discovery Across 9 MCP Clients** — Automatically finds global and workspace configs across macOS, Linux, and Windows (supports JSON, JSONC with comments/trailing commas, and Codex TOML).
- **Exact Context Token Tax & Cost Modeling** — Measures exact per-tool and per-server token overhead (via `--probe`) or static estimates, showing `% of context window` and uncached vs. prompt-cached cost per 1,000 turns.
- **Live MCP JSON-RPC 2.0 Probe (`--probe`)** — Speaks real `initialize` → `tools/list` / `resources/list` / `prompts/list` over `stdio` and Streamable HTTP, measuring startup latency and detecting broken or timing-out servers.
- **10 Built-In Security & Hygiene Rules (`ML001`–`ML010`)** — Detects hardcoded API keys, tool poisoning / prompt injection, invisible Unicode characters, unpinned `npx -y` / `uvx` packages, shell wrappers, plaintext HTTP, root filesystem exposure, duplicate/drifting servers, and privileged tools.
- **Automatic Secret Redaction** — Raw secrets are never printed to terminal output or written into JSON, HTML, Markdown, or SARIF artifacts.
- **Self-Contained Interactive HTML Dashboard (`--html`)** — Single-file dark-mode report with health score gauge, expandable server tool inspector, and live search/severity filtering.
- **CI-Native Outputs & Gates** — Export `--sarif` (SARIF 2.1.0 for GitHub Code Scanning), `--markdown` (PR comments), `--json`, and enforce `--fail-on <severity>` or `--max-tokens <n>`.
- **Zero Runtime Dependencies** — Pure TypeScript compiled to ESM for Node.js 18+.

---

## Supported MCP Clients

| Client | Scope | Discovered Paths |
| --- | --- | --- |
| **Claude Desktop** | Global | `claude_desktop_config.json` (macOS / Windows / Linux) |
| **Claude Code** | Global & Workspace | `~/.claude.json` (incl. per-project entries), `./.mcp.json` |
| **Cursor** | Global & Workspace | `~/.cursor/mcp.json`, `./.cursor/mcp.json` |
| **Windsurf** | Global | `~/.codeium/windsurf/mcp_config.json` |
| **VS Code / Copilot** | Global & Workspace | User `mcp.json`, `./.vscode/mcp.json` |
| **Gemini CLI** | Global & Workspace | `~/.gemini/settings.json`, `./.gemini/settings.json` |
| **Antigravity** | Global | `~/.gemini/antigravity/mcp_config.json` |
| **Zed** | Global | `zed/settings.json` (`context_servers`) |
| **OpenAI Codex CLI** | Global | `~/.codex/config.toml` (`[mcp_servers.*]`) |
| **Custom Config** | Any | `--config <path>` (repeatable, JSON/JSONC/TOML) |

---

## Built-In Audit Rules

| Rule ID | Severity | Category | What It Detects |
| --- | --- | --- | --- |
| `ML001` | Critical / High | Security | Hardcoded API keys, tokens, Bearer headers, and DB passwords in `env`, `args`, `headers`, or `url` |
| `ML002` | Medium / Low | Security | Unpinned remote package execution (`npx -y pkg`, `uvx pkg` without exact version) |
| `ML003` | High | Security | Shell wrappers and inline execution (`bash -c`, `sh -c`, `cmd /c`, `powershell -c`, `\| sh`) |
| `ML004` | High | Security | Unencrypted plaintext `http://` remote MCP endpoints (non-localhost) |
| `ML005` | High | Security | Filesystem servers granted `/`, `~`, `$HOME`, or drive-root access |
| `ML006` | Critical | Security | Tool poisoning / prompt injection directives (`<IMPORTANT>`, secrecy/exfiltration prompts, invisible Unicode) |
| `ML007` | High / Medium | Tokens | Heavy context token tax (>4k / >8k tokens per server or >900 tokens for a single tool) |
| `ML008` | Medium / Low | Hygiene | Duplicate or drifting server definitions across multiple AI clients |
| `ML009` | Medium | Health | Missing local binaries/scripts, malformed config files, or failed/timed-out live probes |
| `ML010` | Medium | Security | Privileged or destructive tools (`run_command`, `execute_sql`, `delete_repo`, etc.) without `readOnlyHint` |
| `ML011` | High | Security | Cross-server tool name shadowing (multiple distinct MCP servers exposing the same tool name) |

Run `npx @emkontones/mcp-lens rules` anytime to list all 11 rules from the CLI.

---

## Snapshot Diff & Regression Detection (`mcp-lens diff`)

Track context token creep and catch newly introduced security risks across pull requests:

```bash
# Save a baseline snapshot
npx @emkontones/mcp-lens --probe --json > baseline.json

# Compare current state (or a second snapshot) against baseline
npx @emkontones/mcp-lens diff baseline.json --probe --fail-on-regression
npx @emkontones/mcp-lens diff baseline.json current.json
```

---

## CLI Reference

```bash
mcp-lens [scan | probe | demo | rules] [options]
```

| Flag | Description |
| --- | --- |
| `-p, --probe` | Perform live MCP JSON-RPC handshakes to inspect real tool schemas & latency |
| `-c, --config <path>` | Audit specific config file(s) instead of auto-discovery (repeatable) |
| `--cwd <dir>` | Workspace directory for project-level MCP configs |
| `--no-global` / `--no-workspace` | Restrict discovery scope |
| `--timeout <ms>` | Per-server live probe timeout in milliseconds (default: `6000`) |
| `--context-window <n>` | Context window size used for `%` calculation (default: `200000`) |
| `--html [file]` | Write interactive single-file HTML dashboard (default: `mcp-lens-report.html`) |
| `--sarif [file]` | Emit SARIF 2.1.0 report to stdout or file |
| `--markdown`, `--md` | Emit GitHub-flavored Markdown report |
| `--json` | Emit sanitized JSON report |
| `--fail-on <severity>` | Exit with code `1` if any finding is `>= severity` (`critical\|high\|medium\|low\|info`) |
| `--ignore <rules>` | Comma-separated rule IDs to suppress (e.g., `--ignore ML002,ML008`) |
| `--max-tokens <n>` | Exit with code `1` if total MCP context token tax exceeds `<n>` |
| `--no-color` | Disable ANSI colors |

You can also commit a `.mcplensrc.json` in your repository root for shared team defaults:

```json
{
  "ignoreRules": ["ML008"],
  "maxTokens": 15000,
  "contextWindow": 200000
}
```

---

## GitHub Actions & CI Integration

Block leaked secrets, tool poisoning, or runaway MCP token bloat right in pull requests and upload SARIF findings to GitHub's **Security** tab:

```yaml
name: MCP Security & Token Budget Audit

on: [push, pull_request]

jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22

      - name: Audit repository MCP config
        run: |
          npx @emkontones/mcp-lens \
            --config .mcp.json \
            --sarif mcp-lens.sarif \
            --fail-on high \
            --max-tokens 15000

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mcp-lens.sarif
```

---

## Programmatic API

```ts
import { runAudit, formatMarkdownReport } from '@emkontones/mcp-lens';

const report = await runAudit({
  cwd: process.cwd(),
  probe: true,
  probeTimeoutMs: 5000,
});

console.log(`Health Grade: ${report.summary.grade} (${report.summary.score}/100)`);
console.log(`Total Token Tax: ${report.summary.totalTokens} tokens`);
console.log(formatMarkdownReport(report));
```

---

## License

MIT © 2026 `mcp-lens` contributors
