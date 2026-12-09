# Contributing to `mcp-lens`

Thanks for your interest in improving `mcp-lens`!

## Guiding Principles

- **Zero runtime dependencies:** Keep `dependencies` empty in `package.json`. A security auditing tool should have minimal supply-chain surface area and install instantly via `npx`.
- **Never leak secrets:** Any new rule or exporter must redact credentials before printing or writing reports.
- **Cross-platform by default:** Support macOS, Linux, and Windows (including `.cmd` shims and Windows paths).

## Local Development

```bash
git clone https://github.com/emkontonesx/mcp-lens.git
cd mcp-lens
npm install
npm test
npm run demo
```

## Adding a New Security Rule

1. Register the rule metadata in `SECURITY_RULES` inside `src/analyzer/security.ts` using the next `ML0xx` ID.
2. Implement the check function and wire it into `auditServerSecurity` or `auditCrossServerHygiene`.
3. Add positive and negative unit tests in `test/security.test.ts`.
4. Document the rule in the `README.md` rule table.

## Adding a New MCP Client

1. Add the client config candidate path(s) in `src/discovery/clients.ts` for macOS, Linux, and Windows.
2. If the client uses a custom JSON/TOML structure, add parser support in `src/discovery/parsers.ts` and tests in `test/parsers.test.ts`.
3. Update the Supported Clients table in `README.md`.
