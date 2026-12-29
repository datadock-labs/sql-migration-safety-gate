# Operations Runbook (`OPS.md`)

## Architecture & Guarantees
- **Package:** `@datadock-labs/sql-migration-safety-gate` (Node ESM, `>=18`, GitHub Action `runs: using: "node24"`).
- **Dependencies:** Zero runtime and zero dev dependencies.
- **Network / Data:** Zero outbound network egress (`externalEgress: false`), zero API keys, zero external binaries, zero telemetry, zero PII collection (`piiCollected: false`).
- **Privacy Policy:** `https://datadock-labs.github.io/privacy/github-sql-migration-gate.html`
- **Secret Hygiene:** `SQL-013` credentials are always masked as `[REDACTED]` in findings, annotations, Markdown, CSV, JSON, and SARIF reports.
- **XXE Safety:** Liquibase XML files containing `<!DOCTYPE` or `<!ENTITY` are rejected immediately prior to scanning (`SQL-012`).

## Verification
```bash
npm test
node bin/cli.mjs rules --json
node bin/cli.mjs scan . --json
```

## Release Checklist
1. Confirm `action.yml` specifies `using: "node24"`, `icon: database`, `color: blue`, and `description` is `<= 125` characters.
2. Confirm `package.json` has `dependencies: {}` and `devDependencies: {}`.
3. Confirm all files are UTF-8 (no BOM) with LF line endings and `.gitattributes` enforces `* text=auto eol=lf`.
4. Run `npm test` — all tests must pass with zero failures on Node 20 and 24 (Windows & Linux CI).
5. Tag release (`v1.0.0` and moving major tag `v1`) only after user/orchestrator approval.
