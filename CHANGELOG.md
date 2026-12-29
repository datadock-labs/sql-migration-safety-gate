# Changelog

All notable changes to `SQL & DB Migration Safety Gate` (`@datadock-labs/sql-migration-safety-gate`) will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Initial `v1.0.0` release of the zero-dependency, zero-egress GitHub Marketplace Action (`node24`) and standalone CLI (`sql-migration-gate`).
- Implemented all 14 deterministic rules (`SQL-001`..`SQL-014`) across raw SQL, PostgreSQL, MySQL/MariaDB, SQL Server (T-SQL), Flyway, Liquibase XML/YAML (including XXE `<!DOCTYPE`/`<!ENTITY` rejection), EF Core (`.cs`), Alembic (`.py`), Prisma, and Drizzle.
- Mandatory `[REDACTED]` credential masking for `SQL-013` across all findings, GitHub workflow annotations, SARIF, CSV, JSON, and Markdown outputs.
- Smart ORM scope awareness: ignores EF Core `Down()` and Alembic `downgrade()` rollback methods when paired with `Up()` / `upgrade()`, and ignores Liquibase `<rollback>` / `rollback:` blocks for forward destructive checks.
- GitHub Actions integration (`bin/action-entry.mjs`): `INPUT_*` handling (`path`, `fail-on`, `strict`, `dialect`, `config`, `disable-rules`, `sarif-file`, `csv-file`, `json-file`, `write-summary`), workflow annotations (`::error` / `::warning`), `GITHUB_STEP_SUMMARY` Markdown table + SHA-256 digest, and `GITHUB_OUTPUT` (`status`, `errors`, `warnings`, `total`, `sarif-file`).
- Reporters: SARIF 2.1.0, RFC 4180 CRLF formula-safe CSV (CWE-1236 neutralized), deterministic JSON with SHA-256 integrity envelope, and Markdown summary.
- `.datadock-policy.json` configuration support with compatibility for both `api-iac-blast-gate` and `M42` policy keys.
- Cross-platform GitHub Actions CI workflow (`.github/workflows/ci.yml`) and `.gitattributes` enforcing LF endings.
