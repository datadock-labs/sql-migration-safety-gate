# SQL & DB Migration Safety Gate

Zero-dependency, zero-egress Node ESM CLI & GitHub Action (`node24`) that blocks destructive DDL/DML, lock-heavy index/schema changes, unsafe ORM migrations, Liquibase XXE payloads, and hardcoded database credentials before merge.

- **14 deterministic rules (`SQL-001`..`SQL-014`)** across **raw SQL, PostgreSQL, MySQL/MariaDB, SQL Server (T-SQL), Flyway, Liquibase XML/YAML, EF Core (`.cs`), Alembic (`.py`), Prisma, and Drizzle**.
- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`).
- **Zero API keys, zero external binaries, zero network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`).
- **Liquibase XXE protection**: rejects `<!DOCTYPE` / `<!ENTITY` immediately before parsing.
- **Mandatory `[REDACTED]` secret masking** on `SQL-013` across all findings, annotations, SARIF, CSV, JSON, and Markdown outputs.
- **Deterministic reports**: **SARIF 2.1.0**, **GitHub Step Summary Markdown** (with SHA-256 digest), **SHA-256 integrity JSON**, and **RFC 4180 CRLF formula-safe CSV** (CWE-1236 neutralized).

## GitHub Action Usage (`node24`)

```yaml
name: SQL & DB Migration Safety Gate

on:
  pull_request:

jobs:
  sql-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/sql-migration-safety-gate@v1
        with:
          path: db/migrations
          fail-on: error
          dialect: auto
          sarif-file: sql-gate.sarif
          csv-file: sql-gate.csv
          json-file: sql-gate.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: sql-gate.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory or file to scan relative to workspace root (or absolute path). |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, `critical`, `high`, `medium`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true` / `false`). |
| `dialect` | `auto` | SQL dialect override: `auto`, `postgres`, `mysql`, or `tsql`. |
| `config` | `""` | Optional path to a `.datadock-policy.json` configuration file. |
| `disable-rules` | `""` | Comma-separated list of rule IDs to disable (e.g. `SQL-009,SQL-014`). |
| `sarif-file` | `""` | Optional output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Optional output path for RFC 4180 formula-safe CSV report. |
| `json-file` | `""` | Optional output path for SHA-256 integrity JSON report. |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | Gate result status: `pass` or `fail`. |
| `errors` | Total count of error-level findings. |
| `warnings` | Total count of warning-level findings. |
| `total` | Total count of all findings. |
| `sarif-file` | Relative path to the generated SARIF 2.1.0 report file, if written. |

## Standalone CLI Usage

```bash
# Scan migrations directory
node bin/cli.mjs scan db/migrations

# Enforce PostgreSQL dialect, strict mode, and emit SARIF/CSV/JSON reports
node bin/cli.mjs scan db/migrations \
  --dialect postgres \
  --strict \
  --sarif sql-gate.sarif \
  --csv sql-gate.csv \
  --json-file sql-gate.json

# Print deterministic SHA-256 JSON or Markdown report to stdout
node bin/cli.mjs scan . --json
node bin/cli.mjs scan . --markdown

# List all 14 deterministic rules
node bin/cli.mjs rules --json
```

Exit codes: `0` pass · `1` policy violation exceeded failure threshold · `2` usage, configuration, or runtime error.

## Rules (`SQL-001`..`SQL-014`)

| Rule ID | Default | Risk | Description |
| --- | --- | --- | --- |
| `SQL-001` | `error` | `critical` | Destructive `DROP TABLE` / `DROP DATABASE` / `DROP SCHEMA` (skips temp tables). |
| `SQL-002` | `error` | `critical` | Destructive `TRUNCATE TABLE` / PostgreSQL `TRUNCATE`. |
| `SQL-003` | `error` | `critical` | `DELETE` or `UPDATE` without a `WHERE` clause. |
| `SQL-004` | `error` | `high` | `ALTER TABLE ... DROP COLUMN`. |
| `SQL-005` | `error` | `high` | `ADD COLUMN ... NOT NULL` without `DEFAULT` or auto-generation. |
| `SQL-006` | `error` | `high` | Blocking `CREATE INDEX` / `DROP INDEX` (missing `CONCURRENTLY`, `ONLINE = ON`, or `ALGORITHM=INPLACE, LOCK=NONE`). |
| `SQL-007` | `error` | `high` | `ALTER COLUMN ... TYPE` / `MODIFY COLUMN` / `CHANGE COLUMN` table rewrite risk. |
| `SQL-008` | `warning` | `medium` | `RENAME TABLE`, `RENAME COLUMN`, or T-SQL `sp_rename`. |
| `SQL-009` | `warning` | `medium` | Missing `lock_timeout` / `LOCK_TIMEOUT` / `lock_wait_timeout` before lock-heavy DDL. |
| `SQL-010` | `error` | `high`/`critical` | `GRANT ALL`, `GRANT ... TO PUBLIC`, `DISABLE TRIGGER ALL`, `NOCHECK CONSTRAINT ALL`, `FOREIGN_KEY_CHECKS = 0`, `session_replication_role`. |
| `SQL-011` | `error` | `high`/`medium` | Destructive ORM migration calls: EF Core (`Up()` skips `Down()`), Alembic (`upgrade()` skips `downgrade()`), Prisma, and Drizzle. |
| `SQL-012` | `error` | `critical`/`high`/`medium` | Liquibase XML/YAML destructive changes, unscoped `<delete>`, missing `<rollback>`, embedded `<sql>`, and XML `DOCTYPE`/`ENTITY` (XXE). |
| `SQL-013` | `error` | `critical` | Hardcoded database credentials, connection string passwords, URI secrets, or tokens (always masked as `[REDACTED]`). |
| `SQL-014` | `warning` | `medium` | Non-idempotent `CREATE TABLE` (missing `IF NOT EXISTS` or T-SQL `OBJECT_ID` guard) and `SELECT *` in views. |

## Configuration (`.datadock-policy.json`)

```json
{
  "dialect": "auto",
  "failOn": "error",
  "strict": false,
  "requireRollbackInLiquibase": true,
  "requireLockTimeout": true,
  "allowDropInUndo": false,
  "disableRules": [],
  "ruleSeverities": {
    "SQL-014": "error"
  },
  "ignorePaths": ["db/archive/**"]
}
```

Legacy keys (`defaultDialect`, `ignoredRules`, `ignoredPaths`) are also supported for drop-in compatibility with `.datadock-policy.json` files shared across the DataDock Suite.

## DataDock Suite

Use the same 14 deterministic migration safety rules across your IDE and CI/CD pipelines:

- **JetBrains IDEs (`M8`)**: [DataDock SQL Migration Guard (#37716)](https://plugins.jetbrains.com/plugin/37716)
- **VS Code / Open VSX (`M31`)**: DataDock SQL Migration Safety Guard (`datadock-labs.sql-migration-safety-guard`)
- **Azure DevOps Pipelines (`M42`)**: DataDock SQL & DB Migration Safety Gate (`datadock-labs.sql-migration-safety-gate`)
- **GitHub Actions (`M46`)**: SQL & DB Migration Safety Gate (`datadock-labs/sql-migration-safety-gate`)

## Privacy & Security

This action runs 100% locally inside your runner with zero network egress, zero telemetry, and zero PII collection.

- Privacy policy: https://datadock-labs.github.io/privacy/github-sql-migration-gate.html

## License

MIT — Copyright (c) 2026 DataDock Labs.
