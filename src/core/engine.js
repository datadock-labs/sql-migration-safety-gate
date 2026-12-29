import path from 'node:path';
import { shouldFailGate } from './config.js';
import { classifyFile } from './sqlParser.js';
import {
  scanAlembicFile,
  scanEfCoreFile,
  scanLiquibaseXmlFile,
  scanLiquibaseYamlFile,
  scanOrmJsFile,
  scanSqlFile,
} from './rules.js';
import {
  normalizeRiskSeverity,
  readTextSafe,
  redactSecretValue,
  riskSeverityRank,
  riskToGateSeverity,
  sha256Hex,
  walkFiles,
} from './utils.js';

export const TOOL_NAME = 'SQL & DB Migration Safety Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/sql-migration-safety-gate';
export const PRIVACY_URI = 'https://datadock-labs.github.io/privacy/github-sql-migration-gate.html';

export const ALL_RULES = [
  { id: 'SQL-001', category: 'destructive-ddl', defaultSeverity: 'error', defaultRisk: 'critical', title: 'Destructive DROP TABLE / DATABASE / SCHEMA', description: 'Detects DROP TABLE, DROP DATABASE, or DROP SCHEMA statements in migrations that risk irreversible data loss.' },
  { id: 'SQL-002', category: 'destructive-ddl', defaultSeverity: 'error', defaultRisk: 'critical', title: 'TRUNCATE TABLE in Migration', description: 'Detects TRUNCATE statements that irreversibly remove all rows from a table during automated migrations.' },
  { id: 'SQL-003', category: 'destructive-dml', defaultSeverity: 'error', defaultRisk: 'critical', title: 'DELETE or UPDATE Without WHERE', description: 'Detects unscoped DELETE or UPDATE statements missing a WHERE clause.' },
  { id: 'SQL-004', category: 'destructive-ddl', defaultSeverity: 'error', defaultRisk: 'high', title: 'ALTER TABLE DROP COLUMN', description: 'Detects column removals that destroy data and break older running application instances.' },
  { id: 'SQL-005', category: 'availability', defaultSeverity: 'error', defaultRisk: 'high', title: 'ADD COLUMN NOT NULL Without DEFAULT', description: 'Detects adding a NOT NULL column without a DEFAULT or auto-generated value, causing failures or full-table locks.' },
  { id: 'SQL-006', category: 'availability', defaultSeverity: 'error', defaultRisk: 'high', title: 'Blocking CREATE / DROP INDEX', description: 'Detects CREATE INDEX or DROP INDEX missing CONCURRENTLY (PG), ONLINE = ON (T-SQL), or ALGORITHM=INPLACE, LOCK=NONE (MySQL).' },
  { id: 'SQL-007', category: 'table-rewrite', defaultSeverity: 'error', defaultRisk: 'high', title: 'ALTER COLUMN TYPE / Table Rewrite', description: 'Detects ALTER COLUMN TYPE / MODIFY COLUMN statements that can rewrite large tables under exclusive locks.' },
  { id: 'SQL-008', category: 'breaking-change', defaultSeverity: 'warning', defaultRisk: 'medium', title: 'RENAME TABLE / COLUMN / sp_rename', description: 'Detects object renames that break live queries during zero-downtime rolling deployments.' },
  { id: 'SQL-009', category: 'availability', defaultSeverity: 'warning', defaultRisk: 'medium', title: 'Missing lock_timeout Before Lock-Heavy DDL', description: 'Detects lock-heavy DDL statements without a preceding lock_timeout / LOCK_TIMEOUT / lock_wait_timeout safeguard.' },
  { id: 'SQL-010', category: 'privilege-integrity', defaultSeverity: 'error', defaultRisk: 'high', title: 'Privilege Escalation or Integrity Bypass', description: 'Detects GRANT ALL, GRANT ... TO PUBLIC, DISABLE TRIGGER ALL, NOCHECK CONSTRAINT ALL, or disabled foreign key checks.' },
  { id: 'SQL-011', category: 'orm-migration', defaultSeverity: 'error', defaultRisk: 'high', title: 'Destructive ORM Migration', description: 'Detects destructive EF Core (DropTable/DropColumn/Sql), Alembic (op.drop_table/op.drop_column/op.execute), Prisma, or Drizzle migration calls.' },
  { id: 'SQL-012', category: 'liquibase', defaultSeverity: 'error', defaultRisk: 'high', title: 'Liquibase Destructive ChangeSet or XXE', description: 'Detects destructive Liquibase XML/YAML changes, missing <rollback>, unscoped <delete>, and forbidden XML DOCTYPE/ENTITY (XXE).' },
  { id: 'SQL-013', category: 'secrets', defaultSeverity: 'error', defaultRisk: 'critical', title: 'Hardcoded Database Credentials', description: 'Detects literal passwords, connection strings, URI credentials, or tokens in migration files (always masked as [REDACTED]).' },
  { id: 'SQL-014', category: 'idempotency', defaultSeverity: 'warning', defaultRisk: 'medium', title: 'Non-Idempotent CREATE TABLE or SELECT * View', description: 'Detects CREATE TABLE without IF NOT EXISTS (or T-SQL OBJECT_ID guard) and views using SELECT *.' },
];

export function computeSafetyScore(counts) {
  const penalty =
    (counts.critical * 25) +
    (counts.high * 12) +
    (counts.medium * 4) +
    (counts.low * 1);
  return Math.max(0, 100 - penalty);
}

function applySeverityOverride(ruleId, baseRisk, config) {
  const override = config.ruleSeverities?.[ruleId];
  if (!override) {
    const risk = normalizeRiskSeverity(baseRisk);
    return { skipped: false, riskSeverity: risk, severity: riskToGateSeverity(risk) };
  }
  if (override === 'off') {
    return { skipped: true, riskSeverity: null, severity: null };
  }
  if (override === 'error') {
    const risk = riskSeverityRank(baseRisk) >= riskSeverityRank('high') ? normalizeRiskSeverity(baseRisk) : 'high';
    return { skipped: false, riskSeverity: risk, severity: 'error' };
  }
  if (override === 'warning') {
    const risk = riskSeverityRank(baseRisk) <= riskSeverityRank('medium') ? normalizeRiskSeverity(baseRisk) : 'medium';
    return { skipped: false, riskSeverity: risk, severity: 'warning' };
  }
  const risk = normalizeRiskSeverity(override);
  return { skipped: false, riskSeverity: risk, severity: riskToGateSeverity(risk) };
}

function sortFindings(findings) {
  return [...findings].sort((a, b) => (
    riskSeverityRank(b.riskSeverity) - riskSeverityRank(a.riskSeverity) ||
    String(a.ruleId).localeCompare(String(b.ruleId)) ||
    String(a.file).localeCompare(String(b.file)) ||
    (Number(a.line || 0) - Number(b.line || 0)) ||
    String(a.message).localeCompare(String(b.message))
  ));
}

export function scanDirectory(targetPath, config = {}) {
  const start = Date.now();
  const resolvedTarget = path.resolve(targetPath || process.cwd());
  const files = walkFiles(resolvedTarget, config.ignorePaths || []);

  const rawFindings = [];
  const enginesSeen = new Set();
  const dialectsSeen = new Set();
  let migrationFilesScanned = 0;

  for (const entry of files) {
    const content = readTextSafe(entry.absPath);
    if (content === null) continue;
    const kind = classifyFile(entry.relPath, content);
    if (!kind) continue;

    migrationFilesScanned += 1;
    enginesSeen.add(kind);

    if (kind === 'sql') {
      const detected = scanSqlFile(entry.relPath, content, config, config.dialect || 'auto', rawFindings);
      dialectsSeen.add(detected);
    } else if (kind === 'efcore') {
      scanEfCoreFile(entry.relPath, content, config, rawFindings);
    } else if (kind === 'alembic') {
      scanAlembicFile(entry.relPath, content, config, rawFindings);
    } else if (kind === 'orm-js') {
      scanOrmJsFile(entry.relPath, content, config, rawFindings);
    } else if (kind === 'liquibase-xml') {
      scanLiquibaseXmlFile(entry.relPath, content, config, rawFindings);
    } else if (kind === 'liquibase-yaml') {
      scanLiquibaseYamlFile(entry.relPath, content, config, rawFindings);
    }
  }

  return {
    targetPath: resolvedTarget,
    filesScanned: files.length,
    migrationFilesScanned,
    enginesDetected: [...enginesSeen].sort(),
    dialectsDetected: [...dialectsSeen].sort(),
    rawFindings,
    durationMs: Date.now() - start,
  };
}

export function runPolicyGate(scanResult, config = {}) {
  const disabledSet = new Set((config.disableRules || []).map((r) => String(r).toUpperCase()));
  const processed = [];

  for (const raw of scanResult.rawFindings || []) {
    const ruleId = String(raw.ruleId || '').toUpperCase();
    if (disabledSet.has(ruleId)) continue;

    const mapped = applySeverityOverride(ruleId, raw.ruleSeverity || 'medium', config);
    if (mapped.skipped) continue;

    processed.push({
      ruleId,
      category: raw.category || 'sql-safety',
      severity: mapped.severity,
      riskSeverity: mapped.riskSeverity,
      file: raw.file,
      line: Number.isInteger(raw.line) && raw.line > 0 ? raw.line : 1,
      message: redactSecretValue(String(raw.message || '')),
      remediation: redactSecretValue(String(raw.remediation || '')),
      ...(raw.dialect ? { dialect: raw.dialect } : {}),
      ...(raw.engine ? { engine: raw.engine } : {}),
    });
  }

  const findings = sortFindings(processed);
  const counts = {
    total: findings.length,
    errors: 0,
    warnings: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    filesScanned: scanResult.filesScanned ?? 0,
    migrationFilesScanned: scanResult.migrationFilesScanned ?? 0,
  };

  for (const f of findings) {
    if (f.severity === 'error') counts.errors += 1;
    else counts.warnings += 1;
    if (f.riskSeverity === 'critical') counts.critical += 1;
    else if (f.riskSeverity === 'high') counts.high += 1;
    else if (f.riskSeverity === 'medium') counts.medium += 1;
    else counts.low += 1;
  }

  const failOn = config.failOn || 'error';
  const strict = Boolean(config.strict);
  const failed = shouldFailGate({
    errors: counts.errors,
    warnings: counts.warnings,
    critical: counts.critical,
    high: counts.high,
    medium: counts.medium,
    failOn,
    strict,
  });

  const safetyScore = computeSafetyScore(counts);
  const rulesEvaluated = ALL_RULES
    .filter((r) => !disabledSet.has(r.id) && config.ruleSeverities?.[r.id] !== 'off')
    .map((r) => r.id);

  const summarySha256 = sha256Hex(JSON.stringify({
    dialect: config.dialect || 'auto',
    failOn,
    strict,
    counts: {
      total: counts.total,
      errors: counts.errors,
      warnings: counts.warnings,
      critical: counts.critical,
      high: counts.high,
      medium: counts.medium,
      low: counts.low,
    },
    findings,
  }));

  return {
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
      privacyUri: PRIVACY_URI,
    },
    status: failed ? 'fail' : 'pass',
    failed,
    failOn,
    strict,
    dialect: config.dialect || 'auto',
    dialectsDetected: scanResult.dialectsDetected || [],
    enginesDetected: scanResult.enginesDetected || [],
    safetyScore,
    externalEgress: false,
    piiCollected: false,
    rulesEvaluated,
    counts,
    findings,
    summarySha256,
    durationMs: scanResult.durationMs ?? 0,
  };
}
