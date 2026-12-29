import {
  getLineNumber,
  isPlaceholderSecret,
  redactSecretValue,
} from './utils.js';
import {
  stripSqlCommentsAndStrings,
  splitSqlStatements,
  splitTopLevelCommas,
  extractDynamicSqlLiterals,
  detectDialect,
  isFlywayUndoFile,
} from './sqlParser.js';

const DROP_NON_COLUMN_RE = /^(?:CONSTRAINT|INDEX|KEY|FOREIGN\s+KEY|PRIMARY\s+KEY|UNIQUE|CHECK|DEFAULT|PARTITION|POLICY|TRIGGER|RULE|STATISTICS)\b/i;
const ADD_NON_COLUMN_RE = /^(?:CONSTRAINT|INDEX|KEY|FOREIGN\s+KEY|PRIMARY\s+KEY|UNIQUE|CHECK|FULLTEXT|SPATIAL|PARTITION|PERIOD|ROW\s+POLICY)\b/i;

function makeFinding(ruleId, ruleSeverity, file, line, message, remediation, extra = {}) {
  return {
    ruleId,
    category: extra.category || 'sql-safety',
    ruleSeverity,
    file,
    line: Number.isInteger(line) && line > 0 ? line : 1,
    message: redactSecretValue(message),
    remediation: redactSecretValue(remediation),
    ...(extra.dialect ? { dialect: extra.dialect } : {}),
    ...(extra.engine ? { engine: extra.engine } : {}),
  };
}

function isTempTableName(name) {
  const clean = String(name || '').trim().replace(/^["`\[]|["`\]]$/g, '');
  return clean.startsWith('#');
}

function hasNonBlockingIndexOption(maskedStmt) {
  if (/\bCONCURRENTLY\b/i.test(maskedStmt)) return true;
  if (/\bONLINE\s*=\s*ON\b/i.test(maskedStmt)) return true;
  if (/\bALGORITHM\s*=\s*INPLACE\b/i.test(maskedStmt) && /\bLOCK\s*=\s*NONE\b/i.test(maskedStmt)) return true;
  return false;
}

function isLockTimeoutStatement(maskedStmt) {
  return /\bSET\s+(?:(?:LOCAL|SESSION|GLOBAL)\s+)?(?:lock_timeout|LOCK_TIMEOUT|lock_wait_timeout|innodb_lock_wait_timeout)\b/i.test(maskedStmt);
}

function isLockHeavyDdl(maskedStmt) {
  if (/^\s*ALTER\s+TABLE\b/i.test(maskedStmt)) return true;
  if (/^\s*REINDEX\b/i.test(maskedStmt)) return true;
  if (/^\s*CLUSTER\b/i.test(maskedStmt)) return true;
  if (/^\s*VACUUM\s+FULL\b/i.test(maskedStmt)) return true;
  if (/^\s*LOCK\s+TABLES?\b/i.test(maskedStmt)) return true;
  if (/^\s*(?:CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX)\b/i.test(maskedStmt) && !hasNonBlockingIndexOption(maskedStmt)) {
    return true;
  }
  return false;
}

function stripLeadingControlPrefix(maskedStmt) {
  return maskedStmt.replace(/^\s*(?:BEGIN\s+(?:TRY|TRAN(?:SACTION)?|WORK)?|COMMIT|DO\s+\$\w*\$)\s*/i, '');
}

export function checkCredentialsInText(relPath, content, findings, engine) {
  const lines = String(content || '').split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineNum = idx + 1;
    const line = lines[idx];
    if (!line || line.length > 4096) continue;

    let matched = false;

    // 1. Embedded URI credentials: postgres://user:pass@host, mysql://..., sqlserver://...
    const uriRe = /\b(?:postgres(?:ql)?|mysql|mariadb|sqlserver|mssql|oracle|mongodb(?:\+srv)?|redis):\/\/[^:\s'"`]+:([^@\s'"`]+)@/gi;
    let m;
    while ((m = uriRe.exec(line)) !== null) {
      if (!isPlaceholderSecret(m[1])) {
        findings.push(makeFinding(
          'SQL-013',
          'critical',
          relPath,
          lineNum,
          'Hardcoded database credentials detected in connection URI (password=[REDACTED]).',
          'Remove embedded credentials from migration files and inject them via GitHub Actions Secrets or a secret manager.',
          { category: 'secrets', engine },
        ));
        matched = true;
        break;
      }
    }
    if (matched) continue;

    // 2. Connection string Password=/Pwd=/AccountKey=/SharedAccessKey=/ClientSecret=
    const connRe = /\b(?:Password|Pwd|AccountKey|SharedAccessKey|ClientSecret)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^;\s"']+))/gi;
    while ((m = connRe.exec(line)) !== null) {
      const val = m[1] ?? m[2] ?? m[3] ?? '';
      if (!isPlaceholderSecret(val) && val.length >= 4) {
        findings.push(makeFinding(
          'SQL-013',
          'critical',
          relPath,
          lineNum,
          'Hardcoded password or key detected in connection string (value=[REDACTED]).',
          'Move credentials out of source control into GitHub Actions Secrets, OIDC workload identity, or a secret manager.',
          { category: 'secrets', engine },
        ));
        matched = true;
        break;
      }
    }
    if (matched) continue;

    // 3. SQL user/login password statements: IDENTIFIED BY '...', WITH PASSWORD '...'
    const sqlPwdRe = /\b(?:IDENTIFIED\s+BY|WITH\s+PASSWORD\s*=?)\s*(?:'((?:''|[^'])*)'|"((?:""|[^"])*)")/gi;
    while ((m = sqlPwdRe.exec(line)) !== null) {
      const val = m[1] ?? m[2] ?? '';
      if (!isPlaceholderSecret(val) && val.length >= 4) {
        findings.push(makeFinding(
          'SQL-013',
          'critical',
          relPath,
          lineNum,
          'Hardcoded database user password detected in SQL statement (password=[REDACTED]).',
          'Use environment/placeholder substitution (e.g., Flyway placeholder or IAM database auth) instead of literal passwords.',
          { category: 'secrets', engine },
        ));
        matched = true;
        break;
      }
    }
    if (matched) continue;

    // 4. High-confidence cloud/VCS/API token prefixes
    const tokenRe = /\b(?:ghp|gho|ghu|ghs|ghr|glpat|AKIA|ASIA|xox[baprs])[-_A-Za-z0-9]{12,}\b|\bsk-[A-Za-z0-9_-]{16,}\b/;
    if (tokenRe.test(line)) {
      findings.push(makeFinding(
        'SQL-013',
        'critical',
        relPath,
        lineNum,
        'Hardcoded token or API key detected in migration file (token=[REDACTED]).',
        'Revoke the exposed token immediately and store secrets outside version control.',
        { category: 'secrets', engine },
      ));
    }
  }
}

function checkAddNotNullWithoutDefault(tableName, spec, line, emitRule) {
  const colNameMatch = /^([A-Za-z0-9_"`\[\]]+)/.exec(spec);
  const colName = colNameMatch ? colNameMatch[1] : 'column';
  if (!/\bNOT\s+NULL\b/i.test(spec)) return;
  if (/\b(?:DEFAULT|IDENTITY|AUTO_INCREMENT|SERIAL|BIGSERIAL|SMALLSERIAL|GENERATED)\b/i.test(spec)) return;
  if (/\bAS\s*\(/i.test(spec)) return;
  emitRule(
    'SQL-005',
    'high',
    line,
    `ALTER TABLE ${tableName} adds NOT NULL column ${colName} without a DEFAULT value.`,
    'Add the column as nullable first, backfill rows in batches, then apply NOT NULL (or provide a safe constant DEFAULT).',
    { category: 'availability' },
  );
}

export function checkSqlStatements(relPath, rawSql, dialect, policy, findings, options = {}) {
  const engine = options.engine || 'sql';
  const baseLineOffset = options.baseLineOffset || 0;
  const allowDrop = Boolean(options.allowDrop || (policy.allowDropInUndo && isFlywayUndoFile(relPath)));
  const checkLockTimeout = options.checkLockTimeout !== false && policy.requireLockTimeout !== false;
  const ruleOverride = options.ruleOverride || null;

  const fullMasked = stripSqlCommentsAndStrings(rawSql);
  const statements = splitSqlStatements(rawSql);
  let hasLockTimeout = false;
  let reportedMissingLockTimeout = false;

  const emitRule = (ruleId, ruleSeverity, stmtLine, msg, rem, extra = {}) => {
    const finalRule = ruleOverride || ruleId;
    findings.push(makeFinding(finalRule, ruleSeverity, relPath, stmtLine + baseLineOffset, msg, rem, {
      dialect,
      engine,
      ...extra,
    }));
  };

  for (const stmt of statements) {
    const mStmt = stmt.masked;
    const body = stripLeadingControlPrefix(mStmt);

    if (isLockTimeoutStatement(mStmt)) {
      hasLockTimeout = true;
    }

    // SQL-009: Missing lock_timeout before lock-heavy DDL
    if (checkLockTimeout && !hasLockTimeout && !reportedMissingLockTimeout && isLockHeavyDdl(body)) {
      emitRule(
        'SQL-009',
        'medium',
        stmt.line,
        'Lock-heavy DDL executed without setting lock_timeout / LOCK_TIMEOUT / lock_wait_timeout beforehand.',
        "Set a short lock timeout before DDL (PG: SET lock_timeout = '2s'; T-SQL: SET LOCK_TIMEOUT 2000; MySQL: SET SESSION lock_wait_timeout = 2).",
        { category: 'availability' },
      );
      reportedMissingLockTimeout = true;
    }

    // SQL-001: DROP TABLE / DROP DATABASE / DROP SCHEMA
    const dropRe = /\bDROP\s+(TABLE|DATABASE|SCHEMA)\s+(?:IF\s+EXISTS\s+)?([#A-Za-z0-9_."`\[\]]+)/gi;
    let dm;
    while ((dm = dropRe.exec(mStmt)) !== null) {
      const targetKind = dm[1].toUpperCase();
      const targetName = dm[2];
      if (targetKind === 'TABLE' && (isTempTableName(targetName) || /\bDROP\s+TEMPORARY\s+TABLE\b/i.test(mStmt))) {
        continue;
      }
      if (!allowDrop) {
        const line = stmt.line + getLineNumber(mStmt, dm.index) - 1;
        emitRule(
          'SQL-001',
          'critical',
          line,
          `Destructive DROP ${targetKind} (${targetName}) detected in migration.`,
          'Use an expand-and-contract migration pattern: stop reading/writing the object in code first, archive with backup, and drop in a guarded follow-up release.',
          { category: 'destructive-ddl' },
        );
      }
    }

    // SQL-002: TRUNCATE TABLE
    const truncRe = /\bTRUNCATE\s+TABLE\s+([#A-Za-z0-9_."`\[\]]+)/gi;
    let tm;
    let matchedTrunc = false;
    while ((tm = truncRe.exec(mStmt)) !== null) {
      matchedTrunc = true;
      if (!allowDrop) {
        const line = stmt.line + getLineNumber(mStmt, tm.index) - 1;
        emitRule(
          'SQL-002',
          'critical',
          line,
          `Destructive TRUNCATE TABLE (${tm[1]}) detected in migration.`,
          'Avoid TRUNCATE in automated migrations; prefer targeted batched DELETE statements with a WHERE clause or archive before cleanup.',
          { category: 'destructive-ddl' },
        );
      }
    }
    if (!matchedTrunc && !allowDrop) {
      const pgTrunc = /^\s*TRUNCATE\s+(?:ONLY\s+)?([#A-Za-z0-9_."`\[\]]+)/i.exec(body);
      if (pgTrunc && !/^(?:TABLE|DATABASE|SCHEMA)$/i.test(pgTrunc[1])) {
        emitRule(
          'SQL-002',
          'critical',
          stmt.line,
          `Destructive TRUNCATE (${pgTrunc[1]}) detected in migration.`,
          'Avoid TRUNCATE in automated migrations; verify backup and use scoped DELETE with WHERE instead.',
          { category: 'destructive-ddl' },
        );
      }
    }

    // SQL-003: DELETE / UPDATE without WHERE
    const isDeleteStart = /^\s*(?:WITH\b[\s\S]*?)?\bDELETE\s+(?:TOP\s*\([^)]*\)\s+)?(?:FROM\s+)?([A-Za-z0-9_."`\[\]]+)/i.exec(body);
    if (isDeleteStart && !/^\s*(?:ALTER|CREATE|INSERT|SELECT|GRANT|REVOKE|MERGE)\b/i.test(body)) {
      const afterKw = body.slice(isDeleteStart.index + isDeleteStart[0].length);
      if (!/\bWHERE\b/i.test(afterKw)) {
        const line = stmt.line + getLineNumber(body, isDeleteStart.index) - 1;
        emitRule(
          'SQL-003',
          'critical',
          line,
          `DELETE statement on ${isDeleteStart[1]} has no WHERE clause.`,
          'Add an explicit WHERE clause (and batch large deletes) to prevent wiping the entire table.',
          { category: 'destructive-dml' },
        );
      }
    } else {
      const isUpdateStart = /^\s*(?:WITH\b[\s\S]*?)?\bUPDATE\s+(?:TOP\s*\([^)]*\)\s+)?(?:ONLY\s+)?([A-Za-z0-9_."`\[\]]+)\s+SET\b/i.exec(body);
      if (isUpdateStart && !/^\s*(?:ALTER|CREATE|INSERT|SELECT|GRANT|REVOKE|TRIGGER|MERGE)\b/i.test(body)) {
        const afterKw = body.slice(isUpdateStart.index + isUpdateStart[0].length);
        if (!/\bWHERE\b/i.test(afterKw)) {
          const line = stmt.line + getLineNumber(body, isUpdateStart.index) - 1;
          emitRule(
            'SQL-003',
            'critical',
            line,
            `UPDATE statement on ${isUpdateStart[1]} has no WHERE clause.`,
            'Add an explicit WHERE clause to scope the UPDATE and avoid rewriting every row.',
            { category: 'destructive-dml' },
          );
        }
      }
    }

    // ALTER TABLE action-level checks: SQL-004, SQL-005, SQL-007, SQL-008, SQL-010
    const alterMatch = /^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([#A-Za-z0-9_."`\[\]]+)\s+([\s\S]+)$/i.exec(body);
    if (alterMatch) {
      const tableName = alterMatch[1];
      const actionStart = alterMatch[0].indexOf(alterMatch[2]);
      const actions = splitTopLevelCommas(alterMatch[2]);
      let inBareAddColumns = false;

      for (const act of actions) {
        const rawAct = act.text;
        const trimOffset = rawAct.search(/\S/);
        if (trimOffset === -1) continue;
        const trimmed = rawAct.slice(trimOffset).trimEnd();
        const actLine = stmt.line + getLineNumber(body, actionStart + act.offset + trimOffset) - 1;

        // SQL-004: DROP COLUMN
        const dropCol = /^DROP\s+COLUMN\s+(?:IF\s+EXISTS\s+)?([A-Za-z0-9_."`\[\]]+)/i.exec(trimmed);
        if (dropCol) {
          inBareAddColumns = false;
          emitRule(
            'SQL-004',
            'high',
            actLine,
            `ALTER TABLE ${tableName} DROP COLUMN ${dropCol[1]} removes data and may break older app versions.`,
            'Deprecate the column in application code first (expand-and-contract), verify zero reads/writes, then drop in a later migration.',
            { category: 'destructive-ddl' },
          );
          continue;
        }
        const bareDrop = /^DROP\s+(?:IF\s+EXISTS\s+)?([A-Za-z0-9_."`\[\]]+)/i.exec(trimmed);
        if (bareDrop && !DROP_NON_COLUMN_RE.test(trimmed.slice(5).trim())) {
          inBareAddColumns = false;
          emitRule(
            'SQL-004',
            'high',
            actLine,
            `ALTER TABLE ${tableName} DROP ${bareDrop[1]} may remove a column destructively.`,
            'Use expand-and-contract deployment or explicitly qualify DROP CONSTRAINT/INDEX if removing metadata only.',
            { category: 'destructive-ddl' },
          );
          continue;
        }

        // SQL-005: ADD COLUMN ... NOT NULL without DEFAULT
        const addMatch = /^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([\s\S]+)$/i.exec(trimmed);
        if (addMatch) {
          const spec = addMatch[1].trim();
          if (ADD_NON_COLUMN_RE.test(spec)) {
            inBareAddColumns = false;
          } else {
            inBareAddColumns = !/^COLUMN\b/i.test(trimmed.slice(4).trim());
            checkAddNotNullWithoutDefault(tableName, spec, actLine, emitRule);
          }
          continue;
        }
        if (inBareAddColumns && !/^(?:ALTER|MODIFY|CHANGE|RENAME|DROP|DISABLE|ENABLE|NOCHECK|CHECK|SET|RESET|OWNER|ATTACH|DETACH)\b/i.test(trimmed)) {
          checkAddNotNullWithoutDefault(tableName, trimmed, actLine, emitRule);
          continue;
        }
        inBareAddColumns = false;

        // SQL-007: ALTER COLUMN ... TYPE / T-SQL ALTER COLUMN / MySQL MODIFY/CHANGE COLUMN
        if (/^ALTER\s+(?:COLUMN\s+)?[A-Za-z0-9_."`\[\]]+\s+(?:SET\s+DATA\s+)?TYPE\b/i.test(trimmed)) {
          emitRule(
            'SQL-007',
            'high',
            actLine,
            `ALTER TABLE ${tableName} changes column type and can trigger a blocking table rewrite.`,
            'Use expand-and-contract: add a new column with the target type, dual-write and backfill in batches, then swap references.',
            { category: 'table-rewrite' },
          );
          continue;
        }
        if (/^ALTER\s+COLUMN\s+[A-Za-z0-9_."`\[\]]+\s+(?!(?:SET\s+DEFAULT|DROP\s+DEFAULT|DROP\s+NOT\s+NULL|SET\s+STATISTICS|SET\s+STORAGE)\b)[A-Za-z_]/i.test(trimmed)) {
          emitRule(
            'SQL-007',
            'high',
            actLine,
            `ALTER TABLE ${tableName} modifies column definition and may lock or rewrite rows.`,
            'Verify whether the type/nullability change is metadata-only in your DB engine; otherwise use expand-and-contract.',
            { category: 'table-rewrite' },
          );
          continue;
        }
        if (/^(?:MODIFY|CHANGE)\s+(?:COLUMN\s+)?[A-Za-z0-9_."`\[\]]+/i.test(trimmed)) {
          emitRule(
            'SQL-007',
            'high',
            actLine,
            `ALTER TABLE ${tableName} MODIFY/CHANGE COLUMN may rewrite the table or block writes.`,
            'Specify ALGORITHM=INPLACE, LOCK=NONE where supported, or use an online schema change tool / expand-and-contract.',
            { category: 'table-rewrite' },
          );
          continue;
        }

        // SQL-008: RENAME TO / RENAME COLUMN
        if (/^RENAME\s+(?:COLUMN\s+|TO\b|INDEX\b)/i.test(trimmed)) {
          emitRule(
            'SQL-008',
            'medium',
            actLine,
            `ALTER TABLE ${tableName} performs a rename which breaks running application instances during rolling deploys.`,
            'Add the new table/column name, dual-write and migrate traffic, then remove the old name in a follow-up release.',
            { category: 'breaking-change' },
          );
          continue;
        }

        // SQL-010: DISABLE TRIGGER ALL / NOCHECK CONSTRAINT ALL
        if (/^DISABLE\s+TRIGGER\s+ALL\b/i.test(trimmed)) {
          emitRule(
            'SQL-010',
            'high',
            actLine,
            `ALTER TABLE ${tableName} DISABLE TRIGGER ALL bypasses integrity and audit triggers.`,
            'Disable only the specific trigger needed with documented rollback, or perform the change without disabling triggers.',
            { category: 'privilege-integrity' },
          );
          continue;
        }
        if (/^NOCHECK\s+CONSTRAINT\s+ALL\b/i.test(trimmed)) {
          emitRule(
            'SQL-010',
            'high',
            actLine,
            `ALTER TABLE ${tableName} NOCHECK CONSTRAINT ALL disables relational integrity enforcement.`,
            'Keep constraints enabled or re-validate with WITH CHECK CHECK CONSTRAINT in the same transactional rollout.',
            { category: 'privilege-integrity' },
          );
        }
      }
    }

    // SQL-006: CREATE INDEX / DROP INDEX without non-blocking option
    const idxMatch = /^\s*(CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX)\b/i.exec(body);
    if (idxMatch && !hasNonBlockingIndexOption(mStmt)) {
      const kind = idxMatch[1].replace(/\s+/g, ' ').toUpperCase();
      let rem = 'PG: use CONCURRENTLY; T-SQL: add WITH (ONLINE = ON); MySQL: add ALGORITHM=INPLACE, LOCK=NONE.';
      if (dialect === 'postgres') rem = 'Use PostgreSQL non-blocking index DDL (CREATE/DROP INDEX CONCURRENTLY) outside a transaction block.';
      else if (dialect === 'tsql') rem = 'Add WITH (ONLINE = ON) on SQL Server Enterprise/Azure SQL to avoid blocking table locks.';
      else if (dialect === 'mysql') rem = 'Add ALGORITHM=INPLACE, LOCK=NONE on MySQL InnoDB to avoid write blocking.';
      emitRule(
        'SQL-006',
        'high',
        stmt.line,
        `${kind} runs without a non-blocking option (CONCURRENTLY / ONLINE = ON / ALGORITHM=INPLACE, LOCK=NONE).`,
        rem,
        { category: 'availability' },
      );
    }

    // SQL-008: MySQL RENAME TABLE / T-SQL sp_rename
    if (/^\s*RENAME\s+TABLE\b/i.test(body)) {
      emitRule(
        'SQL-008',
        'medium',
        stmt.line,
        'RENAME TABLE breaks running application queries during zero-downtime deployments.',
        'Use expand-and-contract (create new table or view alias, backfill, cut over, drop later).',
        { category: 'breaking-change' },
      );
    }
    const spRename = /\b(?:EXEC(?:UTE)?\s+)?(?:\[?dbo\]?\.)?\[?sp_rename\]?\b/i.exec(mStmt);
    if (spRename) {
      const line = stmt.line + getLineNumber(mStmt, spRename.index) - 1;
      emitRule(
        'SQL-008',
        'medium',
        line,
        'sp_rename renames a database object and can break running apps, views, and stored procedures.',
        'Prefer expand-and-contract with a synonym/view compatibility layer before removing the old name.',
        { category: 'breaking-change' },
      );
    }

    // SQL-010: GRANT ALL / GRANT ... TO PUBLIC / FOREIGN_KEY_CHECKS = 0 / session_replication_role
    if (/\bGRANT\s+ALL\b/i.test(mStmt)) {
      const isPublic = /\bTO\s+PUBLIC\b/i.test(mStmt);
      emitRule(
        'SQL-010',
        isPublic ? 'critical' : 'high',
        stmt.line,
        isPublic
          ? 'GRANT ALL ... TO PUBLIC grants unrestricted privileges to every database role.'
          : 'GRANT ALL grants overly broad privileges instead of least-privilege access.',
        'Grant only the minimum required privileges (e.g., SELECT, INSERT, UPDATE) to a dedicated application role.',
        { category: 'privilege-integrity' },
      );
    } else if (/\bGRANT\b[\s\S]+\bTO\s+PUBLIC\b/i.test(mStmt)) {
      emitRule(
        'SQL-010',
        'high',
        stmt.line,
        'GRANT privilege TO PUBLIC exposes database access to all roles.',
        'Assign explicit roles and follow least-privilege principles instead of granting to PUBLIC.',
        { category: 'privilege-integrity' },
      );
    }
    if (/\bSET\s+(?:(?:SESSION|GLOBAL)\s+)?FOREIGN_KEY_CHECKS\s*=\s*0\b/i.test(mStmt)) {
      emitRule(
        'SQL-010',
        'high',
        stmt.line,
        'FOREIGN_KEY_CHECKS = 0 disables referential integrity validation.',
        'Keep foreign key checks enabled or load rows in parent-before-child order.',
        { category: 'privilege-integrity' },
      );
    }
    if (/\bSET\s+(?:LOCAL\s+|SESSION\s+)?session_replication_role\s*=/i.test(stmt.raw)) {
      emitRule(
        'SQL-010',
        'high',
        stmt.line,
        'Changing session_replication_role can bypass triggers and foreign key constraints.',
        'Avoid overriding session_replication_role in application migrations.',
        { category: 'privilege-integrity' },
      );
    }

    // SQL-014: Non-idempotent CREATE TABLE without IF NOT EXISTS & SELECT * in views
    const createTable = /^\s*CREATE\s+(?:GLOBAL\s+|LOCAL\s+)?(TEMP(?:ORARY)?\s+)?TABLE\s+(?!IF\s+NOT\s+EXISTS\b)([#A-Za-z0-9_."`\[\]]+)/i.exec(body);
    if (createTable && !createTable[1] && !isTempTableName(createTable[2])) {
      const prevWindow = fullMasked.slice(
        Math.max(0, stmt.startOffset - 220),
        stmt.startOffset + mStmt.indexOf(createTable[0]) + 1,
      );
      const hasTsqlGuard = /\bIF\s+(?:OBJECT_ID\s*\([^)]+\)\s+IS\s+NULL|NOT\s+EXISTS\s*\(\s*SELECT\b[\s\S]{0,160}\b(?:INFORMATION_SCHEMA\.TABLES|sys\.tables|sys\.objects)\b)/i.test(prevWindow);
      if (!hasTsqlGuard) {
        emitRule(
          'SQL-014',
          'medium',
          stmt.line,
          `CREATE TABLE ${createTable[2]} omits IF NOT EXISTS and is not idempotent.`,
          "Use CREATE TABLE IF NOT EXISTS (PG/MySQL) or IF OBJECT_ID(..., 'U') IS NULL (T-SQL) for safe re-runs.",
          { category: 'idempotency' },
        );
      }
    }

    const createView = /^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:MATERIALIZED\s+)?VIEW\s+([A-Za-z0-9_."`\[\]]+)[\s\S]+?\bAS\s+SELECT\s+(?:DISTINCT\s+)?(?:[A-Za-z0-9_"`\[\]]+\.)?\*\s+FROM\b/i.exec(body);
    if (createView) {
      emitRule(
        'SQL-014',
        'medium',
        stmt.line,
        `View ${createView[1]} uses SELECT * which couples the view schema to underlying column order changes.`,
        'List explicit column names in the view SELECT clause.',
        { category: 'idempotency' },
      );
    }
  }

  // Inspect dynamic SQL string literals (EXEC / sp_executesql)
  const dynSql = extractDynamicSqlLiterals(rawSql);
  for (const dyn of dynSql) {
    checkSqlStatements(relPath, dyn.sql, dialect, policy, findings, {
      engine,
      baseLineOffset: dyn.line - 1,
      allowDrop,
      checkLockTimeout: false,
      ruleOverride,
    });
  }
}

function extractBracedMethodBody(code, signatureRe) {
  const m = signatureRe.exec(code);
  if (!m) return null;
  const braceStart = code.indexOf('{', m.index + m[0].length - 1);
  if (braceStart === -1) return null;
  let depth = 0;
  let inStr = false;
  for (let i = braceStart; i < code.length; i += 1) {
    const ch = code[i];
    if (ch === '"' && code[i - 1] !== '\\') {
      inStr = !inStr;
      continue;
    }
    if (inStr) continue;
    if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) {
        return {
          body: code.slice(braceStart + 1, i),
          startLine: getLineNumber(code, braceStart + 1),
        };
      }
    }
  }
  return null;
}

function extractPythonFunctionBody(code, fnName) {
  const re = new RegExp(`^([ \\t]*)def\\s+${fnName}\\s*\\([^)]*\\)\\s*(?:->[^:]+)?:`, 'm');
  const m = re.exec(code);
  if (!m) return null;
  const baseIndent = m[1].length;
  const bodyStart = m.index + m[0].length;
  const after = code.slice(bodyStart);
  const lines = after.split(/\r?\n/);
  const collected = [];
  for (let i = 0; i < lines.length; i += 1) {
    const ln = lines[i];
    if (ln.trim() === '') {
      collected.push(ln);
      continue;
    }
    const indent = ln.search(/\S/);
    if (i > 0 && indent <= baseIndent) break;
    collected.push(ln);
  }
  return {
    body: collected.join('\n'),
    startLine: getLineNumber(code, bodyStart),
  };
}

export function scanEfCoreFile(relPath, content, policy, findings) {
  checkCredentialsInText(relPath, content, findings, 'efcore');

  const hasUp = /\bprotected\s+override\s+void\s+Up\s*\(/.test(content);
  const hasDown = /\bprotected\s+override\s+void\s+Down\s*\(/.test(content);

  let targetText = content;
  let lineOffset = 0;
  if (hasUp && hasDown) {
    const up = extractBracedMethodBody(content, /\bprotected\s+override\s+void\s+Up\s*\([^)]*\)/);
    if (up) {
      targetText = up.body;
      lineOffset = up.startLine - 1;
    }
  }

  const dropCalls = [
    { re: /\bmigrationBuilder\.DropTable\s*\(/g, label: 'DropTable', sev: 'high' },
    { re: /\bmigrationBuilder\.DropColumn\s*\(/g, label: 'DropColumn', sev: 'high' },
    { re: /\bmigrationBuilder\.DropSchema\s*\(/g, label: 'DropSchema', sev: 'high' },
    { re: /\bmigrationBuilder\.RenameTable\s*\(/g, label: 'RenameTable', sev: 'medium' },
    { re: /\bmigrationBuilder\.RenameColumn\s*\(/g, label: 'RenameColumn', sev: 'medium' },
  ];

  for (const dc of dropCalls) {
    let m;
    while ((m = dc.re.exec(targetText)) !== null) {
      const line = lineOffset + getLineNumber(targetText, m.index);
      findings.push(makeFinding(
        'SQL-011',
        dc.sev,
        relPath,
        line,
        `EF Core destructive migration call migrationBuilder.${dc.label}() detected in Up().`,
        'Use expand-and-contract across two deployments so running app instances remain compatible and data is preserved.',
        { category: 'orm-migration', engine: 'efcore' },
      ));
    }
  }

  const sqlCallRe = /\bmigrationBuilder\.Sql\s*\(\s*(?:@\$|\$@|\$|@)?"""([\s\S]*?)"""|\bmigrationBuilder\.Sql\s*\(\s*(?:@\$|\$@|\$|@)?"((?:""|\\.|[^"\\])*)"/g;
  let sm;
  while ((sm = sqlCallRe.exec(targetText)) !== null) {
    const rawSql = sm[1] ?? sm[2] ?? '';
    const line = lineOffset + getLineNumber(targetText, sm.index);
    const inner = [];
    checkSqlStatements(relPath, rawSql, detectDialect(relPath, rawSql, 'tsql'), policy, inner, {
      engine: 'efcore',
      baseLineOffset: line - 1,
      checkLockTimeout: false,
      ruleOverride: 'SQL-011',
    });
    findings.push(...inner);
  }
}

export function scanAlembicFile(relPath, content, policy, findings) {
  checkCredentialsInText(relPath, content, findings, 'alembic');

  const hasUpgrade = /^def\s+upgrade\s*\(/m.test(content);
  const hasDowngrade = /^def\s+downgrade\s*\(/m.test(content);

  let targetText = content;
  let lineOffset = 0;
  if (hasUpgrade && hasDowngrade) {
    const up = extractPythonFunctionBody(content, 'upgrade');
    if (up) {
      targetText = up.body;
      lineOffset = up.startLine - 1;
    }
  }

  const dropCalls = [
    { re: /\bop\.drop_table\s*\(/g, label: 'op.drop_table', sev: 'high' },
    { re: /\bop\.drop_column\s*\(/g, label: 'op.drop_column', sev: 'high' },
    { re: /\bop\.drop_constraint\s*\(/g, label: 'op.drop_constraint', sev: 'medium' },
    { re: /\bop\.rename_table\s*\(/g, label: 'op.rename_table', sev: 'medium' },
  ];

  for (const dc of dropCalls) {
    let m;
    while ((m = dc.re.exec(targetText)) !== null) {
      const line = lineOffset + getLineNumber(targetText, m.index);
      findings.push(makeFinding(
        'SQL-011',
        dc.sev,
        relPath,
        line,
        `Alembic destructive migration call ${dc.label}() detected in upgrade().`,
        'Apply expand-and-contract migrations: stop using the table/column in code before dropping in a follow-up migration.',
        { category: 'orm-migration', engine: 'alembic' },
      ));
    }
  }

  const execRe = /\bop\.execute\s*\(\s*(?:f|r)?(?:"{3}([\s\S]*?)"{3}|'{3}([\s\S]*?)'{3}|"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)')/g;
  let em;
  while ((em = execRe.exec(targetText)) !== null) {
    const rawSql = em[1] ?? em[2] ?? em[3] ?? em[4] ?? '';
    const line = lineOffset + getLineNumber(targetText, em.index);
    const inner = [];
    checkSqlStatements(relPath, rawSql, detectDialect(relPath, rawSql, policy.dialect), policy, inner, {
      engine: 'alembic',
      baseLineOffset: line - 1,
      checkLockTimeout: false,
      ruleOverride: 'SQL-011',
    });
    findings.push(...inner);
  }
}

export function scanOrmJsFile(relPath, content, policy, findings) {
  checkCredentialsInText(relPath, content, findings, 'prisma-drizzle');

  const templateRe = /(?:\$(?:executeRaw|executeRawUnsafe|queryRawUnsafe)|\bsql)\s*(?:\(\s*)?`([\s\S]*?)`/g;
  let m;
  while ((m = templateRe.exec(content)) !== null) {
    const rawSql = m[1].replace(/\$\{[^}]+\}/g, ' placeholder_val ');
    const line = getLineNumber(content, m.index);
    const inner = [];
    checkSqlStatements(relPath, rawSql, detectDialect(relPath, rawSql, policy.dialect), policy, inner, {
      engine: 'prisma-drizzle',
      baseLineOffset: line - 1,
      checkLockTimeout: false,
      ruleOverride: 'SQL-011',
    });
    findings.push(...inner);
  }

  const unsafeStrRe = /\$(?:executeRawUnsafe|queryRawUnsafe)\s*\(\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)')/g;
  while ((m = unsafeStrRe.exec(content)) !== null) {
    const rawSql = m[1] ?? m[2] ?? '';
    const line = getLineNumber(content, m.index);
    const inner = [];
    checkSqlStatements(relPath, rawSql, detectDialect(relPath, rawSql, policy.dialect), policy, inner, {
      engine: 'prisma-drizzle',
      baseLineOffset: line - 1,
      checkLockTimeout: false,
      ruleOverride: 'SQL-011',
    });
    findings.push(...inner);
  }
}

export function scanLiquibaseXmlFile(relPath, content, policy, findings) {
  // XXE protection FIRST: reject DOCTYPE / ENTITY immediately
  const xxeRe = /<!(?:DOCTYPE|ENTITY)\b/i.exec(content);
  if (xxeRe) {
    findings.push(makeFinding(
      'SQL-012',
      'critical',
      relPath,
      getLineNumber(content, xxeRe.index),
      'Liquibase XML contains forbidden DOCTYPE/ENTITY declaration (XXE risk). File parsing aborted.',
      'Remove all DOCTYPE and ENTITY declarations from Liquibase XML changelogs to eliminate XML External Entity attacks.',
      { category: 'liquibase', engine: 'liquibase-xml' },
    ));
    return;
  }

  checkCredentialsInText(relPath, content, findings, 'liquibase-xml');

  const changeSetRe = /<changeSet\b[^>]*>([\s\S]*?)<\/changeSet>/gi;
  let cs;
  while ((cs = changeSetRe.exec(content)) !== null) {
    const body = cs[1];
    const csLine = getLineNumber(content, cs.index);

    const forwardBody = body.replace(/<rollback\b[^>]*>[\s\S]*?<\/rollback>/gi, (m) => m.replace(/[^\n]/g, ' '));

    const tags = [
      { re: /<dropTable\b/gi, label: '<dropTable>', sev: 'high' },
      { re: /<dropColumn\b/gi, label: '<dropColumn>', sev: 'high' },
      { re: /<dropSchema\b/gi, label: '<dropSchema>', sev: 'high' },
      { re: /<dropView\b/gi, label: '<dropView>', sev: 'medium' },
      { re: /<truncateTable\b/gi, label: '<truncateTable>', sev: 'high' },
      { re: /<renameTable\b/gi, label: '<renameTable>', sev: 'medium' },
      { re: /<renameColumn\b/gi, label: '<renameColumn>', sev: 'medium' },
    ];
    for (const tag of tags) {
      let tm;
      while ((tm = tag.re.exec(forwardBody)) !== null) {
        const line = csLine + getLineNumber(forwardBody, tm.index) - 1;
        findings.push(makeFinding(
          'SQL-012',
          tag.sev,
          relPath,
          line,
          `Liquibase destructive change ${tag.label} detected in changeSet.`,
          'Use expand-and-contract migrations and verify an explicit <rollback> strategy before deploying.',
          { category: 'liquibase', engine: 'liquibase-xml' },
        ));
      }
    }

    const delRe = /<delete\b([^>]*)(?:\/>|>([\s\S]*?)<\/delete>)/gi;
    let dm;
    while ((dm = delRe.exec(forwardBody)) !== null) {
      const inner = dm[2] || '';
      if (!/<where\b/i.test(inner)) {
        const line = csLine + getLineNumber(forwardBody, dm.index) - 1;
        findings.push(makeFinding(
          'SQL-012',
          'high',
          relPath,
          line,
          'Liquibase <delete> change omits a <where> clause.',
          'Add a <where> element inside <delete> to restrict affected rows.',
          { category: 'liquibase', engine: 'liquibase-xml' },
        ));
      }
    }

    const hasMutatingTag = /<(?:createTable|addColumn|dropTable|dropColumn|dropSchema|truncateTable|renameTable|renameColumn|modifyDataType|sql|update|delete|insert|createIndex|dropIndex|addNotNullConstraint)\b/i.test(forwardBody);
    if (policy.requireRollbackInLiquibase !== false && hasMutatingTag && !/<rollback\b/i.test(body)) {
      findings.push(makeFinding(
        'SQL-012',
        'medium',
        relPath,
        csLine,
        'Liquibase <changeSet> is missing a <rollback> block.',
        'Add an explicit <rollback> element (or <rollback/> only for truly irreversible changes with approval).',
        { category: 'liquibase', engine: 'liquibase-xml' },
      ));
    }

    const sqlTagRe = /<sql\b[^>]*>([\s\S]*?)<\/sql>/gi;
    let sq;
    while ((sq = sqlTagRe.exec(forwardBody)) !== null) {
      const rawSql = sq[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1');
      const sqLine = csLine + getLineNumber(forwardBody, sq.index) - 1;
      checkSqlStatements(relPath, rawSql, detectDialect(relPath, rawSql, policy.dialect), policy, findings, {
        engine: 'liquibase-xml',
        baseLineOffset: sqLine - 1,
        checkLockTimeout: false,
      });
    }
  }
}

export function scanLiquibaseYamlFile(relPath, content, policy, findings) {
  checkCredentialsInText(relPath, content, findings, 'liquibase-yaml');

  const csRe = /^([ \t]*)-\s+changeSet\s*:/gm;
  const starts = [];
  let m;
  while ((m = csRe.exec(content)) !== null) {
    starts.push({ index: m.index, indent: m[1].length });
  }

  for (let i = 0; i < starts.length; i += 1) {
    const startIdx = starts[i].index;
    const endIdx = i + 1 < starts.length ? starts[i + 1].index : content.length;
    const block = content.slice(startIdx, endIdx);
    const csLine = getLineNumber(content, startIdx);

    const blockLines = block.split(/\r?\n/);
    const forwardLines = [];
    let rollbackIndent = null;
    for (const ln of blockLines) {
      if (rollbackIndent !== null) {
        if (ln.trim() === '') {
          forwardLines.push('');
          continue;
        }
        const ind = ln.search(/\S/);
        if (ind > rollbackIndent) {
          forwardLines.push('');
          continue;
        }
        rollbackIndent = null;
      }
      const rbMatch = /^([ \t]*)rollback\s*:/.exec(ln);
      if (rbMatch) {
        rollbackIndent = rbMatch[1].length;
        forwardLines.push('');
        continue;
      }
      forwardLines.push(ln);
    }
    const forwardBlock = forwardLines.join('\n');

    const patterns = [
      { re: /^\s*-\s*dropTable\s*:/gm, label: 'dropTable', sev: 'high' },
      { re: /^\s*-\s*dropColumn\s*:/gm, label: 'dropColumn', sev: 'high' },
      { re: /^\s*-\s*dropSchema\s*:/gm, label: 'dropSchema', sev: 'high' },
      { re: /^\s*-\s*truncateTable\s*:/gm, label: 'truncateTable', sev: 'high' },
      { re: /^\s*-\s*renameTable\s*:/gm, label: 'renameTable', sev: 'medium' },
      { re: /^\s*-\s*renameColumn\s*:/gm, label: 'renameColumn', sev: 'medium' },
    ];
    for (const p of patterns) {
      let pm;
      while ((pm = p.re.exec(forwardBlock)) !== null) {
        const line = csLine + getLineNumber(forwardBlock, pm.index) - 1;
        findings.push(makeFinding(
          'SQL-012',
          p.sev,
          relPath,
          line,
          `Liquibase YAML destructive change '${p.label}' detected in changeSet.`,
          'Use expand-and-contract migrations and define an explicit rollback section.',
          { category: 'liquibase', engine: 'liquibase-yaml' },
        ));
      }
    }

    const hasChanges = /^\s*changes\s*:/m.test(block);
    const hasRollback = /^\s*rollback\s*:/m.test(block);
    if (policy.requireRollbackInLiquibase !== false && hasChanges && !hasRollback) {
      findings.push(makeFinding(
        'SQL-012',
        'medium',
        relPath,
        csLine,
        'Liquibase YAML changeSet is missing a rollback section.',
        'Add a `rollback:` key specifying how to revert this changeSet safely.',
        { category: 'liquibase', engine: 'liquibase-yaml' },
      ));
    }
  }
}

export function scanSqlFile(relPath, content, policy, dialectOverride, findings) {
  const dialect = detectDialect(
    relPath,
    content,
    dialectOverride && dialectOverride !== 'auto' ? dialectOverride : policy.dialect,
  );
  checkCredentialsInText(relPath, content, findings, 'sql');
  checkSqlStatements(relPath, content, dialect, policy, findings, { engine: 'sql' });
  return dialect;
}
