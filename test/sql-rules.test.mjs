import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  createDefaultConfig,
  detectDialect,
  isFlywayUndoFile,
  runPolicyGate,
  scanSqlFile,
  splitSqlStatements,
  stripSqlCommentsAndStrings,
} from '../src/index.js';

function scanSql(relPath, content, configOverrides = {}) {
  const config = { ...createDefaultConfig(), ...configOverrides };
  const rawFindings = [];
  const dialect = scanSqlFile(relPath, content, config, config.dialect, rawFindings);
  const report = runPolicyGate(
    {
      filesScanned: 1,
      migrationFilesScanned: 1,
      enginesDetected: ['sql'],
      dialectsDetected: [dialect],
      rawFindings,
      durationMs: 0,
    },
    config,
  );
  return { dialect, report };
}

function ruleIds(report) {
  return report.findings.map((f) => f.ruleId);
}

describe('SQL Parser & Dialect Detection', () => {
  it('masks line comments, block comments, and single-quoted strings while preserving newlines', () => {
    const sql = "-- DROP TABLE users;\nSELECT 'TRUNCATE TABLE orders' AS note;\n/* DELETE FROM a; */\nSELECT 1;";
    const masked = stripSqlCommentsAndStrings(sql);
    assert.ok(!masked.includes('DROP TABLE'));
    assert.ok(!masked.includes('TRUNCATE TABLE'));
    assert.ok(!masked.includes('DELETE FROM'));
    assert.equal(masked.split('\n').length, sql.split('\n').length);
  });

  it('splits statements on semicolons and standalone T-SQL GO lines without splitting inside strings', () => {
    const sql = "SELECT 'a;b' FROM t;\nGO\nSELECT 2;\n";
    const stmts = splitSqlStatements(sql);
    assert.equal(stmts.length, 2);
    assert.match(stmts[0].raw, /SELECT 'a;b'/);
    assert.match(stmts[1].raw, /SELECT 2/);
  });

  it('auto-detects postgres, mysql, and tsql dialects', () => {
    assert.equal(detectDialect('V1__init.sql', 'CREATE TABLE IF NOT EXISTS t (id BIGSERIAL PRIMARY KEY, data JSONB);'), 'postgres');
    assert.equal(detectDialect('V2__init.sql', 'CREATE TABLE IF NOT EXISTS `t` (`id` INT AUTO_INCREMENT PRIMARY KEY) ENGINE=InnoDB;'), 'mysql');
    assert.equal(detectDialect('V3__init.sql', 'SET LOCK_TIMEOUT 2000;\nGO\nCREATE TABLE [dbo].[t] ([id] INT IDENTITY(1,1));'), 'tsql');
    assert.equal(detectDialect('V4__init.tsql', 'SELECT 1;'), 'tsql');
    assert.equal(detectDialect('V5__init.psql', 'SELECT 1;'), 'postgres');
  });

  it('respects explicit dialect override over auto-detection', () => {
    assert.equal(detectDialect('V1__init.sql', 'CREATE TABLE IF NOT EXISTS t (id BIGSERIAL);', 'mysql'), 'mysql');
  });

  it('recognizes Flyway undo migration filenames', () => {
    assert.equal(isFlywayUndoFile('db/migrations/U1.2__rollback_users.sql'), true);
    assert.equal(isFlywayUndoFile('db/migrations/V1.2__add_users.sql'), false);
  });
});

describe('SQL Safety Rules (SQL-001..SQL-010, SQL-013, SQL-014)', () => {
  it('SQL-001: flags DROP TABLE / DATABASE / SCHEMA and skips temp tables', () => {
    const { report } = scanSql('V1__drop.sql', 'DROP TABLE users;\nDROP DATABASE appdb;\nDROP SCHEMA legacy;\nDROP TABLE #tmp_work;\nDROP TEMPORARY TABLE scratch;');
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-001');
    assert.equal(hits.length, 3);
    assert.ok(hits.every((h) => h.severity === 'error' && h.riskSeverity === 'critical'));
  });

  it('SQL-001: allows DROP in Flyway undo file only when allowDropInUndo is true', () => {
    const denied = scanSql('U1__undo.sql', 'DROP TABLE temp_feature;', { allowDropInUndo: false });
    assert.ok(ruleIds(denied.report).includes('SQL-001'));

    const allowed = scanSql('U1__undo.sql', 'DROP TABLE temp_feature;', { allowDropInUndo: true });
    assert.ok(!ruleIds(allowed.report).includes('SQL-001'));
  });

  it('SQL-002: flags TRUNCATE TABLE and PostgreSQL bare TRUNCATE', () => {
    const { report } = scanSql('V2__trunc.sql', 'TRUNCATE TABLE audit_logs;\nTRUNCATE ONLY sessions;');
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-002');
    assert.equal(hits.length, 2);
  });

  it('SQL-003: flags DELETE and UPDATE without WHERE, ignores scoped statements', () => {
    const bad = scanSql('V3__dml.sql', "DELETE FROM orders;\nUPDATE users SET active = 0;\nDELETE FROM logs WHERE id < 10;\nUPDATE users SET active = 1 WHERE id = 5;");
    const hits = bad.report.findings.filter((f) => f.ruleId === 'SQL-003');
    assert.equal(hits.length, 2);
  });

  it('SQL-003: does not false-positive on comments or string literals containing destructive keywords', () => {
    const { report } = scanSql('V3__safe.sql', "-- DROP TABLE users;\n/* TRUNCATE TABLE orders; */\nSELECT 'DELETE FROM users' AS msg;");
    assert.equal(report.counts.total, 0);
  });

  it('SQL-004: flags ALTER TABLE DROP COLUMN and bare DROP column, ignores DROP CONSTRAINT', () => {
    const { report } = scanSql('V4__col.sql', "SET lock_timeout = '2s';\nALTER TABLE users DROP COLUMN legacy_flag;\nALTER TABLE users DROP old_code;\nALTER TABLE users DROP CONSTRAINT fk_users_org;");
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-004');
    assert.equal(hits.length, 2);
  });

  it('SQL-005: flags ADD COLUMN NOT NULL without DEFAULT, allows DEFAULT / IDENTITY / SERIAL / nullable', () => {
    const { report } = scanSql('V5__notnull.sql', [
      "SET lock_timeout = '2s';",
      'ALTER TABLE users ADD COLUMN tenant_id BIGINT NOT NULL;',
      "ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active';",
      'ALTER TABLE users ADD COLUMN bio TEXT;',
      'ALTER TABLE users ADD COLUMN seq INT IDENTITY(1,1) NOT NULL;',
    ].join('\n'));
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-005');
    assert.equal(hits.length, 1);
    assert.match(hits[0].message, /tenant_id/);
  });

  it('SQL-005: handles multi-column bare ADD in ALTER TABLE', () => {
    const { report } = scanSql('V5__multi.sql', "SET lock_timeout = '2s';\nALTER TABLE items ADD sku TEXT NOT NULL, weight INT NOT NULL;");
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-005');
    assert.equal(hits.length, 2);
  });

  it('SQL-006: flags blocking CREATE/DROP INDEX in PG, T-SQL, and MySQL', () => {
    const pg = scanSql('V6__pg.psql', 'CREATE INDEX idx_u_email ON users (email);\nCREATE INDEX CONCURRENTLY idx_u_name ON users (name);');
    assert.equal(pg.report.findings.filter((f) => f.ruleId === 'SQL-006').length, 1);
    assert.match(pg.report.findings.find((f) => f.ruleId === 'SQL-006').remediation, /CONCURRENTLY/);

    const tsql = scanSql('V6__tsql.tsql', 'SET LOCK_TIMEOUT 2000;\nCREATE INDEX idx_a ON [dbo].[t] (c);\nCREATE INDEX idx_b ON [dbo].[t] (d) WITH (ONLINE = ON);');
    assert.equal(tsql.report.findings.filter((f) => f.ruleId === 'SQL-006').length, 1);
    assert.match(tsql.report.findings.find((f) => f.ruleId === 'SQL-006').remediation, /ONLINE = ON/);

    const mysql = scanSql('V6__my.sql', 'SET SESSION lock_wait_timeout = 2;\nCREATE INDEX idx_x ON `t` (`x`);\nCREATE INDEX idx_y ON `t` (`y`) ALGORITHM=INPLACE, LOCK=NONE;');
    assert.equal(mysql.report.findings.filter((f) => f.ruleId === 'SQL-006').length, 1);
    assert.match(mysql.report.findings.find((f) => f.ruleId === 'SQL-006').remediation, /ALGORITHM=INPLACE/);
  });

  it('SQL-007: flags ALTER COLUMN TYPE, T-SQL ALTER COLUMN, and MySQL MODIFY/CHANGE COLUMN', () => {
    const pg = scanSql('V7__pg.sql', "SET lock_timeout = '2s';\nALTER TABLE users ALTER COLUMN age TYPE BIGINT;");
    assert.ok(ruleIds(pg.report).includes('SQL-007'));

    const tsql = scanSql('V7__tsql.tsql', 'SET LOCK_TIMEOUT 2000;\nALTER TABLE users ALTER COLUMN bio NVARCHAR(MAX) NULL;');
    assert.ok(ruleIds(tsql.report).includes('SQL-007'));

    const my = scanSql('V7__my.sql', 'SET SESSION lock_wait_timeout = 2;\nALTER TABLE `users` MODIFY COLUMN `bio` LONGTEXT;');
    assert.ok(ruleIds(my.report).includes('SQL-007'));
  });

  it('SQL-008: flags RENAME COLUMN, RENAME TABLE, and sp_rename', () => {
    const { report } = scanSql('V8__rename.sql', [
      "SET lock_timeout = '2s';",
      'ALTER TABLE users RENAME COLUMN fullname TO full_name;',
      'RENAME TABLE old_orders TO new_orders;',
      "EXEC sp_rename 'dbo.t1', 't2';",
    ].join('\n'));
    assert.equal(report.findings.filter((f) => f.ruleId === 'SQL-008').length, 3);
    assert.ok(report.findings.filter((f) => f.ruleId === 'SQL-008').every((f) => f.severity === 'warning'));
  });

  it('SQL-009: flags missing lock_timeout before lock-heavy DDL and passes when set', () => {
    const missing = scanSql('V9__nolock.sql', 'ALTER TABLE users ADD COLUMN note TEXT;');
    assert.ok(ruleIds(missing.report).includes('SQL-009'));

    const present = scanSql('V9__withlock.sql', "SET lock_timeout = '2s';\nALTER TABLE users ADD COLUMN note TEXT;");
    assert.ok(!ruleIds(present.report).includes('SQL-009'));

    const disabled = scanSql('V9__disabled.sql', 'ALTER TABLE users ADD COLUMN note TEXT;', { requireLockTimeout: false });
    assert.ok(!ruleIds(disabled.report).includes('SQL-009'));
  });

  it('SQL-010: flags GRANT ALL, GRANT TO PUBLIC, DISABLE TRIGGER ALL, NOCHECK CONSTRAINT ALL, FOREIGN_KEY_CHECKS=0, session_replication_role', () => {
    const { report } = scanSql('V10__priv.sql', [
      "SET lock_timeout = '2s';",
      'GRANT ALL ON TABLE secrets TO PUBLIC;',
      'GRANT SELECT ON TABLE users TO PUBLIC;',
      'ALTER TABLE audit DISABLE TRIGGER ALL;',
      'ALTER TABLE orders NOCHECK CONSTRAINT ALL;',
      'SET FOREIGN_KEY_CHECKS = 0;',
      "SET session_replication_role = 'replica';",
    ].join('\n'));
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-010');
    assert.equal(hits.length, 6);
    assert.ok(hits.some((h) => h.riskSeverity === 'critical'));
  });

  it('SQL-013: flags URI, connection string, SQL IDENTIFIED BY, and token secrets with mandatory [REDACTED] masking', () => {
    const fakePwd = ['Sup', 'erSecr3t', 'Pass99!'].join('');
    const fakeTok = ['ghp', '_', 'TestFakeToken0123456789'].join('');
    const sql = [
      `-- postgres://admin:${fakePwd}@db.example.com:5432/prod`,
      `-- Server=db;Database=app;Password=${fakePwd};`,
      `CREATE USER app_user IDENTIFIED BY '${fakePwd}';`,
      `-- token=${fakeTok}`,
    ].join('\n');
    const { report } = scanSql('V13__secrets.sql', sql);
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-013');
    assert.equal(hits.length, 4);
    for (const h of hits) {
      assert.equal(h.severity, 'error');
      assert.equal(h.riskSeverity, 'critical');
      assert.ok(h.message.includes('[REDACTED]'));
      assert.ok(!h.message.includes(fakePwd));
      assert.ok(!h.message.includes(fakeTok));
      assert.ok(!h.remediation.includes(fakePwd));
      assert.ok(!h.remediation.includes(fakeTok));
    }
  });

  it('SQL-013: ignores safe placeholder secrets', () => {
    const sql = [
      '-- postgres://admin:${DB_PASS}@db.example.com:5432/prod',
      '-- Server=db;Password=$(DbPassword);',
      '-- Server=db;Password={{secret}};',
      '-- Server=db;Password=<password>;',
      "CREATE USER app_user IDENTIFIED BY 'CHANGEME';",
    ].join('\n');
    const { report } = scanSql('V13__placeholders.sql', sql);
    assert.ok(!ruleIds(report).includes('SQL-013'));
  });

  it('SQL-014: flags non-idempotent CREATE TABLE and SELECT * views, allows IF NOT EXISTS and T-SQL OBJECT_ID guard', () => {
    const bad = scanSql('V14__idem.sql', [
      'CREATE TABLE accounts (id INT PRIMARY KEY);',
      'CREATE TABLE IF NOT EXISTS profiles (id INT PRIMARY KEY);',
      'CREATE VIEW v_accounts AS SELECT * FROM accounts;',
      'CREATE VIEW v_profiles AS SELECT id FROM profiles;',
    ].join('\n'));
    const hits = bad.report.findings.filter((f) => f.ruleId === 'SQL-014');
    assert.equal(hits.length, 2);

    const tsqlGuarded = scanSql('V14__tsql.tsql', "IF OBJECT_ID('dbo.accounts', 'U') IS NULL\nCREATE TABLE dbo.accounts (id INT PRIMARY KEY);");
    assert.ok(!ruleIds(tsqlGuarded.report).includes('SQL-014'));
  });

  it('inspects dynamic SQL inside EXEC / sp_executesql literals', () => {
    const { report } = scanSql('V15__dyn.tsql', "EXEC sp_executesql N'DROP TABLE legacy_items;';");
    assert.ok(ruleIds(report).includes('SQL-001'));
  });
});
