import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyFile,
  createDefaultConfig,
  runPolicyGate,
  scanAlembicFile,
  scanEfCoreFile,
  scanLiquibaseXmlFile,
  scanLiquibaseYamlFile,
  scanOrmJsFile,
} from '../src/index.js';

function runSingle(kind, relPath, content, configOverrides = {}) {
  const config = { ...createDefaultConfig(), ...configOverrides };
  const rawFindings = [];
  if (kind === 'efcore') scanEfCoreFile(relPath, content, config, rawFindings);
  else if (kind === 'alembic') scanAlembicFile(relPath, content, config, rawFindings);
  else if (kind === 'orm-js') scanOrmJsFile(relPath, content, config, rawFindings);
  else if (kind === 'liquibase-xml') scanLiquibaseXmlFile(relPath, content, config, rawFindings);
  else if (kind === 'liquibase-yaml') scanLiquibaseYamlFile(relPath, content, config, rawFindings);
  return runPolicyGate(
    {
      filesScanned: 1,
      migrationFilesScanned: 1,
      enginesDetected: [kind],
      dialectsDetected: [],
      rawFindings,
      durationMs: 0,
    },
    config,
  );
}

describe('File Classification (Multi-Engine)', () => {
  it('classifies SQL, EF Core, Alembic, Prisma/Drizzle, Liquibase XML/YAML, and skips unrelated files', () => {
    assert.equal(classifyFile('db/V1__init.sql', 'SELECT 1;'), 'sql');
    assert.equal(classifyFile('Migrations/Init.cs', 'protected override void Up(MigrationBuilder migrationBuilder) {}'), 'efcore');
    assert.equal(classifyFile('src/App.cs', 'public class App {}'), null);
    assert.equal(classifyFile('alembic/versions/001.py', 'from alembic import op\ndef upgrade(): pass'), 'alembic');
    assert.equal(classifyFile('scripts/util.py', 'print("hi")'), null);
    assert.equal(classifyFile('prisma/seed.ts', 'await prisma.$executeRawUnsafe("DROP TABLE t");'), 'orm-js');
    assert.equal(classifyFile('db/migrate.ts', 'import { sql } from "drizzle-orm"; await db.execute(sql`SELECT 1`);'), 'orm-js');
    assert.equal(classifyFile('db/changelog.xml', '<databaseChangeLog><changeSet id="1"/></databaseChangeLog>'), 'liquibase-xml');
    assert.equal(classifyFile('db/changelog.yaml', 'databaseChangeLog:\n  - changeSet:\n      id: 1'), 'liquibase-yaml');
    assert.equal(classifyFile('pom.xml', '<project></project>'), null);
    assert.equal(classifyFile('.github/workflows/ci.yml', 'name: CI\non: push'), null);
  });
});

describe('SQL-011: ORM Migrations (EF Core, Alembic, Prisma, Drizzle)', () => {
  it('EF Core: flags DropTable/DropColumn/RenameTable/Sql in Up() and ignores Down()', () => {
    const cs = `
public partial class RemoveLegacy : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(name: "LegacyAudit");
        migrationBuilder.DropColumn(name: "OldFlag", table: "Users");
        migrationBuilder.RenameTable(name: "A", newName: "B");
        migrationBuilder.Sql("TRUNCATE TABLE sessions;");
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(name: "NewOnly");
    }
}
`;
    const report = runSingle('efcore', 'Migrations/20261229_RemoveLegacy.cs', cs);
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-011');
    assert.equal(hits.length, 4);
    assert.ok(hits.every((h) => h.engine === 'efcore'));
    assert.ok(hits.every((h) => !h.message.includes('NewOnly')));
  });

  it('Alembic: flags op.drop_table/drop_column/rename_table/execute in upgrade() and ignores downgrade()', () => {
    const py = `
from alembic import op

def upgrade():
    op.drop_table("old_events")
    op.drop_column("users", "legacy_id")
    op.rename_table("foo", "bar")
    op.execute("DELETE FROM cache_entries")

def downgrade():
    op.drop_table("brand_new_table")
`;
    const report = runSingle('alembic', 'alembic/versions/0002_cleanup.py', py);
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-011');
    assert.equal(hits.length, 4);
    assert.ok(hits.every((h) => h.engine === 'alembic'));
  });

  it('Alembic: ignores safe additive upgrade() even when downgrade() drops the new table', () => {
    const py = `
from alembic import op
import sqlalchemy as sa

def upgrade():
    op.create_table("new_items", sa.Column("id", sa.Integer))

def downgrade():
    op.drop_table("new_items")
`;
    const report = runSingle('alembic', 'alembic/versions/0003_add.py', py);
    assert.equal(report.counts.total, 0);
  });

  it('Prisma: flags destructive $executeRaw and $executeRawUnsafe calls', () => {
    const ts = [
      'await prisma.$executeRaw`DROP TABLE temp_archive`;',
      'await prisma.$executeRawUnsafe("TRUNCATE TABLE audit_log");',
      'await prisma.$executeRaw`UPDATE users SET active = true WHERE id = ${id}`;',
    ].join('\n');
    const report = runSingle('orm-js', 'prisma/migrate.ts', ts);
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-011');
    assert.equal(hits.length, 2);
    assert.ok(hits.every((h) => h.engine === 'prisma-drizzle'));
  });

  it('Drizzle: flags destructive sql`` tagged template literals and skips safe queries', () => {
    const ts = [
      'import { sql } from "drizzle-orm";',
      'await db.execute(sql`DELETE FROM sessions`);',
      'await db.execute(sql`SELECT id FROM users WHERE id = ${userId}`);',
    ].join('\n');
    const report = runSingle('orm-js', 'src/db/migrate.ts', ts);
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-011');
    assert.equal(hits.length, 1);
  });

  it('flags hardcoded secrets inside ORM migration files with [REDACTED]', () => {
    const fakePwd = ['Orm', 'Secret', 'Pwd1234'].join('');
    const cs = `// Password=${fakePwd}\nprotected override void Up(MigrationBuilder migrationBuilder) {}`;
    const report = runSingle('efcore', 'Migrations/Secret.cs', cs);
    const secretHit = report.findings.find((f) => f.ruleId === 'SQL-013');
    assert.ok(secretHit);
    assert.ok(secretHit.message.includes('[REDACTED]'));
    assert.ok(!secretHit.message.includes(fakePwd));
  });
});

describe('SQL-012: Liquibase XML & YAML (including XXE Rejection)', () => {
  it('rejects Liquibase XML containing <!DOCTYPE immediately (XXE protection)', () => {
    const xxe = `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<databaseChangeLog>
  <changeSet id="1" author="dev"><dropTable tableName="users"/></changeSet>
</databaseChangeLog>`;
    const report = runSingle('liquibase-xml', 'db/changelog-xxe.xml', xxe);
    assert.equal(report.counts.total, 1);
    assert.equal(report.findings[0].ruleId, 'SQL-012');
    assert.equal(report.findings[0].riskSeverity, 'critical');
    assert.match(report.findings[0].message, /XXE/);
  });

  it('rejects Liquibase XML containing <!ENTITY even without <!DOCTYPE', () => {
    const xxe = `<databaseChangeLog><!ENTITY x SYSTEM "http://example.invalid/x"></databaseChangeLog>`;
    const report = runSingle('liquibase-xml', 'db/changelog-entity.xml', xxe);
    assert.equal(report.counts.total, 1);
    assert.equal(report.findings[0].ruleId, 'SQL-012');
    assert.match(report.findings[0].message, /DOCTYPE\/ENTITY/);
  });

  it('flags destructive Liquibase XML tags, unscoped <delete>, missing <rollback>, and ignores <rollback> body', () => {
    const xml = `<databaseChangeLog>
  <changeSet id="1" author="dev">
    <dropTable tableName="legacy_orders"/>
    <delete tableName="sessions"/>
    <rollback><dropTable tableName="ignored_in_rollback"/></rollback>
  </changeSet>
  <changeSet id="2" author="dev">
    <createTable tableName="widgets"/>
  </changeSet>
</databaseChangeLog>`;
    const report = runSingle('liquibase-xml', 'db/changelog.xml', xml);
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-012');
    assert.equal(hits.length, 3);
    assert.ok(hits.some((h) => h.message.includes('<dropTable>')));
    assert.ok(hits.some((h) => h.message.includes('<delete>')));
    assert.ok(hits.some((h) => h.message.includes('missing a <rollback>')));
  });

  it('scans embedded <sql> CDATA blocks inside Liquibase XML', () => {
    const xml = `<databaseChangeLog>
  <changeSet id="3" author="dev">
    <sql><![CDATA[TRUNCATE TABLE audit_logs;]]></sql>
    <rollback/>
  </changeSet>
</databaseChangeLog>`;
    const report = runSingle('liquibase-xml', 'db/changelog-sql.xml', xml);
    assert.ok(report.findings.some((f) => f.ruleId === 'SQL-002'));
    assert.ok(!report.findings.some((f) => f.message.includes('missing a <rollback>')));
  });

  it('flags destructive Liquibase YAML changes and missing rollback, ignores rollback section', () => {
    const yaml = `databaseChangeLog:
  - changeSet:
      id: 1
      author: dev
      changes:
        - dropTable:
            tableName: legacy_users
      rollback:
        - dropTable:
            tableName: ignored_rollback
  - changeSet:
      id: 2
      author: dev
      changes:
        - createTable:
            tableName: safe_items
`;
    const report = runSingle('liquibase-yaml', 'db/changelog.yaml', yaml);
    const hits = report.findings.filter((f) => f.ruleId === 'SQL-012');
    assert.equal(hits.length, 2);
    assert.ok(hits.some((h) => h.message.includes('dropTable')));
    assert.ok(hits.some((h) => h.message.includes('missing a rollback')));
  });

  it('respects requireRollbackInLiquibase: false policy option', () => {
    const yaml = `databaseChangeLog:
  - changeSet:
      id: 1
      author: dev
      changes:
        - createTable:
            tableName: safe_items
`;
    const report = runSingle('liquibase-yaml', 'db/changelog.yaml', yaml, { requireRollbackInLiquibase: false });
    assert.equal(report.counts.total, 0);
  });
});
