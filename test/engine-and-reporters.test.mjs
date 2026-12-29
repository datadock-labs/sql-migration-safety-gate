import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ALL_RULES,
  ConfigError,
  SARIF_SCHEMA,
  SARIF_VERSION,
  computeSafetyScore,
  escapeCsvCell,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  resolveConfig,
  runPolicyGate,
  scanDirectory,
  sha256Hex,
  shouldFailGate,
} from '../src/index.js';

function makeTmpDir(prefix = 'sql-gate-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('Configuration & Policy Gate', () => {
  it('exposes all 14 deterministic rules SQL-001..SQL-014', () => {
    assert.equal(ALL_RULES.length, 14);
    const ids = ALL_RULES.map((r) => r.id);
    for (let i = 1; i <= 14; i += 1) {
      assert.ok(ids.includes(`SQL-${String(i).padStart(3, '0')}`));
    }
  });

  it('loads .datadock-policy.json automatically and supports both modern and legacy keys', () => {
    const dir = makeTmpDir();
    try {
      fs.writeFileSync(
        path.join(dir, '.datadock-policy.json'),
        JSON.stringify({
          defaultDialect: 'postgres',
          ignoredRules: ['sql-014'],
          ignoredPaths: ['archive/**'],
          requireLockTimeout: false,
          ruleSeverities: { 'SQL-008': 'error' },
        }),
        'utf8',
      );
      const cfg = resolveConfig({ rootDir: dir });
      assert.equal(cfg.dialect, 'postgres');
      assert.ok(cfg.disableRules.includes('SQL-014'));
      assert.ok(cfg.ignorePaths.includes('archive/**'));
      assert.equal(cfg.requireLockTimeout, false);
      assert.equal(cfg.ruleSeverities['SQL-008'], 'error');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('throws ConfigError on invalid failOn, dialect, severity, missing file, or bad JSON', () => {
    const dir = makeTmpDir();
    try {
      assert.throws(() => resolveConfig({ rootDir: dir, overrides: { failOn: 'bogus' } }), ConfigError);
      assert.throws(() => resolveConfig({ rootDir: dir, overrides: { dialect: 'oracle' } }), ConfigError);
      assert.throws(() => resolveConfig({ rootDir: dir, configPath: 'missing.json' }), ConfigError);

      const bad = path.join(dir, 'bad.json');
      fs.writeFileSync(bad, '{ not json', 'utf8');
      assert.throws(() => resolveConfig({ rootDir: dir, configPath: bad }), ConfigError);

      assert.throws(
        () => resolveConfig({ rootDir: dir, overrides: { ruleSeverities: { 'SQL-001': 'invalid' } } }),
        ConfigError,
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('evaluates shouldFailGate correctly for error, warning, strict, critical, high, medium, and none', () => {
    assert.equal(shouldFailGate({ errors: 0, warnings: 2, failOn: 'error', strict: false }), false);
    assert.equal(shouldFailGate({ errors: 1, warnings: 0, failOn: 'error', strict: false }), true);
    assert.equal(shouldFailGate({ errors: 0, warnings: 1, failOn: 'warning', strict: false }), true);
    assert.equal(shouldFailGate({ errors: 0, warnings: 1, failOn: 'error', strict: true }), true);
    assert.equal(shouldFailGate({ errors: 5, warnings: 5, failOn: 'none', strict: true }), false);
    assert.equal(shouldFailGate({ critical: 0, high: 1, failOn: 'critical' }), false);
    assert.equal(shouldFailGate({ critical: 1, high: 0, failOn: 'critical' }), true);
    assert.equal(shouldFailGate({ critical: 0, high: 1, failOn: 'high' }), true);
    assert.equal(shouldFailGate({ critical: 0, high: 0, medium: 1, failOn: 'medium' }), true);
  });

  it('computes bounded safetyScore (0..100)', () => {
    assert.equal(computeSafetyScore({ critical: 0, high: 0, medium: 0, low: 0 }), 100);
    assert.equal(computeSafetyScore({ critical: 1, high: 1, medium: 1, low: 1 }), 58);
    assert.equal(computeSafetyScore({ critical: 10, high: 0, medium: 0, low: 0 }), 0);
  });

  it('applies ignorePaths, disableRules, and ruleSeverities during scanDirectory + runPolicyGate', () => {
    const dir = makeTmpDir();
    try {
      fs.mkdirSync(path.join(dir, 'migrations'), { recursive: true });
      fs.mkdirSync(path.join(dir, 'archive'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'migrations', 'V1__init.sql'), 'CREATE TABLE users (id INT PRIMARY KEY);\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'archive', 'V0__old.sql'), 'DROP TABLE obsolete;\n', 'utf8');

      const cfg = resolveConfig({
        rootDir: dir,
        overrides: {
          ignorePaths: ['archive/**'],
          ruleSeverities: { 'SQL-014': 'error' },
        },
      });
      const report = runPolicyGate(scanDirectory(dir, cfg), cfg);
      assert.equal(report.counts.migrationFilesScanned, 1);
      assert.ok(!report.findings.some((f) => f.ruleId === 'SQL-001'));
      const hit14 = report.findings.find((f) => f.ruleId === 'SQL-014');
      assert.ok(hit14);
      assert.equal(hit14.severity, 'error');
      assert.equal(report.status, 'fail');

      const offCfg = resolveConfig({ rootDir: dir, overrides: { ignorePaths: ['archive/**'], ruleSeverities: { 'SQL-014': 'off' } } });
      const offReport = runPolicyGate(scanDirectory(dir, offCfg), offCfg);
      assert.equal(offReport.counts.total, 0);
      assert.equal(offReport.status, 'pass');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('produces deterministic summarySha256 across repeated scans', () => {
    const dir = makeTmpDir();
    try {
      fs.writeFileSync(path.join(dir, 'V1__a.sql'), 'DROP TABLE alpha;\n', 'utf8');
      const cfg = resolveConfig({ rootDir: dir });
      const r1 = runPolicyGate(scanDirectory(dir, cfg), cfg);
      const r2 = runPolicyGate(scanDirectory(dir, cfg), cfg);
      assert.equal(r1.summarySha256, r2.summarySha256);
      assert.deepEqual(r1.findings, r2.findings);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Reporters (SARIF 2.1.0, CSV, JSON, Markdown)', () => {
  function sampleReport() {
    const dir = makeTmpDir();
    try {
      const fakePwd = ['Abc', 'Secret', '98765'].join('');
      fs.writeFileSync(
        path.join(dir, 'V1__bad.sql'),
        `DROP TABLE users;\n-- Password=${fakePwd}\nCREATE TABLE logs (id INT);\n`,
        'utf8',
      );
      const cfg = resolveConfig({ rootDir: dir });
      const report = runPolicyGate(scanDirectory(dir, cfg), cfg);
      return { report, fakePwd };
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  it('formats valid SARIF 2.1.0 with %SRCROOT%, ruleIndex, zero-egress props, and redacted secrets', () => {
    const { report, fakePwd } = sampleReport();
    const sarifText = formatSarif(report);
    const sarif = JSON.parse(sarifText);
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs.length, 1);
    const run = sarif.runs[0];
    assert.equal(run.tool.driver.rules.length, 14);
    assert.equal(run.properties.externalEgress, false);
    assert.equal(run.properties.piiCollected, false);
    assert.equal(run.properties.summarySha256, report.summarySha256);
    assert.equal(run.results.length, report.findings.length);
    assert.equal(run.results[0].locations[0].physicalLocation.artifactLocation.uriBaseId, '%SRCROOT%');
    assert.ok(Number.isInteger(run.results[0].ruleIndex));
    assert.ok(!sarifText.includes(fakePwd));
  });

  it('formats RFC 4180 CRLF CSV with CWE-1236 formula neutralization', () => {
    assert.equal(escapeCsvCell('=CMD("calc")'), `"'=CMD(""calc"")"`);
    assert.equal(escapeCsvCell('+1+1'), "'+1+1");
    assert.equal(escapeCsvCell('-1'), "'-1");
    assert.equal(escapeCsvCell('@SUM(A1)'), "'@SUM(A1)");

    const { report, fakePwd } = sampleReport();
    report.findings.push({
      severity: 'warning',
      riskSeverity: 'medium',
      ruleId: 'SQL-014',
      category: 'idempotency',
      engine: 'sql',
      file: 'V2__evil.sql',
      line: 1,
      message: '=HYPERLINK("http://evil.invalid")',
      remediation: '+fix',
    });
    const csv = formatCsv(report);
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.endsWith('\r\n'));
    assert.ok(csv.includes(`"'=HYPERLINK(""http://evil.invalid"")"`));
    assert.ok(csv.includes("'+fix"));
    assert.ok(!csv.includes(fakePwd));
  });

  it('formats deterministic JSON with verifiable SHA-256 integrity envelope', () => {
    const { report, fakePwd } = sampleReport();
    const jsonText = formatJson(report);
    const parsed = JSON.parse(jsonText);
    assert.equal(parsed.externalEgress, false);
    assert.equal(parsed.piiCollected, false);
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    const copy = { ...parsed };
    delete copy.integrity;
    assert.equal(parsed.integrity.sha256, sha256Hex(JSON.stringify(copy)));
    assert.ok(!jsonText.includes(fakePwd));
  });

  it('formats Markdown summary with table, safety score, and SHA-256 digest', () => {
    const { report, fakePwd } = sampleReport();
    const md = formatMarkdown(report);
    assert.ok(md.includes('SQL & DB Migration Safety Gate'));
    assert.ok(md.includes('**FAIL**'));
    assert.ok(md.includes(report.summarySha256));
    assert.ok(md.includes('| Severity | Rule | Location | Message | Remediation |'));
    assert.ok(md.includes('`SQL-001`'));
    assert.ok(md.includes('`SQL-013`'));
    assert.ok(!md.includes(fakePwd));
  });

  it('formats clean PASS Markdown summary when zero findings exist', () => {
    const dir = makeTmpDir();
    try {
      fs.writeFileSync(path.join(dir, 'V1__clean.sql'), 'CREATE TABLE IF NOT EXISTS users (id INT PRIMARY KEY);\n', 'utf8');
      const cfg = resolveConfig({ rootDir: dir });
      const report = runPolicyGate(scanDirectory(dir, cfg), cfg);
      const md = formatMarkdown(report);
      assert.equal(report.status, 'pass');
      assert.ok(md.includes('**PASS**'));
      assert.ok(md.includes('zero findings'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
