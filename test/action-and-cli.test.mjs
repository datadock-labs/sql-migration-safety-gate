import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const ACTION_BIN = path.join(REPO_ROOT, 'bin', 'action-entry.mjs');
const CLI_BIN = path.join(REPO_ROOT, 'bin', 'cli.mjs');

function makeTmpDir(prefix = 'sql-gate-e2e-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runNode(scriptPath, args = [], envOverrides = {}) {
  try {
    const stdout = execFileSync(process.execPath, [scriptPath, ...args], {
      env: { ...process.env, ...envOverrides },
      encoding: 'utf8',
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      status: err.status ?? 1,
      stdout: err.stdout ? String(err.stdout) : '',
      stderr: err.stderr ? String(err.stderr) : '',
    };
  }
}

describe('GitHub Action Entrypoint E2E (bin/action-entry.mjs)', () => {
  it('passes clean workspace and writes GITHUB_OUTPUT and GITHUB_STEP_SUMMARY', () => {
    const dir = makeTmpDir();
    try {
      const ws = path.join(dir, 'workspace');
      fs.mkdirSync(path.join(ws, 'db'), { recursive: true });
      fs.writeFileSync(path.join(ws, 'db', 'V1__init.sql'), 'CREATE TABLE IF NOT EXISTS users (id INT PRIMARY KEY);\n', 'utf8');

      const outFile = path.join(dir, 'gh_output.txt');
      const sumFile = path.join(dir, 'gh_summary.md');

      const res = runNode(ACTION_BIN, [], {
        GITHUB_WORKSPACE: ws,
        GITHUB_OUTPUT: outFile,
        GITHUB_STEP_SUMMARY: sumFile,
        INPUT_PATH: 'db',
        'INPUT_FAIL-ON': 'error',
        'INPUT_WRITE-SUMMARY': 'true',
      });

      assert.equal(res.status, 0, res.stderr || res.stdout);
      const output = fs.readFileSync(outFile, 'utf8');
      assert.match(output, /^status=pass$/m);
      assert.match(output, /^errors=0$/m);
      assert.match(output, /^warnings=0$/m);
      assert.match(output, /^total=0$/m);
      const summary = fs.readFileSync(sumFile, 'utf8');
      assert.ok(summary.includes('**PASS**'));
      assert.ok(summary.includes('Summary SHA-256'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails on destructive SQL, emits ::error/::warning annotations, redacts secrets, and writes SARIF/CSV/JSON', () => {
    const dir = makeTmpDir();
    try {
      const ws = path.join(dir, 'workspace');
      fs.mkdirSync(path.join(ws, 'migrations'), { recursive: true });
      const fakePwd = ['Act', 'ionSecret', '7788!'].join('');
      fs.writeFileSync(
        path.join(ws, 'migrations', 'V1__bad.sql'),
        `DROP TABLE users;\n-- Password=${fakePwd}\nCREATE TABLE audit (id INT);\n`,
        'utf8',
      );

      const outFile = path.join(dir, 'gh_output.txt');
      const sumFile = path.join(dir, 'gh_summary.md');

      const res = runNode(ACTION_BIN, [], {
        GITHUB_WORKSPACE: ws,
        GITHUB_OUTPUT: outFile,
        GITHUB_STEP_SUMMARY: sumFile,
        INPUT_PATH: 'migrations',
        'INPUT_SARIF-FILE': 'reports/sql-gate.sarif',
        'INPUT_CSV-FILE': 'reports/sql-gate.csv',
        'INPUT_JSON-FILE': 'reports/sql-gate.json',
        'INPUT_WRITE-SUMMARY': 'true',
      });

      assert.equal(res.status, 1);
      assert.match(res.stdout, /::error file=V1__bad\.sql,line=1,title=SQL-001::/);
      assert.match(res.stdout, /::error file=V1__bad\.sql,line=2,title=SQL-013::.*\[REDACTED\]/);
      assert.match(res.stdout, /::warning file=V1__bad\.sql,line=3,title=SQL-014::/);
      assert.ok(!res.stdout.includes(fakePwd));

      const output = fs.readFileSync(outFile, 'utf8');
      assert.match(output, /^status=fail$/m);
      assert.match(output, /^errors=2$/m);
      assert.match(output, /^warnings=1$/m);
      assert.match(output, /^total=3$/m);
      assert.match(output, /^sarif-file=reports\/sql-gate\.sarif$/m);

      const sarif = JSON.parse(fs.readFileSync(path.join(ws, 'reports', 'sql-gate.sarif'), 'utf8'));
      assert.equal(sarif.version, '2.1.0');
      assert.equal(sarif.runs[0].results.length, 3);

      const csv = fs.readFileSync(path.join(ws, 'reports', 'sql-gate.csv'), 'utf8');
      assert.ok(csv.includes('\r\n'));
      assert.ok(!csv.includes(fakePwd));

      const jsonReport = JSON.parse(fs.readFileSync(path.join(ws, 'reports', 'sql-gate.json'), 'utf8'));
      assert.equal(jsonReport.integrity.algorithm, 'SHA-256');
      assert.equal(jsonReport.externalEgress, false);

      const summary = fs.readFileSync(sumFile, 'utf8');
      assert.ok(summary.includes('**FAIL**'));
      assert.ok(!summary.includes(fakePwd));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('supports strict=true, disable-rules, dialect, and write-summary=false', () => {
    const dir = makeTmpDir();
    try {
      const ws = path.join(dir, 'workspace');
      fs.mkdirSync(ws, { recursive: true });
      fs.writeFileSync(path.join(ws, 'V1__warn.sql'), 'CREATE TABLE items (id INT);\n', 'utf8');

      const outFile = path.join(dir, 'gh_output.txt');
      const sumFile = path.join(dir, 'gh_summary.md');

      const strictRes = runNode(ACTION_BIN, [], {
        GITHUB_WORKSPACE: ws,
        GITHUB_OUTPUT: outFile,
        GITHUB_STEP_SUMMARY: sumFile,
        INPUT_STRICT: 'true',
        INPUT_DIALECT: 'postgres',
        'INPUT_WRITE-SUMMARY': 'false',
      });
      assert.equal(strictRes.status, 1);
      assert.equal(fs.existsSync(sumFile), false);

      const disableRes = runNode(ACTION_BIN, [], {
        GITHUB_WORKSPACE: ws,
        GITHUB_OUTPUT: path.join(dir, 'gh_output2.txt'),
        INPUT_STRICT: 'true',
        'INPUT_DISABLE-RULES': 'SQL-014',
      });
      assert.equal(disableRes.status, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('exits with code 2 and emits ::error annotation on invalid configuration', () => {
    const dir = makeTmpDir();
    try {
      const res = runNode(ACTION_BIN, [], {
        GITHUB_WORKSPACE: dir,
        'INPUT_FAIL-ON': 'nonexistent',
      });
      assert.equal(res.status, 2);
      assert.match(res.stdout, /::error::SQL & DB Migration Safety Gate failed:/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Standalone CLI E2E (bin/cli.mjs)', () => {
  it('supports --help and --version', () => {
    const help = runNode(CLI_BIN, ['--help']);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /sql-migration-gate scan/);

    const ver = runNode(CLI_BIN, ['--version']);
    assert.equal(ver.status, 0);
    assert.equal(ver.stdout.trim(), '1.0.0');
  });

  it('lists all 14 rules in text and JSON format', () => {
    const text = runNode(CLI_BIN, ['rules']);
    assert.equal(text.status, 0);
    assert.match(text.stdout, /SQL-001/);
    assert.match(text.stdout, /SQL-014/);

    const json = runNode(CLI_BIN, ['rules', '--json']);
    assert.equal(json.status, 0);
    const list = JSON.parse(json.stdout);
    assert.equal(list.length, 14);
  });

  it('scans directory with --json, --markdown, --sarif, --csv, --json-file, and exit code 1 on errors', () => {
    const dir = makeTmpDir();
    try {
      const mig = path.join(dir, 'mig');
      fs.mkdirSync(mig, { recursive: true });
      fs.writeFileSync(path.join(mig, 'V1__drop.sql'), 'DROP TABLE obsolete_data;\n', 'utf8');

      const sarifPath = path.join(dir, 'out.sarif');
      const csvPath = path.join(dir, 'out.csv');
      const jsonPath = path.join(dir, 'out.json');

      const res = runNode(CLI_BIN, [
        'scan',
        mig,
        '--dialect',
        'postgres',
        '--sarif',
        sarifPath,
        '--csv',
        csvPath,
        '--json-file',
        jsonPath,
        '--json',
      ]);
      assert.equal(res.status, 1);
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.status, 'fail');
      assert.equal(parsed.integrity.algorithm, 'SHA-256');
      assert.equal(fs.existsSync(sarifPath), true);
      assert.equal(fs.existsSync(csvPath), true);
      assert.equal(fs.existsSync(jsonPath), true);

      const mdRes = runNode(CLI_BIN, ['scan', mig, '--markdown', '--fail-on', 'none']);
      assert.equal(mdRes.status, 0);
      assert.match(mdRes.stdout, /## .* SQL & DB Migration Safety Gate/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('supports --strict and --disable flags', () => {
    const dir = makeTmpDir();
    try {
      fs.writeFileSync(path.join(dir, 'V1__warn.sql'), 'CREATE TABLE t1 (id INT);\n', 'utf8');
      assert.equal(runNode(CLI_BIN, ['scan', dir, '--strict']).status, 1);
      assert.equal(runNode(CLI_BIN, ['scan', dir, '--strict', '--disable', 'SQL-014']).status, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('exits with code 2 on unknown command, unknown flag, or missing flag value', () => {
    assert.equal(runNode(CLI_BIN, ['bogus']).status, 2);
    assert.equal(runNode(CLI_BIN, ['--unknown-flag']).status, 2);
    assert.equal(runNode(CLI_BIN, ['scan', '--dialect']).status, 2);
    assert.equal(runNode(CLI_BIN, ['scan', '--config', 'does-not-exist.json']).status, 2);
  });
});
