import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const gate = fileURLToPath(new URL('./npm-audit-gate.mjs', import.meta.url));

// Exercise the real CLI and its Windows shim without contacting a registry.
function runGate(t, report, status) {
  const dir = mkdtempSync(join(tmpdir(), 'cheesewaf-audit-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const win = process.platform === 'win32';
  const stub = win
    ? `@echo off\r\nif not "%*"=="audit --json --include=dev" exit /b 99\r\ntype report.json\r\nexit /b ${status}\r\n`
    : `#!/bin/sh\n[ "$*" = "audit --json --include=dev" ] || exit 99\n/bin/cat report.json\nexit ${status}\n`;
  writeFileSync(join(dir, win ? 'npm.cmd' : 'npm'), stub, { mode: 0o700 });
  writeFileSync(join(dir, 'report.json'), typeof report === 'string' ? report : JSON.stringify(report));
  const result = spawnSync(process.execPath, [gate], {
    cwd: dir,
    encoding: 'utf8',
    env: { PATH: dir, NODE_ENV: 'production', SystemRoot: process.env.SystemRoot, ComSpec: process.env.ComSpec },
  });
  assert.ifError(result.error);
  return result;
}

test('checks development dependencies and permits clean or moderate-only reports', (t) => {
  for (const [vulnerabilities, status] of [[{}, 0], [{ example: { severity: 'moderate' } }, 1]]) {
    const result = runGate(t, { auditReportVersion: 2, vulnerabilities }, status);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /audit gate passed/);
  }
});

test('blocks the retired router exception and transitive findings without an advisory ID', (t) => {
  const result = runGate(t, {
    auditReportVersion: 2,
    vulnerabilities: {
      router: { severity: 'high', via: [{ url: 'https://github.com/advisories/GHSA-qwww-vcr4-c8h2' }] },
      parent: { severity: 'critical', via: ['router'] },
    },
  }, 1);
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /router \(high\) ids=GHSA-QWWW-VCR4-C8H2/);
  assert.match(result.stderr, /parent \(critical\) ids=\(no-ghsa\)/);
});

test('distinguishes process failures, registry errors, and malformed output from a clean report', (t) => {
  for (const [report, status] of [
    [{ vulnerabilities: {} }, 2],
    ['', 1],
    ['not JSON', 1],
    [{ error: { code: 'E503' } }, 1],
    [{ error: true, vulnerabilities: {} }, 0],
    [{}, 0],
    [{ vulnerabilities: {} }, 1],
    [{ vulnerabilities: [] }, 0],
    [{ vulnerabilities: { example: {} } }, 0],
  ]) {
    const result = runGate(t, report, status);
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, /npm audit/);
    assert.doesNotMatch(result.stdout, /passed/);
  }
});
