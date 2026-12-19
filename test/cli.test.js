import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN = path.join(REPO_ROOT, 'bin', 'mapveil.js');
const EXAMPLES_DIR = path.join(REPO_ROOT, 'examples');

function runBin(args) {
  try {
    const stdout = execFileSync(process.execPath, [BIN, ...args], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { exitCode: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      exitCode: err.status ?? 1,
      stdout: err.stdout ? String(err.stdout) : '',
      stderr: err.stderr ? String(err.stderr) : '',
    };
  }
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mapveil-e2e-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('CLI End-to-End (subprocess), SARIF 2.1.0, Unicode, and stress tests', () => {
  it('audits examples/ with exit code 1, valid SARIF 2.1.0 schema, and masked secrets', () => {
    const res = runBin(['audit', EXAMPLES_DIR]);
    assert.equal(res.exitCode, 1);
    assert.match(res.stdout, /MV001/);
    assert.match(res.stdout, /MV003/);
    assert.match(res.stdout, /MV013/);
    assert.equal(res.stdout.includes('AKIAIOSFODNN7EXAMPLE'), false, 'Raw dummy key must never appear in CLI output');
    assert.match(res.stdout, /AKIA\*\*\*\*MPLE/);

    const sarifRes = runBin(['audit', EXAMPLES_DIR, '--format', 'sarif', '--fail-on', 'none']);
    assert.equal(sarifRes.exitCode, 0);
    const sarif = JSON.parse(sarifRes.stdout);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.name, 'mapveil');
    assert.equal(sarif.runs[0].tool.driver.rules.length, 14);
    assert.equal(sarif.runs[0].results.length, 6);
  });

  it('runs inspect, resolve (found & unmapped), and full sanitize -> re-audit E2E pipeline', () => {
    const insp = runBin(['inspect', path.join(EXAMPLES_DIR, 'dist', 'app.min.js.map'), '--format', 'json']);
    assert.equal(insp.exitCode, 0);
    const info = JSON.parse(insp.stdout);
    assert.equal(info.vlqValid, true);
    assert.equal(info.sourcesContentFiles, 1);

    const resolved = runBin(['resolve', path.join(EXAMPLES_DIR, 'dist', 'app.min.js.map'), '1:16', '--format', 'json']);
    assert.equal(resolved.exitCode, 0);
    const r = JSON.parse(resolved.stdout);
    assert.equal(r.found, true);
    assert.equal(r.original.name, 'charge');

    const unmapped = runBin(['resolve', path.join(EXAMPLES_DIR, 'dist', 'app.min.js.map'), '99:0']);
    assert.equal(unmapped.exitCode, 1);

    withTempDir((tmp) => {
      const outDir = path.join(tmp, 'clean-dist');
      const privDir = path.join(tmp, 'private-maps');
      const san = runBin(['sanitize', path.join(EXAMPLES_DIR, 'dist'), '--out', outDir, '--archive-maps', privDir]);
      assert.equal(san.exitCode, 0);

      const reAudit = runBin(['audit', outDir, '--fail-on', 'warning']);
      assert.equal(reAudit.exitCode, 0);
      assert.match(reAudit.stdout, /PASS:/);
    });
  });

  it('handles empty directories, Turkish/Unicode filenames, and 20,000-segment stress maps smoothly', () => {
    withTempDir((tmp) => {
      // Empty dir -> clean pass
      const empty = path.join(tmp, 'empty');
      fs.mkdirSync(empty);
      const emptyRes = runBin(['audit', empty]);
      assert.equal(emptyRes.exitCode, 0);

      // Turkish/Unicode filenames & content
      const trDir = path.join(tmp, 'türkçe-derleme');
      fs.mkdirSync(trDir);
      const trMap = {
        version: 3,
        file: 'ödeme-şablonu.min.js',
        sources: ['src/ödeme/fatura_şablonu.ts'],
        names: ['hesapla'],
        mappings: 'AAAAA',
      };
      fs.writeFileSync(path.join(trDir, 'ödeme-şablonu.min.js.map'), JSON.stringify(trMap));
      fs.writeFileSync(path.join(trDir, 'ödeme-şablonu.min.js'), 'export const hesapla=()=>1;\n//# sourceMappingURL=ödeme-şablonu.min.js.map\n');

      const trRes = runBin(['audit', trDir, '--allow-public-url', '--format', 'json']);
      assert.equal(trRes.exitCode, 0);
      const trJson = JSON.parse(trRes.stdout);
      assert.equal(trJson.summary.filesScanned, 2);
      assert.equal(trJson.summary.errors, 0);

      // Large 20,000-segment VLQ stress map
      const segs = Array.from({ length: 20000 }, (_, i) => (i === 0 ? 'AAAA' : 'CAAC')).join(',');
      const bigMapPath = path.join(tmp, 'stress.js.map');
      fs.writeFileSync(bigMapPath, JSON.stringify({
        version: 3,
        sources: ['src/large.ts'],
        names: [],
        mappings: segs,
      }));
      const t0 = Date.now();
      const bigRes = runBin(['inspect', bigMapPath, '--format', 'json']);
      const elapsed = Date.now() - t0;
      assert.equal(bigRes.exitCode, 0);
      const bigInfo = JSON.parse(bigRes.stdout);
      assert.equal(bigInfo.vlqValid, true);
      assert.equal(bigInfo.vlqStats.totalSegments, 20000);
      assert.ok(elapsed < 3000, `Large map inspect took too long: ${elapsed}ms`);
    });
  });

  it('returns exit code 2 on unknown commands, bad flags, and out-of-range numeric flags', () => {
    assert.equal(runBin(['nonexistent']).exitCode, 2);
    assert.equal(runBin(['audit']).exitCode, 2);
    assert.equal(runBin(['audit', EXAMPLES_DIR, '--profile', 'invalid']).exitCode, 2);
    assert.equal(runBin(['audit', EXAMPLES_DIR, '--max-file-mb', '99999']).exitCode, 2);
    assert.equal(runBin(['resolve', path.join(EXAMPLES_DIR, 'dist', 'app.min.js.map'), 'not-a-coord']).exitCode, 2);
  });
});
