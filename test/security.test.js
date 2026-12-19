import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditTarget } from '../src/audit.js';
import { sanitizeTarget } from '../src/sanitize.js';
import { extractPragmas, validateSourceMapStructure } from '../src/parser.js';
import { validateMapVlq, resolvePosition } from '../src/vlq.js';
import { maskSecret } from '../src/secrets.js';
import { simpleGlobMatch } from '../src/rules.js';
import { formatAuditSarif } from '../src/reporters.js';
import { inspectSourceMap } from '../src/audit.js';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mapveil-sec-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('Adversarial security & DoS regression suite', () => {
  it('blocks symlink escape both during directory walk and sourceMappingURL resolution (MV008)', () => {
    withTempDir((outer) => {
      const secretFile = path.join(outer, 'outside-secret.json');
      fs.writeFileSync(secretFile, JSON.stringify({ version: 3, sources: ['secret.ts'], mappings: 'AAAA' }));

      const dist = path.join(outer, 'dist');
      fs.mkdirSync(dist);
      fs.symlinkSync(secretFile, path.join(dist, 'evil.map'));
      fs.writeFileSync(path.join(dist, 'app.js'), 'const x=1;\n//# sourceMappingURL=evil.map\n');

      const rep = auditTarget(dist);
      assert.ok(rep.skipped.some((s) => s.file === 'evil.map' && /Symlink escapes/.test(s.reason)));
      assert.ok(rep.findings.some((f) => f.ruleId === 'MV008' && /symlink outside target root/.test(f.message)));
    });
  });

  it('prevents stack overflow DoS on deeply nested Indexed Source Map sections (>16 levels)', () => {
    let deep = { version: 3, sources: ['leaf.ts'], mappings: 'AAAA' };
    for (let i = 0; i < 40; i++) {
      deep = { version: 3, sections: [{ offset: { line: 0, column: 0 }, map: deep }] };
    }

    const structErrs = validateSourceMapStructure(deep);
    assert.ok(structErrs.some((e) => /exceeds max depth/.test(e)));

    const vlqRes = validateMapVlq(deep);
    assert.equal(vlqRes.valid, false);
    assert.ok(vlqRes.errors.some((e) => /exceeds max depth/.test(e)));

    const res = resolvePosition(deep, 1, 0);
    assert.equal(res.found, false);
    assert.match(res.reason, /exceeds max depth/);
  });

  it('is immune to ReDoS on pathological unclosed CSS/JS sourceMappingURL pragmas', () => {
    const evilCss = `/*# sourceMappingURL=a${' '.repeat(80000)}`;
    const t0 = Date.now();
    const res = extractPragmas(evilCss, 'css');
    const elapsed = Date.now() - t0;
    assert.equal(res.sourceMapPragmas.length, 0);
    assert.ok(elapsed < 200, `CSS pragma parser showed ReDoS latency: ${elapsed}ms`);
  });

  it('blocks --out inside source directory and --archive-maps inside --out', () => {
    withTempDir((dir) => {
      const dist = path.join(dir, 'dist');
      fs.mkdirSync(dist);
      fs.writeFileSync(path.join(dist, 'a.js'), 'const a = 1;\n');

      assert.throws(
        () => sanitizeTarget(dist, { outDir: path.join(dist, 'nested-out') }),
        /Refusing to write --out inside source directory/,
      );

      const out = path.join(dir, 'out');
      assert.throws(
        () => sanitizeTarget(dist, { outDir: out, archiveMapsDir: path.join(out, 'private-maps') }),
        /Refusing to place --archive-maps inside --out/,
      );
    });
  });

  it('strips query parameters from credential URLs in maskSecret and warns on corrupt package.json', () => {
    const masked = maskSecret('postgres://admin:supersecret@db.internal:5432/prod?password=leak');
    assert.equal(masked, 'postgres://****:****@db.internal:5432/prod');
    assert.equal(masked.includes('supersecret'), false);
    assert.equal(masked.includes('leak'), false);

    withTempDir((dir) => {
      fs.writeFileSync(path.join(dir, 'package.json'), '{corrupt json');
      fs.writeFileSync(path.join(dir, 'a.js.map'), JSON.stringify({ version: 3, sources: ['a.ts'], mappings: 'AAAA' }));
      const rep = auditTarget(dir);
      assert.ok(rep.findings.some((f) => f.ruleId === 'MV013' && /Could not parse package\.json/.test(f.message)));
    });
  });

  it("matches nested globstar patterns accurately without ReDoS (dist/**/*.map)", () => {
    assert.equal(simpleGlobMatch("dist/app.js.map", "dist/**/*.map"), true);
    assert.equal(simpleGlobMatch("dist/chunks/a/b/app.js.map", "dist/**/*.map"), true);
    assert.equal(simpleGlobMatch("dist/chunks/app.js", "dist/**/*.map"), false);
    assert.equal(simpleGlobMatch("other/app.js.map", "dist/**/*.map"), false);
    // ReDoS stress on pathological star pattern
    const t0 = Date.now();
    assert.equal(simpleGlobMatch("a".repeat(200) + "b", "*a*a*a*a*a*a*a*a*a*c"), false);
    assert.ok(Date.now() - t0 < 100, "simpleGlobMatch should stay linear/polynomial");
  });

  it("percent-encodes spaces and Unicode segments in SARIF 2.1.0 artifactLocation.uri", () => {
    const sarif = JSON.parse(formatAuditSarif({
      findings: [{
        ruleId: "MV001",
        severity: "error",
        file: "dist/ödeme şablonu/app#1.js.map",
        line: 1,
        column: 1,
        message: "test",
      }],
    }));
    const uri = sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
    assert.equal(uri, "dist/%C3%B6deme%20%C5%9Fablonu/app%231.js.map");
  });

  it("enforces maxFileBytes in inspectSourceMap and validates action.yml Marketplace & injection guards", () => {
    withTempDir((dir) => {
      const f = path.join(dir, "tiny.map");
      fs.writeFileSync(f, JSON.stringify({ version: 3, sources: [], mappings: "" }));
      assert.throws(() => inspectSourceMap(f, { maxFileBytes: 5 }), /exceeds max file size limit/);
    });

    const yml = fs.readFileSync(path.resolve("action.yml"), "utf8");
    const descMatch = /^description:\s*'([^']+)'/m.exec(yml);
    assert.ok(descMatch && descMatch[1].length < 125, "action.yml description must be < 125 chars");
    assert.match(yml, /branding:/);
    const runIdx = yml.indexOf("run: |");
    assert.ok(runIdx !== -1);
    const runBlock = yml.slice(runIdx);
    assert.equal(runBlock.includes("${{ inputs."), false, "action.yml run block must not interpolate inputs directly");
    assert.match(runBlock, /Invalid newline in sarif-file input/);
  });
});
