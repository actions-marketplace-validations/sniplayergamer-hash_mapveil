import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { normalizeSourcePath, sanitizeMapObject, sanitizeTarget } from '../src/sanitize.js';
import { auditTarget } from '../src/audit.js';
import { validateMapVlq } from '../src/vlq.js';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mapveil-san-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('Sanitizer: path normalization, stripping, archiving, and dry-run', () => {
  it('normalizes macOS, Linux, Windows, file://, webpack://, and Turkish/Unicode developer paths', () => {
    assert.equal(normalizeSourcePath('/Users/alice/acme/src/billing.ts'), 'src/billing.ts');
    assert.equal(normalizeSourcePath('/home/bob/mono/packages/ui/button.tsx'), 'packages/ui/button.tsx');
    assert.equal(normalizeSourcePath('C:\\Users\\ci\\proj\\lib\\core.js'), 'lib/core.js');
    assert.equal(normalizeSourcePath('file:///Users/alice/repo/app/page.tsx'), 'app/page.tsx');
    assert.equal(normalizeSourcePath('webpack://@acme/web/src/index.ts'), 'src/index.ts');
    assert.equal(normalizeSourcePath('/Users/çağrı/proje/src/ödeme/fatura_şablonu.ts'), 'src/ödeme/fatura_şablonu.ts');
  });

  it('strips sourcesContent and normalizes paths while preserving valid VLQ mappings (standard & Indexed)', () => {
    const indexed = {
      version: 3,
      sections: [
        {
          offset: { line: 0, column: 0 },
          map: {
            version: 3,
            sourceRoot: '/Users/dev/project',
            sources: ['/Users/dev/project/src/a.ts'],
            names: ['init'],
            mappings: 'AAAAA',
            sourcesContent: ['export function init() {}'],
          },
        },
      ],
    };

    const { map: clean, stats } = sanitizeMapObject(indexed);
    assert.equal(stats.strippedSourcesContentCount, 1);
    assert.ok(stats.normalizedPathsCount >= 1);
    assert.equal(clean.sections[0].map.sourcesContent, undefined);
    assert.equal(clean.sections[0].map.sources[0], 'src/a.ts');
    assert.equal(clean.sections[0].map.sourceRoot, '');
    assert.equal(validateMapVlq(clean).valid, true);
  });

  it('archives raw .map files privately, emits clean production outDir, and passes audit with 0 findings', () => {
    withTempDir((dir) => {
      const dist = path.join(dir, 'dist');
      const out = path.join(dir, 'prod-out');
      const archive = path.join(dir, 'private-maps');
      fs.mkdirSync(dist);

      const rawMap = {
        version: 3,
        file: 'app.js',
        sources: ['/Users/alice/repo/src/app.ts'],
        names: ['run'],
        mappings: 'AAAAA',
        sourcesContent: ['export function run() { return 42; }'],
      };
      fs.writeFileSync(path.join(dist, 'app.js'), 'export function run(){return 42}\n//# sourceMappingURL=app.js.map\n');
      fs.writeFileSync(path.join(dist, 'app.js.map'), JSON.stringify(rawMap));
      fs.writeFileSync(path.join(dist, 'style.css'), 'body{margin:0}\n/*# sourceMappingURL=data:application/json;base64,e30= */\n');

      const rep = sanitizeTarget(dist, { outDir: out, archiveMapsDir: archive });
      assert.equal(rep.mapsArchived, 1);
      assert.equal(rep.externalPragmasRemoved, 1);
      assert.equal(rep.inlinePragmasRemoved, 1);

      // Raw .map preserved untouched in private archive
      const archived = JSON.parse(fs.readFileSync(path.join(archive, 'app.js.map'), 'utf8'));
      assert.deepEqual(archived.sourcesContent, rawMap.sourcesContent);

      // Production outDir has NO .map file and passes audit with 0 errors & 0 warnings
      assert.equal(fs.existsSync(path.join(out, 'app.js.map')), false);
      const afterAudit = auditTarget(out);
      assert.equal(afterAudit.summary.errors, 0);
      assert.equal(afterAudit.summary.warnings, 0);
    });
  });

  it('supports --dry-run without writing files and blocks accidental in-place overwrite', () => {
    withTempDir((dir) => {
      fs.writeFileSync(path.join(dir, 'a.js.map'), JSON.stringify({
        version: 3,
        sources: ['src/a.ts'],
        mappings: 'AAAA',
        sourcesContent: ['const x = 1;'],
      }));
      const out = path.join(dir, 'never-created');
      const dry = sanitizeTarget(dir, { outDir: out, dryRun: true });
      assert.equal(dry.dryRun, true);
      assert.equal(dry.sourcesContentStripped, 1);
      assert.equal(fs.existsSync(out), false);

      assert.throws(() => sanitizeTarget(dir, { outDir: dir }), /Refusing to write --out inside source directory/);
    });
  });
});
