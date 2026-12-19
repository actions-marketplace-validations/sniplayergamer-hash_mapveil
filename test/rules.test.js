import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditTarget } from '../src/audit.js';
import { auditNpmExposure } from '../src/rules.js';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mapveil-rules-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('Rules MV001–MV014 and profiles', () => {
  it('triggers MV001, MV003 (strictly masked), MV004, MV005, MV008, MV010, MV014 on a leaky map', () => {
    withTempDir((dir) => {
      const rawSecret = ['sk', 'live', '9876543210abcdef1234567890'].join('_');
      const mapObj = {
        version: 3,
        file: 'bundle.js',
        sourceRoot: 'http://localhost:3000/src',
        sources: [
          '/Users/alice/work/app/src/pay.ts',
          'file:///C:/Users/bob/project/.env.production',
        ],
        names: [],
        mappings: 'AAAA,ACAA,ZZZZ', // ZZZZ -> invalid/oob sourceIndex
        sourcesContent: [
          `export const stripeKey = "${rawSecret}";`,
          'DB_PASS=secret',
        ],
      };
      fs.writeFileSync(path.join(dir, 'bundle.js.map'), JSON.stringify(mapObj));

      const rep = auditTarget(dir);
      const ids = new Set(rep.findings.map((f) => f.ruleId));

      assert.ok(ids.has('MV001'), 'MV001 sourcesContent');
      assert.ok(ids.has('MV003'), 'MV003 secret');
      assert.ok(ids.has('MV004'), 'MV004 dev abs path');
      assert.ok(ids.has('MV005'), 'MV005 localhost URL');
      assert.ok(ids.has('MV008'), 'MV008 file: unsafe scheme');
      assert.ok(ids.has('MV010'), 'MV010 invalid VLQ/oob');
      assert.ok(ids.has('MV014'), 'MV014 sensitive .env.production source');

      // Fail-closed secret redaction: raw secret must NEVER appear anywhere in serialized report
      const serialized = JSON.stringify(rep);
      assert.equal(serialized.includes(rawSecret), false, 'Raw secret leaked into report!');
      assert.ok(serialized.includes('sk_l****7890'));
    });
  });

  it('triggers MV002, MV006, MV007, MV009, MV011, MV012 across JS/CSS bundles', () => {
    withTempDir((dir) => {
      // Inline map (MV002)
      const inlineB64 = Buffer.from(JSON.stringify({ version: 3, sources: ['a.ts'], mappings: 'AAAA' })).toString('base64');
      fs.writeFileSync(path.join(dir, 'inline.js'), `const x=1;\n//# sourceMappingURL=data:application/json;base64,${inlineB64}\n`);

      // Legacy pragma + broken target (MV011, MV006, MV007)
      fs.writeFileSync(path.join(dir, 'legacy.js'), 'const y=2;\n//@ sourceMappingURL=missing.js.map\n');

      // Corrupt .map JSON (MV009)
      fs.writeFileSync(path.join(dir, 'corrupt.js.map'), '{not valid json');

      // debugId mismatch (MV012)
      fs.writeFileSync(path.join(dir, 'dbg.js'), 'const z=3;\n//# debugId=aaaa-1111\n//# sourceMappingURL=dbg.js.map\n');
      fs.writeFileSync(path.join(dir, 'dbg.js.map'), JSON.stringify({
        version: 3,
        debugId: 'bbbb-2222',
        sources: ['src/z.ts'],
        mappings: 'AAAA',
      }));

      const rep = auditTarget(dir);
      const ids = new Set(rep.findings.map((f) => f.ruleId));

      assert.ok(ids.has('MV002'));
      assert.ok(ids.has('MV006'));
      assert.ok(ids.has('MV007'));
      assert.ok(ids.has('MV009'));
      assert.ok(ids.has('MV011'));
      assert.ok(ids.has('MV012'));
    });
  });

  it('respects prod, symbolication, and strict profiles', () => {
    withTempDir((dir) => {
      fs.writeFileSync(path.join(dir, 'a.js'), 'export const a=1;\n//# sourceMappingURL=a.js.map\n');
      fs.writeFileSync(path.join(dir, 'a.js.map'), JSON.stringify({
        version: 3,
        sources: ['src/a.ts'],
        mappings: 'AAAA',
        sourcesContent: ['export const a = 1;'],
      }));

      const prod = auditTarget(dir, { profile: 'prod' });
      assert.ok(prod.findings.some((f) => f.ruleId === 'MV001' && f.severity === 'error'));
      assert.ok(prod.findings.some((f) => f.ruleId === 'MV006' && f.severity === 'error'));

      const sym = auditTarget(dir, { profile: 'symbolication' });
      assert.equal(sym.findings.some((f) => f.ruleId === 'MV001'), false);
      assert.equal(sym.findings.some((f) => f.ruleId === 'MV006'), false);
      assert.ok(sym.findings.some((f) => f.ruleId === 'MV012' && f.severity === 'warning'));

      const strict = auditTarget(dir, { profile: 'strict' });
      assert.ok(strict.findings.every((f) => f.severity === 'error'));
    });
  });

  it('detects MV013 npm publish map exposure and clears when .npmignore or private:true protects it', () => {
    withTempDir((dir) => {
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', files: ['dist/'] }));
      const exposed = auditNpmExposure(dir, ['dist/index.js.map']);
      assert.equal(exposed.length, 1);
      assert.equal(exposed[0].ruleId, 'MV013');

      fs.writeFileSync(path.join(dir, '.npmignore'), '*.map\n');
      assert.equal(auditNpmExposure(dir, ['dist/index.js.map']).length, 0);

      fs.rmSync(path.join(dir, '.npmignore'));
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', private: true }));
      assert.equal(auditNpmExposure(dir, ['dist/index.js.map']).length, 0);
    });
  });
});
