import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { decodeVlqValue, parseMappings, validateMapVlq, resolvePosition } from '../src/vlq.js';

describe('VLQ decoder & validator', () => {
  it('decodes positive, negative, zero, and multi-byte VLQ values', () => {
    assert.deepEqual(decodeVlqValue('A', 0), { value: 0, nextIndex: 1 });
    assert.deepEqual(decodeVlqValue('C', 0), { value: 1, nextIndex: 1 });
    assert.deepEqual(decodeVlqValue('D', 0), { value: -1, nextIndex: 1 });
    assert.deepEqual(decodeVlqValue('gB', 0), { value: 16, nextIndex: 2 });
    assert.deepEqual(decodeVlqValue('hB', 0), { value: -16, nextIndex: 2 });
  });

  it('rejects invalid characters, truncated continuation, and overflow', () => {
    assert.ok(decodeVlqValue('!', 0).error);
    assert.ok(decodeVlqValue('g', 0).error); // continuation bit set with no next char
    assert.ok(decodeVlqValue('gggggggA', 0).error); // > 6 digits
  });

  it('validates multi-line mappings and catches invalid segment lengths & out-of-bounds indices', () => {
    const validMap = {
      version: 3,
      sources: ['src/a.ts'],
      names: ['foo'],
      mappings: 'AAAA,SAASA;;AACA',
    };
    const ok = parseMappings(validMap);
    assert.equal(ok.valid, true);
    assert.equal(ok.stats.lineCount, 3);
    assert.equal(ok.stats.totalSegments, 3);
    assert.equal(ok.stats.namedSegments, 1);

    const badFields = parseMappings({ version: 3, sources: ['a.js'], names: [], mappings: 'AA' });
    assert.equal(badFields.valid, false);
    assert.match(badFields.errors[0], /invalid VLQ segment field count/);

    const oobSource = parseMappings({ version: 3, sources: ['a.js'], names: [], mappings: 'ACAA' });
    assert.equal(oobSource.valid, false);
    assert.match(oobSource.errors[0], /sourceIndex 1 out of bounds/);

    const oobName = parseMappings({ version: 3, sources: ['a.js'], names: [], mappings: 'AAAAA' });
    assert.equal(oobName.valid, false);
    assert.match(oobName.errors[0], /nameIndex 0 out of bounds/);
  });

  it('resolves generated positions via binary search and supports Indexed sections maps', () => {
    const map = {
      version: 3,
      sources: ['src/math.ts'],
      names: ['add', 'total'],
      mappings: 'AAAA,SAASA,IAAMC',
      sourcesContent: ['export function add(a: number, b: number) { return a + b; }'],
    };

    const r1 = resolvePosition(map, 1, 0);
    assert.equal(r1.found, true);
    assert.equal(r1.original.source, 'src/math.ts');
    assert.equal(r1.original.line, 1);
    assert.equal(r1.original.column, 0);

    // Column 11 falls between genCol 9 (add) and genCol 13 (total) -> greatest lower bound is 9
    const r2 = resolvePosition(map, 1, 11);
    assert.equal(r2.found, true);
    assert.equal(r2.generated.column, 9);
    assert.equal(r2.original.name, 'add');
    assert.match(r2.snippet, /export function add/);

    const indexedMap = {
      version: 3,
      sections: [
        {
          offset: { line: 0, column: 0 },
          map: { version: 3, sources: ['sec0.ts'], names: ['alpha'], mappings: 'AAAAA' },
        },
        {
          offset: { line: 2, column: 0 },
          map: { version: 3, sources: ['sec1.ts'], names: ['beta'], mappings: 'AAAAA' },
        },
      ],
    };
    const vIdx = validateMapVlq(indexedMap);
    assert.equal(vIdx.valid, true);
    assert.equal(vIdx.stats.totalSegments, 2);

    const rSec = resolvePosition(indexedMap, 3, 0);
    assert.equal(rSec.found, true);
    assert.equal(rSec.original.source, 'sec1.ts');
    assert.equal(rSec.original.name, 'beta');

    const miss = resolvePosition(map, 99, 0);
    assert.equal(miss.found, false);
  });
});
