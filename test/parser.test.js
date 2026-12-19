import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  extractPragmas,
  decodeInlineDataUrl,
  parseSourceMapJson,
  validateSourceMapStructure,
} from '../src/parser.js';

describe('Parser: pragmas, inline data URIs, and ECMA-426 structure', () => {
  it('extracts JS & CSS pragmas and picks the last sourceMappingURL per ECMA-426', () => {
    const js = [
      'const a = 1;',
      '//@ sourceMappingURL=old.js.map',
      '//# debugId=11111111-2222-3333-4444-555555555555',
      '//# sourceMappingURL=final.js.map',
    ].join('\n');

    const res = extractPragmas(js, 'js');
    assert.equal(res.sourceMapPragmas.length, 2);
    assert.equal(res.sourceMapPragmas[0].legacy, true);
    assert.equal(res.effectiveSourceMap.url, 'final.js.map');
    assert.equal(res.effectiveDebugId.debugId, '11111111-2222-3333-4444-555555555555');

    const css = 'body{color:#000}\n/*# sourceMappingURL=style.css.map */\n';
    const cssRes = extractPragmas(css, 'css');
    assert.equal(cssRes.effectiveSourceMap.url, 'style.css.map');
  });

  it('decodes base64 and percent-encoded UTF-8 inline data: maps including Turkish/Unicode', () => {
    const mapObj = {
      version: 3,
      sources: ['src/ödeme/fatura_şablonu.ts'],
      names: ['hesapla'],
      mappings: 'AAAA',
      sourcesContent: ['// Türkçe açıklama: ğüşıöçİ\nexport const hesapla = () => "₺100";'],
    };
    const json = JSON.stringify(mapObj);

    const b64Url = `data:application/json;charset=utf-8;base64,${Buffer.from(json, 'utf8').toString('base64')}`;
    const decB64 = decodeInlineDataUrl(b64Url);
    assert.equal(decB64.ok, true);
    assert.equal(decB64.encoding, 'base64');
    assert.deepEqual(JSON.parse(decB64.text), mapObj);

    const pctUrl = `data:application/json;charset=utf-8,${encodeURIComponent(json)}`;
    const decPct = decodeInlineDataUrl(pctUrl);
    assert.equal(decPct.ok, true);
    assert.equal(decPct.encoding, 'percent');
    assert.deepEqual(JSON.parse(decPct.text), mapObj);

    assert.equal(decodeInlineDataUrl('data:application/json;base64,!!!invalid!!!').ok, false);
    assert.equal(decodeInlineDataUrl('data:application/json').ok, false);
  });

  it('handles UTF-8 BOM, XSSI prefix, empty, and corrupt JSON inputs', () => {
    const withBomAndXssi = `\uFEFF)]}'\n{"version":3,"sources":[],"mappings":""}`;
    const ok = parseSourceMapJson(withBomAndXssi);
    assert.equal(ok.ok, true);
    assert.equal(ok.map.version, 3);

    assert.equal(parseSourceMapJson('').ok, false);
    assert.equal(parseSourceMapJson('{bad json').ok, false);
    assert.equal(parseSourceMapJson('[]').ok, false);
  });

  it('validates ECMA-426 v3 structural invariants and Indexed map section ordering', () => {
    const bad = validateSourceMapStructure({
      version: 2,
      sources: ['a.js'],
      sourcesContent: ['one', 'two'],
      mappings: 123,
      ignoreList: [5],
    });
    assert.ok(bad.length >= 4);

    const badIndexed = validateSourceMapStructure({
      version: 3,
      mappings: 'AAAA',
      sections: [
        { offset: { line: 5, column: 0 }, map: { version: 3, sources: [], mappings: '' } },
        { offset: { line: 2, column: 0 }, map: { version: 3, sources: [], mappings: '' } },
      ],
    });
    assert.ok(badIndexed.some((e) => e.includes("top-level 'mappings'")));
    assert.ok(badIndexed.some((e) => e.includes('ascending order')));
  });
});
