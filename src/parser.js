/**
 * ECMA-426 Source Map & pragma parser.
 * Extracts sourceMappingURL and debugId comments from JS/CSS bundles,
 * decodes inline data: URIs (base64 and percent-encoded), and validates v3 structure.
 */

// ReDoS-safe line-by-line pragma matchers (bounded character classes, no nested quantifiers)
const JS_SOURCE_MAP_RE = /^[ \t]*\/\/([#@])[ \t]*sourceMappingURL=([^\r\n]+)$/;
const CSS_SOURCE_MAP_RE = /\/\*([#@])[ \t]*sourceMappingURL=([^*\r\n]+)\*\//g;
const JS_DEBUG_ID_RE = /^[ \t]*\/\/([#@])[ \t]*debugId=([^\s\r\n]+)[ \t]*$/;
const CSS_DEBUG_ID_RE = /\/\*([#@])[ \t]*debugId=([^\s*]+)[ \t]*\*\//g;

/**
 * Scan a JS or CSS file's text for `sourceMappingURL` and `debugId` pragmas.
 * Per ECMA-426, when multiple sourceMappingURL pragmas appear, the last one wins.
 */
export function extractPragmas(content, kind = 'js') {
  const sourceMapPragmas = [];
  const debugIdPragmas = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;

    if (kind === 'css') {
      CSS_SOURCE_MAP_RE.lastIndex = 0;
      let m;
      while ((m = CSS_SOURCE_MAP_RE.exec(line)) !== null) {
        sourceMapPragmas.push({
          line: lineNum,
          marker: m[1], // '#' or '@'
          legacy: m[1] === '@',
          url: m[2].trim(),
          raw: m[0],
        });
      }
      CSS_DEBUG_ID_RE.lastIndex = 0;
      while ((m = CSS_DEBUG_ID_RE.exec(line)) !== null) {
        debugIdPragmas.push({
          line: lineNum,
          marker: m[1],
          debugId: m[2].trim(),
          raw: m[0],
        });
      }
    } else {
      // JS can carry either //# line comments or /*# ... */ block comments
      const jsMap = JS_SOURCE_MAP_RE.exec(line);
      if (jsMap) {
        sourceMapPragmas.push({
          line: lineNum,
          marker: jsMap[1],
          legacy: jsMap[1] === '@',
          url: jsMap[2].trim(),
          raw: line,
        });
      } else if (line.includes('sourceMappingURL=')) {
        CSS_SOURCE_MAP_RE.lastIndex = 0;
        let m;
        while ((m = CSS_SOURCE_MAP_RE.exec(line)) !== null) {
          sourceMapPragmas.push({
            line: lineNum,
            marker: m[1],
            legacy: m[1] === '@',
            url: m[2].trim(),
            raw: m[0],
          });
        }
      }

      const jsDbg = JS_DEBUG_ID_RE.exec(line);
      if (jsDbg) {
        debugIdPragmas.push({
          line: lineNum,
          marker: jsDbg[1],
          debugId: jsDbg[2].trim(),
          raw: line,
        });
      } else if (line.includes('debugId=')) {
        CSS_DEBUG_ID_RE.lastIndex = 0;
        let m;
        while ((m = CSS_DEBUG_ID_RE.exec(line)) !== null) {
          debugIdPragmas.push({
            line: lineNum,
            marker: m[1],
            debugId: m[2].trim(),
            raw: m[0],
          });
        }
      }
    }
  }

  return {
    sourceMapPragmas,
    effectiveSourceMap: sourceMapPragmas.length > 0 ? sourceMapPragmas[sourceMapPragmas.length - 1] : null,
    debugIdPragmas,
    effectiveDebugId: debugIdPragmas.length > 0 ? debugIdPragmas[debugIdPragmas.length - 1] : null,
  };
}

/**
 * Decode an inline `data:` sourceMappingURL into UTF-8 JSON text.
 * Supports `;base64,` and percent-encoded JSON data URIs.
 */
export function decodeInlineDataUrl(url) {
  if (typeof url !== 'string' || !url.toLowerCase().startsWith('data:')) {
    return { ok: false, error: 'Not a data: URI' };
  }

  const commaIdx = url.indexOf(',');
  if (commaIdx === -1) {
    return { ok: false, error: 'Malformed data: URI (missing comma separator)' };
  }

  const meta = url.slice(5, commaIdx).toLowerCase();
  const payload = url.slice(commaIdx + 1);
  const parts = meta.split(';').map((p) => p.trim()).filter(Boolean);
  const isBase64 = parts.includes('base64');

  try {
    if (isBase64) {
      // Strip ASCII whitespace per RFC 2397 / WHATWG Fetch
      const cleaned = payload.replace(/[\t\n\r ]+/g, '');
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
        return { ok: false, error: 'Invalid base64 characters in inline source map data: URI' };
      }
      const buf = Buffer.from(cleaned, 'base64');
      return {
        ok: true,
        encoding: 'base64',
        rawBytes: buf.length,
        text: buf.toString('utf8'),
      };
    }

    const decoded = decodeURIComponent(payload);
    return {
      ok: true,
      encoding: 'percent',
      rawBytes: Buffer.byteLength(decoded, 'utf8'),
      text: decoded,
    };
  } catch (err) {
    return { ok: false, error: `Failed to decode inline data: URI: ${err.message}` };
  }
}

/**
 * Parse raw JSON text into a source map object (handles optional XSSI `)]}'` prefix per ECMA-426).
 */
export function parseSourceMapJson(text) {
  if (typeof text !== 'string' || text.trim().length === 0) {
    return { ok: false, error: 'Source map is empty' };
  }

  let normalized = text;
  // Strip UTF-8 BOM if present
  if (normalized.charCodeAt(0) === 0xfeff) {
    normalized = normalized.slice(1);
  }
  // ECMA-426 optional XSSI prefix `)]}'\n`
  if (normalized.startsWith(")]}'")) {
    const nl = normalized.indexOf('\n');
    normalized = nl === -1 ? normalized.slice(4) : normalized.slice(nl + 1);
  }

  try {
    const parsed = JSON.parse(normalized);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, error: 'Source map root must be a JSON object' };
    }
    return { ok: true, map: parsed };
  } catch (err) {
    return { ok: false, error: `Invalid JSON in source map: ${err.message}` };
  }
}

/**
 * Validate structural ECMA-426 v3 requirements on a parsed source map (standard or Indexed).
 * Returns an array of structural error strings.
 */
export const MAX_SECTION_DEPTH = 16;

export function validateSourceMapStructure(map, prefix = '', depth = 0) {
  if (depth > MAX_SECTION_DEPTH) {
    return [`${prefix ? `${prefix}: ` : ''}Indexed source map nesting exceeds max depth (${MAX_SECTION_DEPTH})`];
  }
  const errors = [];
  const p = prefix ? `${prefix}: ` : '';

  if (map.version !== 3) {
    errors.push(`${p}Unsupported or missing version (expected integer 3, got ${JSON.stringify(map.version)})`);
  }

  const isIndexed = Object.prototype.hasOwnProperty.call(map, 'sections');
  if (isIndexed) {
    if (!Array.isArray(map.sections)) {
      errors.push(`${p}'sections' must be an array in an Indexed Source Map`);
      return errors;
    }
    if (Object.prototype.hasOwnProperty.call(map, 'mappings')) {
      errors.push(`${p}Indexed Source Map must not contain top-level 'mappings' alongside 'sections'`);
    }

    let prevLine = -1;
    let prevCol = -1;
    for (let i = 0; i < map.sections.length; i++) {
      const sec = map.sections[i];
      if (!sec || typeof sec !== 'object') {
        errors.push(`${p}sections[${i}] must be an object`);
        continue;
      }
      if (!sec.offset || typeof sec.offset !== 'object' ||
          !Number.isInteger(sec.offset.line) || sec.offset.line < 0 ||
          !Number.isInteger(sec.offset.column) || sec.offset.column < 0) {
        errors.push(`${p}sections[${i}].offset must have non-negative integer 'line' and 'column'`);
      } else {
        if (sec.offset.line < prevLine || (sec.offset.line === prevLine && sec.offset.column < prevCol)) {
          errors.push(`${p}sections[${i}].offset is not in ascending order`);
        }
        prevLine = sec.offset.line;
        prevCol = sec.offset.column;
      }
      if (sec.map && typeof sec.map === 'object') {
        errors.push(...validateSourceMapStructure(sec.map, `${prefix ? `${prefix}.` : ''}sections[${i}].map`, depth + 1));
      } else if (typeof sec.url !== 'string') {
        errors.push(`${p}sections[${i}] must contain a 'map' object (or legacy 'url' string)`);
      }
    }
    return errors;
  }

  // Standard v3 source map checks
  if (!Array.isArray(map.sources)) {
    errors.push(`${p}Missing or non-array 'sources' field`);
  } else {
    for (let i = 0; i < map.sources.length; i++) {
      if (map.sources[i] !== null && typeof map.sources[i] !== 'string') {
        errors.push(`${p}sources[${i}] must be a string or null`);
        break;
      }
    }
  }

  if (typeof map.mappings !== 'string') {
    errors.push(`${p}Missing or non-string 'mappings' field`);
  }

  if (map.names !== undefined) {
    if (!Array.isArray(map.names)) {
      errors.push(`${p}'names' must be an array of strings`);
    } else {
      for (let i = 0; i < map.names.length; i++) {
        if (typeof map.names[i] !== 'string') {
          errors.push(`${p}names[${i}] must be a string`);
          break;
        }
      }
    }
  }

  if (map.sourcesContent !== undefined) {
    if (!Array.isArray(map.sourcesContent)) {
      errors.push(`${p}'sourcesContent' must be an array`);
    } else if (Array.isArray(map.sources) && map.sourcesContent.length > map.sources.length) {
      errors.push(`${p}'sourcesContent' length (${map.sourcesContent.length}) exceeds 'sources' length (${map.sources.length})`);
    }
  }

  const ignoreList = map.ignoreList ?? map.x_google_ignoreList;
  if (ignoreList !== undefined) {
    if (!Array.isArray(ignoreList)) {
      errors.push(`${p}'ignoreList' must be an array of source indices`);
    } else if (Array.isArray(map.sources)) {
      for (const idx of ignoreList) {
        if (!Number.isInteger(idx) || idx < 0 || idx >= map.sources.length) {
          errors.push(`${p}'ignoreList' contains out-of-bounds index ${JSON.stringify(idx)}`);
          break;
        }
      }
    }
  }

  return errors;
}

/**
 * Flatten all standard sub-maps inside a standard or Indexed source map for uniform inspection.
 */
export function collectSubMaps(map, depth = 0) {
  if (depth > MAX_SECTION_DEPTH) return [];
  if (Array.isArray(map.sections)) {
    const out = [];
    for (const sec of map.sections) {
      if (sec && sec.map && typeof sec.map === 'object') {
        out.push(...collectSubMaps(sec.map, depth + 1));
      }
    }
    return out;
  }
  return [map];
}
