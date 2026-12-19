/**
 * Zero-dependency ECMA-426 Base64-VLQ decoder, validator, and stack-frame resolver.
 * Supports both standard v3 source maps and Indexed Source Maps (`sections`).
 */

const BASE64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const CHAR_TO_INT = new Int8Array(128).fill(-1);
for (let i = 0; i < BASE64_CHARS.length; i++) {
  CHAR_TO_INT[BASE64_CHARS.charCodeAt(i)] = i;
}

const VLQ_BASE_SHIFT = 5;
const VLQ_BASE = 1 << VLQ_BASE_SHIFT; // 32
const VLQ_BASE_MASK = VLQ_BASE - 1; // 31
const VLQ_CONTINUATION_BIT = VLQ_BASE; // 32
const MAX_VLQ_SHIFTS = 6;
const MAX_SECTION_DEPTH = 16; // 30 bits max signed value prevents JS bitwise overflow

/**
 * Decode a single VLQ signed integer starting at `index` in `str`.
 * Returns `{ value, nextIndex }` or `{ error }`.
 */
export function decodeVlqValue(str, startIndex) {
  let result = 0;
  let shift = 0;
  let index = startIndex;
  let digits = 0;

  while (index < str.length) {
    const code = str.charCodeAt(index);
    const digit = code < 128 ? CHAR_TO_INT[code] : -1;
    if (digit === -1) {
      return { error: `Invalid Base64-VLQ character '${str[index]}' at offset ${index}` };
    }
    index++;
    digits++;

    const continuation = (digit & VLQ_CONTINUATION_BIT) !== 0;
    const lowBits = digit & VLQ_BASE_MASK;
    if (digits > MAX_VLQ_SHIFTS) {
      return { error: `VLQ integer overflow (exceeded ${MAX_VLQ_SHIFTS} digits) at offset ${startIndex}` };
    }
    result += lowBits << shift;
    shift += VLQ_BASE_SHIFT;

    if (!continuation) {
      const isNegative = (result & 1) === 1;
      const magnitude = result >>> 1;
      // ECMA-426: negative zero (result === 1) represents -0 (or -2^31 in some decoders); treat as 0
      const value = isNegative ? -magnitude : magnitude;
      return { value, nextIndex: index };
    }
  }

  return { error: `Truncated VLQ sequence with continuation bit set at offset ${startIndex}` };
}

/**
 * Validate and optionally decode all segments of a standard v3 source map `mappings` string.
 * @param {object} map - Parsed ECMA-426 source map object
 * @param {object} [options]
 * @param {boolean} [options.collectSegments=false] - Whether to keep decoded per-line segments
 * @param {number} [options.maxErrors=20] - Cap collected validation error messages
 */
export function parseMappings(map, options = {}) {
  const collectSegments = Boolean(options.collectSegments);
  const maxErrors = Number.isInteger(options.maxErrors) && options.maxErrors > 0 ? options.maxErrors : 20;

  const mappings = typeof map.mappings === 'string' ? map.mappings : '';
  const sourcesLen = Array.isArray(map.sources) ? map.sources.length : 0;
  const namesLen = Array.isArray(map.names) ? map.names.length : 0;

  const errors = [];
  const lines = collectSegments ? [] : null;

  let generatedLine = 0;
  let generatedColumn = 0;
  let sourceIndex = 0;
  let originalLine = 0;
  let originalColumn = 0;
  let nameIndex = 0;

  let totalSegments = 0;
  let mappedSegments = 0;
  let namedSegments = 0;
  let lineCount = mappings.length === 0 ? 0 : 1;
  let currentLineSegments = collectSegments ? [] : null;

  let i = 0;
  const len = mappings.length;

  const pushError = (msg) => {
    if (errors.length < maxErrors) {
      errors.push(msg);
    }
  };

  while (i < len) {
    const ch = mappings.charCodeAt(i);
    if (ch === 59) { // ';'
      if (collectSegments) {
        lines.push(currentLineSegments);
        currentLineSegments = [];
      }
      generatedLine++;
      lineCount++;
      generatedColumn = 0;
      i++;
      continue;
    }
    if (ch === 44) { // ','
      i++;
      continue;
    }

    // Decode a segment until ',' or ';' or EOF
    const fields = [];
    const segStart = i;
    while (i < len) {
      const c = mappings.charCodeAt(i);
      if (c === 44 || c === 59) break;
      const decoded = decodeVlqValue(mappings, i);
      if (decoded.error) {
        pushError(`Line ${generatedLine + 1}: ${decoded.error}`);
        // Skip to next separator to continue auditing
        while (i < len && mappings.charCodeAt(i) !== 44 && mappings.charCodeAt(i) !== 59) {
          i++;
        }
        fields.length = 0;
        break;
      }
      fields.push(decoded.value);
      i = decoded.nextIndex;
      if (fields.length > 5) {
        pushError(`Line ${generatedLine + 1} offset ${segStart}: VLQ segment has >5 fields`);
        while (i < len && mappings.charCodeAt(i) !== 44 && mappings.charCodeAt(i) !== 59) {
          i++;
        }
        fields.length = 0;
        break;
      }
    }

    if (fields.length === 0) continue;

    if (fields.length !== 1 && fields.length !== 4 && fields.length !== 5) {
      pushError(`Line ${generatedLine + 1} offset ${segStart}: invalid VLQ segment field count (${fields.length}; expected 1, 4, or 5)`);
      continue;
    }

    totalSegments++;
    generatedColumn += fields[0];
    if (generatedColumn < 0) {
      pushError(`Line ${generatedLine + 1}: negative generated column (${generatedColumn})`);
    }

    if (fields.length >= 4) {
      sourceIndex += fields[1];
      originalLine += fields[2];
      originalColumn += fields[3];
      mappedSegments++;

      if (sourceIndex < 0 || sourceIndex >= sourcesLen) {
        pushError(`Line ${generatedLine + 1}: sourceIndex ${sourceIndex} out of bounds (sources.length=${sourcesLen})`);
      }
      if (originalLine < 0 || originalColumn < 0) {
        pushError(`Line ${generatedLine + 1}: negative original position (${originalLine}:${originalColumn})`);
      }

      let segNameIndex = -1;
      if (fields.length === 5) {
        nameIndex += fields[4];
        namedSegments++;
        segNameIndex = nameIndex;
        if (nameIndex < 0 || nameIndex >= namesLen) {
          pushError(`Line ${generatedLine + 1}: nameIndex ${nameIndex} out of bounds (names.length=${namesLen})`);
        }
      }

      if (collectSegments) {
        currentLineSegments.push({
          genCol: generatedColumn,
          sourceIndex,
          origLine: originalLine,
          origCol: originalColumn,
          nameIndex: segNameIndex,
        });
      }
    } else if (collectSegments) {
      currentLineSegments.push({
        genCol: generatedColumn,
        sourceIndex: -1,
        origLine: -1,
        origCol: -1,
        nameIndex: -1,
      });
    }
  }

  if (collectSegments && mappings.length > 0) {
    lines.push(currentLineSegments);
  }

  return {
    valid: errors.length === 0,
    errors,
    stats: {
      lineCount,
      totalSegments,
      mappedSegments,
      namedSegments,
    },
    lines,
  };
}

/**
 * Validate an ECMA-426 standard or Indexed (`sections`) source map's VLQ mappings.
 */
export function validateMapVlq(map, options = {}, depth = 0) {
  if (depth > MAX_SECTION_DEPTH) {
    return { valid: false, errors: [`Indexed source map nesting exceeds max depth (${MAX_SECTION_DEPTH})`], stats: { lineCount: 0, totalSegments: 0, mappedSegments: 0, namedSegments: 0 } };
  }
  if (Array.isArray(map.sections)) {
    const allErrors = [];
    let lineCount = 0;
    let totalSegments = 0;
    let mappedSegments = 0;
    let namedSegments = 0;

    for (let s = 0; s < map.sections.length; s++) {
      const section = map.sections[s];
      if (!section || typeof section !== 'object' || !section.map || typeof section.map !== 'object') {
        continue;
      }
      const res = validateMapVlq(section.map, options, depth + 1);
      for (const err of res.errors) {
        if (allErrors.length < (options.maxErrors || 20)) {
          allErrors.push(`section[${s}]: ${err}`);
        }
      }
      lineCount += res.stats.lineCount;
      totalSegments += res.stats.totalSegments;
      mappedSegments += res.stats.mappedSegments;
      namedSegments += res.stats.namedSegments;
    }

    return {
      valid: allErrors.length === 0,
      errors: allErrors,
      stats: { lineCount, totalSegments, mappedSegments, namedSegments },
    };
  }

  return parseMappings(map, { collectSegments: false, maxErrors: options.maxErrors });
}

/**
 * Resolve a generated position (1-based line, 0-based column) in a standard or Indexed source map.
 * Uses binary search over the generated line's sorted segments (greatest lower bound <= column).
 */
export function resolvePosition(map, line1Based, column0Based, depth = 0) {
  if (depth > MAX_SECTION_DEPTH) {
    return { found: false, reason: `Indexed source map nesting exceeds max depth (${MAX_SECTION_DEPTH})` };
  }
  if (!Number.isInteger(line1Based) || line1Based < 1) {
    throw new RangeError(`Line must be an integer >= 1 (got ${line1Based})`);
  }
  if (!Number.isInteger(column0Based) || column0Based < 0) {
    throw new RangeError(`Column must be an integer >= 0 (got ${column0Based})`);
  }

  const targetLine0 = line1Based - 1;

  // Handle Indexed Source Maps (`sections`)
  if (Array.isArray(map.sections)) {
    let matchedSection = null;
    for (const section of map.sections) {
      if (!section || !section.offset || !section.map) continue;
      const offLine = section.offset.line;
      const offCol = section.offset.column;
      if (offLine < targetLine0 || (offLine === targetLine0 && offCol <= column0Based)) {
        matchedSection = section;
      } else {
        break;
      }
    }
    if (!matchedSection) {
      return { found: false, reason: 'No indexed section covers the requested line:column' };
    }
    const relLine1 = (targetLine0 - matchedSection.offset.line) + 1;
    const relCol0 = targetLine0 === matchedSection.offset.line
      ? column0Based - matchedSection.offset.column
      : column0Based;
    return resolvePosition(matchedSection.map, relLine1, relCol0, depth + 1);
  }

  const parsed = parseMappings(map, { collectSegments: true });
  if (!parsed.lines || targetLine0 >= parsed.lines.length) {
    return { found: false, reason: `Line ${line1Based} exceeds mapped line count (${parsed.lines ? parsed.lines.length : 0})` };
  }

  const lineSegments = parsed.lines[targetLine0];
  if (!lineSegments || lineSegments.length === 0) {
    return { found: false, reason: `No mappings on generated line ${line1Based}` };
  }

  // Ensure segments are sorted by genCol for binary search
  const sorted = lineSegments.slice().sort((a, b) => a.genCol - b.genCol);

  let lo = 0;
  let hi = sorted.length - 1;
  let best = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (sorted[mid].genCol <= column0Based) {
      best = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }

  if (best === -1) {
    return { found: false, reason: `Column ${column0Based} precedes first mapped column (${sorted[0].genCol}) on line ${line1Based}` };
  }

  const seg = sorted[best];
  if (seg.sourceIndex < 0) {
    return { found: false, reason: 'Matched segment has no original source mapping (1-field unmapped segment)' };
  }

  const sources = Array.isArray(map.sources) ? map.sources : [];
  const names = Array.isArray(map.names) ? map.names : [];
  const sourcesContent = Array.isArray(map.sourcesContent) ? map.sourcesContent : null;

  const rawSource = sources[seg.sourceIndex] ?? null;
  const sourceRoot = typeof map.sourceRoot === 'string' && map.sourceRoot.length > 0 ? map.sourceRoot : '';
  const source = rawSource !== null && sourceRoot
    ? `${sourceRoot.replace(/\/+$/, '')}/${rawSource.replace(/^\/+/, '')}`
    : rawSource;

  let snippet = null;
  if (sourcesContent && typeof sourcesContent[seg.sourceIndex] === 'string') {
    const contentLines = sourcesContent[seg.sourceIndex].split(/\r?\n/);
    if (seg.origLine >= 0 && seg.origLine < contentLines.length) {
      snippet = contentLines[seg.origLine];
    }
  }

  return {
    found: true,
    generated: { line: line1Based, column: seg.genCol },
    original: {
      source,
      line: seg.origLine + 1,
      column: seg.origCol,
      name: seg.nameIndex >= 0 ? (names[seg.nameIndex] ?? null) : null,
    },
    snippet,
  };
}
