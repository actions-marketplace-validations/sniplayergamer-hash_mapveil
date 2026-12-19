/**
 * Safe offline directory/file discovery, audit orchestrator, and source map inspector.
 * Protects against symlink escapes, excessive recursion depth, and oversized binary/map files.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  extractPragmas,
  decodeInlineDataUrl,
  parseSourceMapJson,
  collectSubMaps,
} from './parser.js';
import { validateMapVlq } from './vlq.js';
import {
  auditSourceMapObject,
  auditNpmExposure,
  makeFinding,
  INTERNAL_URL_RE,
  UNSAFE_SCHEME_RE,
  formatBytes,
} from './rules.js';

const DEFAULT_IGNORED_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', '.cache', '__pycache__']);
const JS_EXTS = new Set(['.js', '.mjs', '.cjs']);
const CSS_EXTS = new Set(['.css']);
const MAX_DEPTH = 32;
const DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024; // 50 MiB

function toPosix(p) {
  return p.split(path.sep).join('/');
}

function isInsideRoot(realRoot, candidateRealPath) {
  const rel = path.relative(realRoot, candidateRealPath);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * Discover JS, CSS, and .map files safely within a file or directory target.
 */
export function discoverFiles(targetPath, options = {}) {
  const resolvedTarget = path.resolve(targetPath);
  if (!fs.existsSync(resolvedTarget)) {
    throw new Error(`Target path does not exist: ${targetPath}`);
  }

  const stat = fs.lstatSync(resolvedTarget);
  if (stat.isFile()) {
    const ext = path.extname(resolvedTarget).toLowerCase();
    const rootDir = path.dirname(resolvedTarget);
    const rel = path.basename(resolvedTarget);
    return {
      rootDir,
      realRoot: fs.realpathSync(rootDir),
      isSingleFile: true,
      jsFiles: JS_EXTS.has(ext) ? [{ abs: resolvedTarget, rel }] : [],
      cssFiles: CSS_EXTS.has(ext) ? [{ abs: resolvedTarget, rel }] : [],
      mapFiles: ext === '.map' ? [{ abs: resolvedTarget, rel }] : [],
      skipped: [],
    };
  }

  if (!stat.isDirectory()) {
    throw new Error(`Target path is neither a file nor a directory: ${targetPath}`);
  }

  const realRoot = fs.realpathSync(resolvedTarget);
  const extraIgnore = new Set(Array.isArray(options.ignore) ? options.ignore : []);
  const jsFiles = [];
  const cssFiles = [];
  const mapFiles = [];
  const skipped = [];

  function walk(dirAbs, depth) {
    if (depth > MAX_DEPTH) {
      skipped.push({ file: toPosix(path.relative(resolvedTarget, dirAbs)), reason: `Exceeded max directory depth (${MAX_DEPTH})` });
      return;
    }

    let entries;
    try {
      entries = fs.readdirSync(dirAbs, { withFileTypes: true });
    } catch (err) {
      skipped.push({ file: toPosix(path.relative(resolvedTarget, dirAbs)), reason: `Unreadable directory: ${err.message}` });
      return;
    }

    // Deterministic sort order
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const fullAbs = path.join(dirAbs, entry.name);
      const rel = toPosix(path.relative(resolvedTarget, fullAbs));

      if (entry.isDirectory()) {
        if (DEFAULT_IGNORED_DIRS.has(entry.name) || extraIgnore.has(entry.name) || extraIgnore.has(rel)) {
          continue;
        }
        walk(fullAbs, depth + 1);
      } else if (entry.isSymbolicLink()) {
        // Resolve symlink and block traversal outside target root
        try {
          const targetReal = fs.realpathSync(fullAbs);
          if (!isInsideRoot(realRoot, targetReal)) {
            skipped.push({ file: rel, reason: 'Symlink escapes target root (blocked)' });
            continue;
          }
          const targetStat = fs.statSync(targetReal);
          if (targetStat.isFile()) {
            classifyFile(fullAbs, rel);
          }
        } catch {
          skipped.push({ file: rel, reason: 'Broken symlink skipped' });
        }
      } else if (entry.isFile()) {
        if (extraIgnore.has(entry.name) || extraIgnore.has(rel)) continue;
        classifyFile(fullAbs, rel);
      }
    }
  }

  function classifyFile(abs, rel) {
    const ext = path.extname(abs).toLowerCase();
    if (ext === '.map') {
      mapFiles.push({ abs, rel });
    } else if (JS_EXTS.has(ext)) {
      jsFiles.push({ abs, rel });
    } else if (CSS_EXTS.has(ext)) {
      cssFiles.push({ abs, rel });
    }
  }

  walk(resolvedTarget, 0);

  return {
    rootDir: resolvedTarget,
    realRoot,
    isSingleFile: false,
    jsFiles,
    cssFiles,
    mapFiles,
    skipped,
  };
}

/**
 * Run a full offline audit on a file or directory target.
 */
export function auditTarget(targetPath, options = {}) {
  const maxFileBytes = Number.isInteger(options.maxFileBytes) && options.maxFileBytes > 0
    ? options.maxFileBytes
    : DEFAULT_MAX_FILE_BYTES;

  const discovery = discoverFiles(targetPath, options);
  const findings = [];
  const push = (f) => { if (f) findings.push(f); };

  const mapDebugIds = new Map(); // absPath -> debugId | null
  const auditedMapAbs = new Set();

  // 1. Audit all standalone .map files
  for (const mf of discovery.mapFiles) {
    const stat = fs.statSync(mf.abs);
    if (stat.size > maxFileBytes) {
      push(makeFinding(
        'MV014',
        mf.rel,
        `Source map exceeds max file size limit (${formatBytes(stat.size)} > ${formatBytes(maxFileBytes)}); skipped deep parse.`,
        {},
        options,
      ));
      continue;
    }

    const rawText = fs.readFileSync(mf.abs, 'utf8');
    const parsed = parseSourceMapJson(rawText);
    auditedMapAbs.add(mf.abs);

    if (!parsed.ok) {
      push(makeFinding('MV009', mf.rel, parsed.error, {}, options));
      continue;
    }

    const res = auditSourceMapObject(parsed.map, mf.rel, stat.size, options);
    findings.push(...res.findings);
    mapDebugIds.set(mf.abs, res.debugId);
  }

  // 2. Audit JS and CSS bundles for pragmas, inline maps, broken links, and debugId mismatches
  const bundles = [
    ...discovery.jsFiles.map((f) => ({ ...f, kind: 'js' })),
    ...discovery.cssFiles.map((f) => ({ ...f, kind: 'css' })),
  ];

  for (const bf of bundles) {
    const stat = fs.statSync(bf.abs);
    if (stat.size > maxFileBytes) {
      discovery.skipped.push({ file: bf.rel, reason: `Bundle exceeds max file size (${formatBytes(stat.size)})` });
      continue;
    }

    const text = fs.readFileSync(bf.abs, 'utf8');
    const pragmas = extractPragmas(text, bf.kind);

    // MV011: Legacy //@ pragma
    for (const p of pragmas.sourceMapPragmas) {
      if (p.legacy) {
        push(makeFinding(
          'MV011',
          bf.rel,
          `Legacy '//@ sourceMappingURL=' syntax used; prefer standard '//# sourceMappingURL='.`,
          { line: p.line },
          options,
        ));
      }
    }

    const eff = pragmas.effectiveSourceMap;
    if (!eff) continue;

    const url = eff.url;

    // Inline data: source map
    if (url.toLowerCase().startsWith('data:')) {
      push(makeFinding(
        'MV002',
        bf.rel,
        `Inline data: source map embedded directly in ${bf.kind.toUpperCase()} bundle.`,
        { line: eff.line },
        options,
      ));

      const decoded = decodeInlineDataUrl(url);
      if (!decoded.ok) {
        push(makeFinding('MV009', bf.rel, decoded.error, { line: eff.line }, options));
      } else {
        const parsed = parseSourceMapJson(decoded.text);
        if (!parsed.ok) {
          push(makeFinding('MV009', bf.rel, `Inline source map invalid JSON: ${parsed.error}`, { line: eff.line }, options));
        } else {
          const inlineRes = auditSourceMapObject(parsed.map, `${bf.rel} (inline map)`, decoded.rawBytes, options);
          findings.push(...inlineRes.findings);
          if (pragmas.effectiveDebugId && inlineRes.debugId && pragmas.effectiveDebugId.debugId !== inlineRes.debugId) {
            push(makeFinding(
              'MV012',
              bf.rel,
              `Bundle debugId (${pragmas.effectiveDebugId.debugId}) does not match inline map debugId (${inlineRes.debugId}).`,
              { line: pragmas.effectiveDebugId.line, forceSeverity: 'error' },
              options,
            ));
          }
        }
      }
      continue;
    }

    // External sourceMappingURL
    push(makeFinding(
      'MV006',
      bf.rel,
      `Public sourceMappingURL pragma points to '${url}'.`,
      { line: eff.line, detail: { url } },
      options,
    ));

    if (INTERNAL_URL_RE.test(url)) {
      push(makeFinding(
        'MV005',
        bf.rel,
        `sourceMappingURL points to internal/localhost URL '${url}'.`,
        { line: eff.line },
        options,
      ));
      continue;
    }

    if (UNSAFE_SCHEME_RE.test(url)) {
      push(makeFinding(
        'MV008',
        bf.rel,
        `Unsafe URI scheme in sourceMappingURL '${url}'.`,
        { line: eff.line },
        options,
      ));
      continue;
    }

    // Skip remote https:// URLs for local disk existence checks
    if (/^https?:\/\//i.test(url)) {
      continue;
    }

    // Strip query string / fragment before resolving local file
    const cleanRel = url.split(/[?#]/)[0];
    let decodedRel;
    try {
      decodedRel = decodeURIComponent(cleanRel);
    } catch {
      push(makeFinding('MV008', bf.rel, `Malformed percent-encoding in sourceMappingURL '${url}'.`, { line: eff.line }, options));
      continue;
    }

    const candidateAbs = path.resolve(path.dirname(bf.abs), decodedRel);
    if (!isInsideRoot(discovery.rootDir, candidateAbs)) {
      push(makeFinding(
        'MV008',
        bf.rel,
        `sourceMappingURL '${url}' escapes target root directory.`,
        { line: eff.line },
        options,
      ));
      continue;
    }

    if (!fs.existsSync(candidateAbs)) {
      push(makeFinding(
        'MV007',
        bf.rel,
        `sourceMappingURL '${url}' points to missing file '${toPosix(path.relative(discovery.rootDir, candidateAbs))}'.`,
        { line: eff.line },
        options,
      ));
      continue;
    }
    const candidateReal = fs.realpathSync(candidateAbs);
    if (!isInsideRoot(discovery.realRoot, candidateReal)) {
      push(makeFinding(
        'MV008',
        bf.rel,
        `sourceMappingURL '${url}' resolves via symlink outside target root directory.`,
        { line: eff.line },
        options,
      ));
      continue;
    }
    if (!fs.statSync(candidateReal).isFile()) {
      push(makeFinding(
        'MV007',
        bf.rel,
        `sourceMappingURL '${url}' does not point to a regular file.`,
        { line: eff.line },
        options,
      ));
      continue;
    }

    // Cross-check debugId between bundle and target .map
    const targetMapDebugId = mapDebugIds.get(candidateAbs);
    if (pragmas.effectiveDebugId && targetMapDebugId && pragmas.effectiveDebugId.debugId !== targetMapDebugId) {
      push(makeFinding(
        'MV012',
        bf.rel,
        `Bundle debugId (${pragmas.effectiveDebugId.debugId}) does not match target map debugId (${targetMapDebugId}).`,
        { line: pragmas.effectiveDebugId.line, forceSeverity: 'error' },
        options,
      ));
    }
  }

  // 3. MV013: npm publish exposure check (only on directory scans)
  if (!discovery.isSingleFile) {
    const npmFindings = auditNpmExposure(
      discovery.rootDir,
      discovery.mapFiles.map((m) => m.rel),
      options,
    );
    findings.push(...npmFindings);
  }

  // Deterministic finding order: file -> line -> ruleId
  findings.sort((a, b) =>
    a.file.localeCompare(b.file) ||
    (a.line - b.line) ||
    a.ruleId.localeCompare(b.ruleId)
  );

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;

  return {
    target: targetPath,
    profile: options.profile || 'prod',
    summary: {
      filesScanned: discovery.jsFiles.length + discovery.cssFiles.length + discovery.mapFiles.length,
      jsFiles: discovery.jsFiles.length,
      cssFiles: discovery.cssFiles.length,
      mapFiles: discovery.mapFiles.length,
      skippedFiles: discovery.skipped.length,
      errors: errorCount,
      warnings: warningCount,
      totalFindings: findings.length,
    },
    skipped: discovery.skipped,
    findings,
  };
}

/**
 * Inspect a single .map file and return structured inventory statistics.
 */
export function inspectSourceMap(mapFilePath, options = {}) {
  const maxFileBytes = Number.isInteger(options.maxFileBytes) && options.maxFileBytes > 0 ? options.maxFileBytes : DEFAULT_MAX_FILE_BYTES;
  const resolved = path.resolve(mapFilePath);
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    throw new Error(`Source map file not found: ${mapFilePath}`);
  }
  const rawBytes = fs.statSync(resolved).size;
  if (rawBytes > maxFileBytes) {
    throw new Error(`Source map exceeds max file size limit (${formatBytes(rawBytes)} > ${formatBytes(maxFileBytes)}): ${mapFilePath}`);
  }
  const text = fs.readFileSync(resolved, 'utf8');
  const parsed = parseSourceMapJson(text);
  if (!parsed.ok) {
    throw new Error(parsed.error);
  }

  const map = parsed.map;
  const isIndexed = Array.isArray(map.sections);
  const subMaps = collectSubMaps(map);
  const vlq = validateMapVlq(map);

  const allSources = [];
  let sourcesContentFiles = 0;
  let sourcesContentBytes = 0;
  let totalNames = 0;

  for (const sub of subMaps) {
    if (Array.isArray(sub.sources)) {
      for (const s of sub.sources) {
        if (typeof s === 'string') allSources.push(s);
      }
    }
    if (Array.isArray(sub.sourcesContent)) {
      for (const c of sub.sourcesContent) {
        if (typeof c === 'string' && c.length > 0) {
          sourcesContentFiles++;
          sourcesContentBytes += Buffer.byteLength(c, 'utf8');
        }
      }
    }
    if (Array.isArray(sub.names)) {
      totalNames += sub.names.length;
    }
  }

  return {
    file: mapFilePath,
    version: map.version ?? null,
    indexed: isIndexed,
    sectionCount: isIndexed ? map.sections.length : 0,
    debugId: typeof map.debugId === 'string' ? map.debugId : null,
    rawBytes,
    sourcesCount: allSources.length,
    sourcesContentFiles,
    sourcesContentBytes,
    sourcesContentPercent: rawBytes > 0 ? Math.round((sourcesContentBytes / rawBytes) * 1000) / 10 : 0,
    namesCount: totalNames,
    vlqValid: vlq.valid,
    vlqErrors: vlq.errors,
    vlqStats: vlq.stats,
    sampleSources: allSources.slice(0, 10),
  };
}
