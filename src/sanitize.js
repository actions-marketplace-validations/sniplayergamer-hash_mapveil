/**
 * Deterministic production source map & bundle sanitizer.
 * - Strips sourcesContent while preserving valid ECMA-426 VLQ mappings
 * - Strips inline data: source maps and/or external sourceMappingURL pragmas from JS/CSS
 * - Normalizes leaked developer machine paths (/Users/..., C:\Users\..., file:///) to relative POSIX paths
 * - Optionally archives raw .map files to a separate private directory for Sentry/Datadog upload
 */

import fs from 'node:fs';
import path from 'node:path';
import { parseSourceMapJson } from './parser.js';

const JS_INLINE_PRAGMA_RE = /^[ \t]*\/\/[#@]\s*sourceMappingURL=data:[^\r\n]*\r?\n?/gm;
const CSS_INLINE_PRAGMA_RE = /\/\*[#@]\s*sourceMappingURL=data:[^*]*\*\/[ \t]*\r?\n?/g;
const JS_ANY_PRAGMA_RE = /^[ \t]*\/\/[#@]\s*sourceMappingURL=[^\r\n]*\r?\n?/gm;
const CSS_ANY_PRAGMA_RE = /\/\*[#@]\s*sourceMappingURL=[^*]*\*\/[ \t]*\r?\n?/g;

const MAX_DEPTH = 32;
const MAX_SECTION_DEPTH = 16;
const ANCHOR_SEGMENTS = new Set(['src', 'lib', 'app', 'packages', 'pkg', 'components', 'pages', 'server', 'client', 'shared', 'core', 'modules', 'node_modules']);

/**
 * Deterministically normalize a source path to strip developer machine prefixes
 * (`/Users/alice/repo/src/a.ts` -> `src/a.ts`, `C:\Users\bob\work\lib\x.js` -> `lib/x.js`).
 */
export function normalizeSourcePath(rawPath) {
  if (typeof rawPath !== 'string' || rawPath.length === 0) return rawPath;

  let p = rawPath.trim();

  // Strip file:// URI prefix
  if (/^file:\/\//i.test(p)) {
    p = p.replace(/^file:\/+/i, '/');
    // Windows drive inside file:///C:/...
    if (/^\/[A-Za-z]:\//.test(p)) {
      p = p.slice(1);
    }
  }

  // Strip webpack://pkg-name/ or vite/turbopack scheme prefixes while preserving internal path
  const schemeMatch = /^(?:webpack|turbopack|vite|rsc):\/\/(?:@[^/]+\/[^/]+|[^/]*)\/(.*)$/i.exec(p);
  if (schemeMatch) {
    p = schemeMatch[1];
  }

  // Convert backslashes to POSIX forward slashes
  p = p.replace(/\\/g, '/');

  // If it's a developer absolute path (Unix /Users/..., /home/..., /root/..., or Windows C:/...)
  const isAbsDev = /^(?:\/Users\/|\/home\/|\/root\/|\/var\/folders\/|\/private\/tmp\/|[A-Za-z]:\/)/i.test(p);
  if (isAbsDev) {
    const parts = p.split('/').filter(Boolean);
    // Find the first well-known project anchor segment (e.g., src, packages, node_modules)
    let anchorIdx = -1;
    for (let i = 0; i < parts.length - 1; i++) {
      if (ANCHOR_SEGMENTS.has(parts[i])) {
        anchorIdx = i;
        break;
      }
    }
    if (anchorIdx !== -1) {
      return parts.slice(anchorIdx).join('/');
    }
    // Fallback: keep only last 2 segments (or basename) without username
    if (parts.length >= 2 && !/^(?:Users|home|root)$/i.test(parts[parts.length - 2])) {
      return parts.slice(-2).join('/');
    }
    return parts[parts.length - 1] || 'unknown';
  }

  // Clean redundant leading ./ or ../ traversal sequences only if they escape excessively
  return p.replace(/^(?:\.\/)+/, '');
}

/**
 * Sanitize a parsed ECMA-426 source map object (returns a deep-cloned sanitized object + stats).
 */
export function sanitizeMapObject(map, options = {}) {
  const stripSourcesContent = options.stripSourcesContent !== false;
  const normalizePaths = options.normalizePaths !== false;

  const clone = structuredClone(map);
  const stats = {
    strippedSourcesContentCount: 0,
    normalizedPathsCount: 0,
  };

  function processNode(node, depth = 0) {
    if (!node || typeof node !== 'object' || depth > MAX_SECTION_DEPTH) return;
    if (Array.isArray(node.sections)) {
      for (const sec of node.sections) {
        if (sec && sec.map) processNode(sec.map, depth + 1);
      }
      return;
    }

    if (stripSourcesContent && Object.prototype.hasOwnProperty.call(node, 'sourcesContent')) {
      if (Array.isArray(node.sourcesContent)) {
        stats.strippedSourcesContentCount += node.sourcesContent.filter((c) => typeof c === 'string' && c.length > 0).length;
      }
      delete node.sourcesContent;
    }

    if (normalizePaths) {
      if (typeof node.sourceRoot === 'string' && node.sourceRoot.length > 0) {
        const normRoot = normalizeSourcePath(node.sourceRoot);
        if (normRoot !== node.sourceRoot) {
          stats.normalizedPathsCount++;
          // If absolute developer path was in sourceRoot, clear sourceRoot or keep safe relative prefix
          node.sourceRoot = /^(?:\/|[A-Za-z]:\/)/.test(node.sourceRoot) ? '' : normRoot;
        }
      }
      if (Array.isArray(node.sources)) {
        node.sources = node.sources.map((src) => {
          if (typeof src !== 'string') return src;
          const norm = normalizeSourcePath(src);
          if (norm !== src) stats.normalizedPathsCount++;
          return norm;
        });
      }
    }
  }

  processNode(clone);
  return { map: clone, stats };
}

/**
 * Strip inline and/or external sourceMappingURL pragmas from JS/CSS bundle text.
 */
export function sanitizeBundleText(text, kind = 'js', options = {}) {
  const stripInline = options.stripInline !== false;
  const stripUrl = Boolean(options.stripUrl);
  let out = text;
  let removedInline = 0;
  let removedExternal = 0;

  if (stripUrl) {
    const re = kind === 'css' ? CSS_ANY_PRAGMA_RE : JS_ANY_PRAGMA_RE;
    out = out.replace(re, (m) => {
      if (m.toLowerCase().includes('sourcemappingurl=data:')) removedInline++;
      else removedExternal++;
      return '';
    });
  } else if (stripInline) {
    const re = kind === 'css' ? CSS_INLINE_PRAGMA_RE : JS_INLINE_PRAGMA_RE;
    out = out.replace(re, () => {
      removedInline++;
      return '';
    });
  }

  return { text: out, removedInline, removedExternal };
}

/**
 * Sanitize a build directory (or single file) deterministically into `outDir` (or `--dry-run`).
 */
export function sanitizeTarget(srcPath, options = {}) {
  const resolvedSrc = path.resolve(srcPath);
  if (!fs.existsSync(resolvedSrc)) {
    throw new Error(`Source path does not exist: ${srcPath}`);
  }

  const dryRun = Boolean(options.dryRun);
  const archiveMapsDir = options.archiveMapsDir ? path.resolve(options.archiveMapsDir) : null;
  const outDir = options.outDir ? path.resolve(options.outDir) : null;

  if (!dryRun && !outDir) {
    throw new Error('Either --out <dir> or --dry-run must be specified for sanitize.');
  }
  const isSubPath = (parent, child) => {
    const rel = path.relative(parent, child);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  };
  if (!dryRun && outDir && isSubPath(resolvedSrc, outDir) && !options.inPlace) {
    throw new Error('Refusing to write --out inside source directory (would overwrite or recurse). Choose a separate --out directory.');
  }
  if (!dryRun && outDir && archiveMapsDir && isSubPath(outDir, archiveMapsDir)) {
    throw new Error('Refusing to place --archive-maps inside --out (would expose private source maps in public output).');
  }

  const stripUrl = options.stripUrl !== undefined ? Boolean(options.stripUrl) : Boolean(archiveMapsDir);
  const stripInline = options.stripInline !== false;
  const stripSourcesContent = options.stripSourcesContent !== false;
  const normalizePaths = options.normalizePaths !== false;

  const srcStat = fs.statSync(resolvedSrc);
  const isDir = srcStat.isDirectory();
  const baseSrcDir = isDir ? resolvedSrc : path.dirname(resolvedSrc);
  const realBaseSrc = fs.realpathSync(baseSrcDir);

  const report = {
    source: srcPath,
    outDir: dryRun ? null : outDir,
    archiveMapsDir: dryRun ? null : archiveMapsDir,
    dryRun,
    filesProcessed: 0,
    mapsSanitized: 0,
    mapsArchived: 0,
    sourcesContentStripped: 0,
    pathsNormalized: 0,
    inlinePragmasRemoved: 0,
    externalPragmasRemoved: 0,
    bytesBefore: 0,
    bytesAfter: 0,
    actions: [],
  };

  function collectAllFiles(dirAbs, depth = 0) {
    if (depth > MAX_DEPTH) return [];
    const files = [];
    const entries = fs.readdirSync(dirAbs, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.name === 'node_modules' || entry.name === '.git') continue;
      const full = path.join(dirAbs, entry.name);
      if (entry.isDirectory()) {
        files.push(...collectAllFiles(full, depth + 1));
      } else if (entry.isFile()) {
        files.push(full);
      } else if (entry.isSymbolicLink()) {
        try {
          const real = fs.realpathSync(full);
          const relCheck = path.relative(realBaseSrc, real);
          if (!relCheck.startsWith('..') && !path.isAbsolute(relCheck) && fs.statSync(real).isFile()) {
            files.push(full);
          }
        } catch (err) {
          const relPosix = path.relative(baseSrcDir, full).split(path.sep).join("/");
          report.actions.push({ file: relPosix, action: "skipped-broken-symlink", note: err.message });
        }
      }
    }
    return files;
  }

  const files = isDir ? collectAllFiles(resolvedSrc) : [resolvedSrc];

  for (const absFile of files) {
    const rel = path.relative(baseSrcDir, absFile);
    const relPosix = rel.split(path.sep).join('/');
    const ext = path.extname(absFile).toLowerCase();
    const origBuf = fs.readFileSync(absFile);
    report.filesProcessed++;
    report.bytesBefore += origBuf.length;

    const destFile = outDir ? path.join(outDir, rel) : null;

    if (ext === '.map') {
      if (archiveMapsDir) {
        // Copy untouched raw .map to private archive dir, omit from public outDir
        const archiveFile = path.join(archiveMapsDir, rel);
        if (!dryRun) {
          fs.mkdirSync(path.dirname(archiveFile), { recursive: true });
          fs.writeFileSync(archiveFile, origBuf);
        }
        report.mapsArchived++;
        report.actions.push({ file: relPosix, action: 'archived-and-omitted-from-out' });
        continue;
      }

      const parsed = parseSourceMapJson(origBuf.toString('utf8'));
      if (!parsed.ok) {
        // Copy through untouched if corrupt JSON, but log action
        report.bytesAfter += origBuf.length;
        if (!dryRun && destFile) {
          fs.mkdirSync(path.dirname(destFile), { recursive: true });
          fs.writeFileSync(destFile, origBuf);
        }
        report.actions.push({ file: relPosix, action: 'copied-unparsed-map', note: parsed.error });
        continue;
      }

      const { map: cleanMap, stats } = sanitizeMapObject(parsed.map, { stripSourcesContent, normalizePaths });
      const outJson = `${JSON.stringify(cleanMap)}\n`;
      const outBytes = Buffer.byteLength(outJson, 'utf8');
      report.bytesAfter += outBytes;
      report.mapsSanitized++;
      report.sourcesContentStripped += stats.strippedSourcesContentCount;
      report.pathsNormalized += stats.normalizedPathsCount;

      if (!dryRun && destFile) {
        fs.mkdirSync(path.dirname(destFile), { recursive: true });
        fs.writeFileSync(destFile, outJson, 'utf8');
      }
      report.actions.push({
        file: relPosix,
        action: 'sanitized-map',
        strippedSourcesContent: stats.strippedSourcesContentCount,
        normalizedPaths: stats.normalizedPathsCount,
        bytesSaved: origBuf.length - outBytes,
      });
      continue;
    }

    if (ext === '.js' || ext === '.mjs' || ext === '.cjs' || ext === '.css') {
      const kind = ext === '.css' ? 'css' : 'js';
      const origText = origBuf.toString('utf8');
      const res = sanitizeBundleText(origText, kind, { stripInline, stripUrl });
      const outBytes = Buffer.byteLength(res.text, 'utf8');
      report.bytesAfter += outBytes;
      report.inlinePragmasRemoved += res.removedInline;
      report.externalPragmasRemoved += res.removedExternal;

      if (!dryRun && destFile) {
        fs.mkdirSync(path.dirname(destFile), { recursive: true });
        fs.writeFileSync(destFile, res.text, 'utf8');
      }
      if (res.removedInline > 0 || res.removedExternal > 0) {
        report.actions.push({
          file: relPosix,
          action: 'sanitized-bundle',
          removedInline: res.removedInline,
          removedExternal: res.removedExternal,
          bytesSaved: origBuf.length - outBytes,
        });
      }
      continue;
    }

    // Other files (HTML, images, JSON, etc.) copied verbatim
    report.bytesAfter += origBuf.length;
    if (!dryRun && destFile) {
      fs.mkdirSync(path.dirname(destFile), { recursive: true });
      fs.writeFileSync(destFile, origBuf);
    }
  }

  return report;
}
