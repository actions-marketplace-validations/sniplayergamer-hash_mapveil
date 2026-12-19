/**
 * 14 ECMA-426 source map security, privacy, and integrity audit rules (MV001–MV014).
 */

import fs from 'node:fs';
import path from 'node:path';
import { collectSubMaps, validateSourceMapStructure } from './parser.js';
import { validateMapVlq } from './vlq.js';
import { scanTextForSecrets } from './secrets.js';

export const RULES = {
  MV001: {
    id: 'MV001',
    name: 'embedded-sources-content',
    severity: 'error',
    title: 'Embedded sourcesContent exposes original source code',
    help: 'Strip sourcesContent before production deploy or npm publish (catches bundler leaks such as Terser CVE-2026-140012).',
  },
  MV002: {
    id: 'MV002',
    name: 'inline-data-sourcemap',
    severity: 'error',
    title: 'Inline data: source map embedded in production bundle',
    help: 'Remove inline sourceMappingURL=data:... pragmas from production JS/CSS bundles to prevent source disclosure and bundle bloat.',
  },
  MV003: {
    id: 'MV003',
    name: 'embedded-secret-leak',
    severity: 'error',
    title: 'Suspected secret or credential embedded inside source map',
    help: 'Rotate the exposed credential immediately and remove it from source files and build artifacts.',
  },
  MV004: {
    id: 'MV004',
    name: 'developer-absolute-path-leak',
    severity: 'warning',
    title: 'Developer machine absolute path leaked in sources or sourceRoot',
    help: 'Normalize sources/sourceRoot to relative POSIX paths (e.g. via `mapveil sanitize --normalize-paths`).',
  },
  MV005: {
    id: 'MV005',
    name: 'internal-or-localhost-url',
    severity: 'warning',
    title: 'Localhost, private-network, or internal VCS URL in source map metadata',
    help: 'Replace localhost, RFC1918 private IPs, and git+ssh URLs with public or relative paths.',
  },
  MV006: {
    id: 'MV006',
    name: 'public-sourcemappingurl-pragma',
    severity: 'error',
    title: 'Public sourceMappingURL pragma exposed in production bundle',
    help: 'Use hidden source maps (strip sourceMappingURL for CDN deploy and upload .map files privately to your error tracker).',
  },
  MV007: {
    id: 'MV007',
    name: 'broken-sourcemappingurl-target',
    severity: 'warning',
    title: 'Broken or orphaned sourceMappingURL target',
    help: 'Ensure the referenced .map file exists beside the bundle or strip the dangling sourceMappingURL comment.',
  },
  MV008: {
    id: 'MV008',
    name: 'path-traversal-or-invalid-uri',
    severity: 'warning',
    title: 'Path traversal or unsafe URI in sourceMappingURL or sources',
    help: 'Ensure sourceMappingURL and sources entries do not escape the build root or use unsafe URI schemes.',
  },
  MV009: {
    id: 'MV009',
    name: 'invalid-ecma426-structure',
    severity: 'error',
    title: 'Invalid ECMA-426 v3 source map structure',
    help: 'Fix corrupt JSON, missing required fields (version: 3, sources, mappings/sections), or mismatched array lengths.',
  },
  MV010: {
    id: 'MV010',
    name: 'corrupt-vlq-mappings',
    severity: 'error',
    title: 'Corrupt Base64-VLQ mappings or out-of-bounds index reference',
    help: 'Regenerate the source map; invalid VLQ segments or out-of-bounds source/name indices break stack-trace symbolication.',
  },
  MV011: {
    id: 'MV011',
    name: 'legacy-pragma-syntax',
    severity: 'warning',
    title: 'Deprecated //@ sourceMappingURL pragma syntax',
    help: 'Replace legacy //@ with standard //# (or /*# ... */ in CSS) per ECMA-426.',
  },
  MV012: {
    id: 'MV012',
    name: 'debug-id-mismatch-or-missing',
    severity: 'warning',
    title: 'Missing or mismatched ECMA-426 debugId',
    help: 'Ensure bundle debugId pragma matches the .map debugId field when using Debug ID symbolication.',
  },
  MV013: {
    id: 'MV013',
    name: 'npm-publish-map-exposure',
    severity: 'error',
    title: 'Source map files would be included in npm publish tarball',
    help: 'Add `*.map` / `**/*.map` to `.npmignore` or restrict `package.json#files` so `.map` artifacts are excluded before `npm publish`.',
  },
  MV014: {
    id: 'MV014',
    name: 'oversized-or-sensitive-source-entry',
    severity: 'warning',
    title: 'Oversized source map or sensitive filename listed in sources',
    help: 'Audit oversized maps (>5 MB or >80% sourcesContent) and verify no .env, .npmrc, or key files were bundled.',
  },
};

export const PROFILES = {
  /**
   * Default production CDN / npm publish gate:
   * blocks exposed sourcesContent, inline maps, public sourceMappingURL, secrets, invalid maps, npm .map exposure.
   */
  prod: {
    MV006: 'error',
    MV001: 'error',
    MV012: 'off', // Only flag MV012 in prod if debugId is explicitly mismatched (handled in rule logic)
  },
  /**
   * Private symbolication artifact gate (for maps uploaded to Sentry/Datadog):
   * allows sourcesContent & public sourceMappingURL, enforces VLQ validity, secret hygiene, path hygiene, and debugId.
   */
  symbolication: {
    MV001: 'off',
    MV006: 'off',
    MV012: 'warning',
  },
  /**
   * Maximum strictness: all warnings escalated to errors.
   */
  strict: {
    MV004: 'error',
    MV005: 'error',
    MV007: 'error',
    MV008: 'error',
    MV011: 'error',
    MV012: 'error',
    MV014: 'error',
  },
};

const DEV_ABS_PATH_RE = /(?:^|file:\/\/\/?)(?:\/Users\/[^/\s]+|\/home\/[^/\s]+|\/root\/|[A-Za-z]:\\Users\\[^\\\s]+|[A-Za-z]:\/Users\/[^/\s]+|\/var\/folders\/|\/private\/tmp\/|C:\\(?:Documents and Settings|Projects|Work|Dev)\\)/i;
const INTERNAL_URL_RE = /(?:https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d+)?(?:\/|$)|git\+ssh:\/\/|ssh:\/\/|\.internal(?:[:/]|$)|\.local(?:[:/]|$))/i;
const SENSITIVE_SOURCE_NAME_RE = /(?:^|[/\\])(?:\.env(?:\.[^/\\]+)?|\.npmrc|\.pypirc|\.netrc|id_rsa|id_ed25519|credentials\.json|service[-_]?account[^/\\]*\.json|secrets?[/\\][^/\\]+)$/i;
const UNSAFE_SCHEME_RE = /^(?:javascript:|vbscript:|file:)/i;

const OVERSIZED_MAP_BYTES = 5 * 1024 * 1024; // 5 MiB

export function resolveRuleSeverity(ruleId, options = {}) {
  const base = RULES[ruleId];
  if (!base) return 'warning';
  const profileName = options.profile || 'prod';
  const profileOverrides = PROFILES[profileName] || {};

  if (options.allowSourcesContent && ruleId === 'MV001') {
    return 'off';
  }
  if (options.allowPublicUrl && ruleId === 'MV006') {
    return 'off';
  }
  if (options.requireDebugId && ruleId === 'MV012') {
    return profileName === 'strict' ? 'error' : 'warning';
  }

  if (Object.prototype.hasOwnProperty.call(profileOverrides, ruleId)) {
    return profileOverrides[ruleId];
  }
  return base.severity;
}

export function makeFinding(ruleId, file, message, extra = {}, options = {}) {
  const severity = extra.forceSeverity || resolveRuleSeverity(ruleId, options);
  if (severity === 'off') return null;
  const meta = RULES[ruleId];
  return {
    ruleId,
    ruleName: meta.name,
    severity,
    file,
    line: extra.line ?? 1,
    column: extra.column ?? 1,
    message,
    help: meta.help,
    ...(extra.detail ? { detail: extra.detail } : {}),
  };
}

/**
 * Audit a parsed source map object (either from a .map file or decoded from an inline data: URI).
 */
export function auditSourceMapObject(map, fileLabel, rawBytes, options = {}) {
  const findings = [];
  const push = (f) => { if (f) findings.push(f); };

  // MV009: Structure validation
  const structErrors = validateSourceMapStructure(map);
  for (const err of structErrors) {
    push(makeFinding('MV009', fileLabel, err, {}, options));
  }

  // MV010: VLQ validation (only if structure has mappings or sections)
  if (typeof map.mappings === 'string' || Array.isArray(map.sections)) {
    const vlqRes = validateMapVlq(map, { maxErrors: 10 });
    for (const err of vlqRes.errors) {
      push(makeFinding('MV010', fileLabel, err, {}, options));
    }
  }

  const subMaps = collectSubMaps(map);
  let totalSourcesContentCount = 0;
  let totalSourcesContentBytes = 0;
  const leakedDevPaths = [];
  const internalUrls = [];
  const unsafePaths = [];
  const sensitiveSources = [];
  const secretFindings = [];

  for (const sub of subMaps) {
    const sources = Array.isArray(sub.sources) ? sub.sources : [];
    const sourceRoot = typeof sub.sourceRoot === 'string' ? sub.sourceRoot : '';

    if (sourceRoot) {
      if (DEV_ABS_PATH_RE.test(sourceRoot)) {
        leakedDevPaths.push(`sourceRoot=${sourceRoot}`);
      }
      if (INTERNAL_URL_RE.test(sourceRoot)) {
        internalUrls.push(`sourceRoot=${sourceRoot}`);
      }
      if (UNSAFE_SCHEME_RE.test(sourceRoot)) {
        unsafePaths.push(`sourceRoot=${sourceRoot}`);
      }
    }

    for (let i = 0; i < sources.length; i++) {
      const src = sources[i];
      if (typeof src !== 'string') continue;
      if (DEV_ABS_PATH_RE.test(src) && leakedDevPaths.length < 10) {
        leakedDevPaths.push(src);
      }
      if (INTERNAL_URL_RE.test(src) && internalUrls.length < 10) {
        internalUrls.push(src);
      }
      if (UNSAFE_SCHEME_RE.test(src) && unsafePaths.length < 10) {
        unsafePaths.push(src);
      }
      if (SENSITIVE_SOURCE_NAME_RE.test(src) && sensitiveSources.length < 10) {
        sensitiveSources.push(src);
      }
    }

    // MV001 & MV003: sourcesContent exposure + secret scan
    if (Array.isArray(sub.sourcesContent)) {
      for (let i = 0; i < sub.sourcesContent.length; i++) {
        const content = sub.sourcesContent[i];
        if (typeof content === 'string' && content.length > 0) {
          totalSourcesContentCount++;
          totalSourcesContentBytes += Buffer.byteLength(content, 'utf8');
          const srcLabel = typeof sources[i] === 'string' ? sources[i] : `sources[${i}]`;
          const foundSecrets = scanTextForSecrets(content, srcLabel, 10);
          for (const s of foundSecrets) {
            if (secretFindings.length < 25) {
              secretFindings.push(s);
            }
          }
        }
      }
    }

    // Also scan `names` array for accidental hardcoded tokens/URLs
    if (Array.isArray(sub.names) && sub.names.length > 0) {
      const joinedNames = sub.names.filter((n) => typeof n === 'string' && n.length >= 16).join('\n');
      if (joinedNames.length > 0) {
        const nameSecrets = scanTextForSecrets(joinedNames, '<names>', 5);
        for (const s of nameSecrets) {
          if (secretFindings.length < 25) {
            secretFindings.push(s);
          }
        }
      }
    }
  }

  // MV001: sourcesContent
  if (totalSourcesContentCount > 0) {
    push(makeFinding(
      'MV001',
      fileLabel,
      `Source map embeds original source code in sourcesContent (${totalSourcesContentCount} file(s), ${formatBytes(totalSourcesContentBytes)}).`,
      { detail: { count: totalSourcesContentCount, bytes: totalSourcesContentBytes } },
      options,
    ));
  }

  // MV003: Secrets (ALWAYS masked)
  for (const s of secretFindings) {
    push(makeFinding(
      'MV003',
      fileLabel,
      `${s.label} detected in ${s.source}:${s.line} (${s.masked}).`,
      { line: s.line, detail: { kind: s.kind, source: s.source, masked: s.masked } },
      options,
    ));
  }

  // MV004: Dev machine paths
  if (leakedDevPaths.length > 0) {
    push(makeFinding(
      'MV004',
      fileLabel,
      `Developer absolute path(s) leaked in source map: ${leakedDevPaths.slice(0, 3).join(', ')}${leakedDevPaths.length > 3 ? ` (+${leakedDevPaths.length - 3} more)` : ''}.`,
      { detail: { samples: leakedDevPaths } },
      options,
    ));
  }

  // MV005: Internal / localhost URLs
  if (internalUrls.length > 0) {
    push(makeFinding(
      'MV005',
      fileLabel,
      `Internal/localhost URL(s) in source map metadata: ${internalUrls.slice(0, 3).join(', ')}.`,
      { detail: { samples: internalUrls } },
      options,
    ));
  }

  // MV008: Unsafe URI schemes in sources
  if (unsafePaths.length > 0) {
    push(makeFinding(
      'MV008',
      fileLabel,
      `Unsafe URI scheme in source map sources/sourceRoot: ${unsafePaths.slice(0, 3).join(', ')}.`,
      { detail: { samples: unsafePaths } },
      options,
    ));
  }

  // MV012: Missing debugId when required (symbolication profile or --require-debug-id)
  const mapDebugId = typeof map.debugId === 'string' && map.debugId.trim().length > 0 ? map.debugId.trim() : null;
  if (!mapDebugId && (options.profile === 'symbolication' || options.requireDebugId)) {
    push(makeFinding(
      'MV012',
      fileLabel,
      'Source map is missing top-level ECMA-426 "debugId" field required for deterministic symbolication.',
      {},
      options,
    ));
  }

  // MV014: Oversized map or sensitive source filenames
  const contentShare = rawBytes > 0 ? totalSourcesContentBytes / rawBytes : 0;
  if (rawBytes > OVERSIZED_MAP_BYTES || (rawBytes > 64 * 1024 && contentShare > 0.8 && totalSourcesContentCount > 0)) {
    push(makeFinding(
      'MV014',
      fileLabel,
      `Oversized source map (${formatBytes(rawBytes)}; sourcesContent is ${Math.round(contentShare * 100)}% of map size).`,
      { detail: { rawBytes, sourcesContentBytes: totalSourcesContentBytes } },
      options,
    ));
  }
  if (sensitiveSources.length > 0) {
    push(makeFinding(
      'MV014',
      fileLabel,
      `Sensitive filename(s) referenced in sources: ${sensitiveSources.join(', ')}.`,
      { detail: { sensitiveSources } },
      options,
    ));
  }

  return { findings, debugId: mapDebugId };
}

/**
 * MV013: Check if `.map` files inside a package root would be included in `npm publish`.
 * Follows npm pack rules:
 * - If `package.json#files` is an array, a file is included if it matches an allow pattern (and is not negated).
 * - `.npmignore` (or `.gitignore` if `.npmignore` is absent) can exclude `.map` files via glob rules like `*.map` or dir rules.
 */
export function auditNpmExposure(rootDir, discoveredMapRelPaths, options = {}) {
  const pkgPath = path.join(rootDir, 'package.json');
  if (!fs.existsSync(pkgPath) || discoveredMapRelPaths.length === 0) {
    return [];
  }

  let pkg;
  try {
    pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  } catch (err) {
    const f = makeFinding('MV013', 'package.json', `Could not parse package.json to verify npm publish map exposure: ${err.message}`, { forceSeverity: 'warning' }, options);
    return f ? [f] : [];
  }

  // Private packages are not published to npm unless overridden, so skip MV013 if private: true
  if (pkg && pkg.private === true) {
    return [];
  }

  const npmIgnorePath = path.join(rootDir, '.npmignore');
  const gitIgnorePath = path.join(rootDir, '.gitignore');
  const ignoreFilePath = fs.existsSync(npmIgnorePath)
    ? npmIgnorePath
    : (fs.existsSync(gitIgnorePath) ? gitIgnorePath : null);

  const ignorePatterns = ignoreFilePath
    ? fs.readFileSync(ignoreFilePath, 'utf8')
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0 && !l.startsWith('#'))
    : [];

  const filesField = Array.isArray(pkg.files) ? pkg.files : null;
  const exposedMaps = [];

  for (const relPosix of discoveredMapRelPaths) {
    const includedByFiles = filesField === null
      ? true
      : matchesNpmFilesAllowlist(relPosix, filesField);
    if (!includedByFiles) continue;

    const excludedByIgnore = matchesIgnoreList(relPosix, ignorePatterns);
    if (!excludedByIgnore) {
      exposedMaps.push(relPosix);
    }
  }

  if (exposedMaps.length === 0) return [];

  const finding = makeFinding(
    'MV013',
    'package.json',
    `${exposedMaps.length} source map file(s) would be packed into \`npm publish\` (${exposedMaps.slice(0, 3).join(', ')}${exposedMaps.length > 3 ? `, +${exposedMaps.length - 3} more` : ''}).`,
    { detail: { exposedMaps, ignoreFile: ignoreFilePath ? path.basename(ignoreFilePath) : null } },
    options,
  );
  return finding ? [finding] : [];
}

function matchesNpmFilesAllowlist(relPosix, filesArray) {
  let included = false;
  for (const rawEntry of filesArray) {
    if (typeof rawEntry !== 'string') continue;
    const entry = rawEntry.trim();
    if (!entry) continue;
    const isNeg = entry.startsWith('!');
    const pat = (isNeg ? entry.slice(1) : entry).replace(/^\.\//, '');
    if (simpleGlobMatch(relPosix, pat) || relPosix.startsWith(`${pat.replace(/\/+$/, '')}/`)) {
      included = !isNeg;
    }
  }
  return included;
}

function matchesIgnoreList(relPosix, patterns) {
  let ignored = false;
  const base = path.posix.basename(relPosix);
  for (const raw of patterns) {
    const isNeg = raw.startsWith('!');
    const pat = (isNeg ? raw.slice(1) : raw).replace(/^\.\//, '');
    const matched = pat.includes('/')
      ? simpleGlobMatch(relPosix, pat.replace(/^\/+/, '')) || relPosix.startsWith(`${pat.replace(/^\/+|\/+$/g, '')}/`)
      : simpleGlobMatch(base, pat) || simpleGlobMatch(relPosix, pat) || relPosix.startsWith(`${pat.replace(/\/+$/, '')}/`);
    if (matched) {
      ignored = !isNeg;
    }
  }
  return ignored;
}

/**
 * Simple, ReDoS-safe glob matcher supporting `*`, `**`, and `?`.
 */
export function simpleGlobMatch(str, pattern) {
  // Tokenize pattern into deterministic, ReDoS-proof glob tokens
  const tokens = [];
  for (let i = 0; i < pattern.length; ) {
    if (pattern[i] === "*" && pattern[i + 1] === "*") {
      while (pattern[i] === "*") i++;
      if (pattern[i] === "/") {
        i++;
        tokens.push({ type: "globstar_dir" }); // matches zero or more path segments ending in "/"
      } else {
        tokens.push({ type: "globstar" }); // matches any sequence including "/"
      }
    } else if (pattern[i] === "*") {
      while (pattern[i] === "*") i++;
      tokens.push({ type: "star" }); // matches any sequence excluding "/"
    } else if (pattern[i] === "?") {
      i++;
      tokens.push({ type: "qmark" }); // matches single char excluding "/"
    } else {
      tokens.push({ type: "lit", ch: pattern[i] });
      i++;
    }
  }

  const n = str.length;
  const m = tokens.length;
  // Exact verification for globstar_dir slash-boundary semantics via tiny memoized recursion (O(N*M))
  const memo = new Int8Array((n + 1) * (m + 1)).fill(-1);
  function match(si, ti) {
    const key = si * (m + 1) + ti;
    if (memo[key] !== -1) return memo[key] === 1;
    let res = false;
    if (ti === m) {
      res = si === n;
    } else {
      const tok = tokens[ti];
      if (tok.type === "lit") {
        res = si < n && str[si] === tok.ch && match(si + 1, ti + 1);
      } else if (tok.type === "qmark") {
        res = si < n && str[si] !== "/" && match(si + 1, ti + 1);
      } else if (tok.type === "star") {
        res = match(si, ti + 1) || (si < n && str[si] !== "/" && match(si + 1, ti));
      } else if (tok.type === "globstar") {
        res = match(si, ti + 1) || (si < n && match(si + 1, ti));
      } else if (tok.type === "globstar_dir") {
        // Zero directories: skip token; OR advance past a "/" boundary
        if (match(si, ti + 1)) {
          res = true;
        } else {
          const slashIdx = str.indexOf("/", si);
          if (slashIdx !== -1) {
            res = match(slashIdx + 1, ti);
          }
        }
      }
    }
    memo[key] = res ? 1 : 0;
    return res;
  }
  return match(0, 0);
}

export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export { INTERNAL_URL_RE, UNSAFE_SCHEME_RE };
