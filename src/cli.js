/**
 * Zero-dependency CLI argument parser and command dispatcher for mapveil.
 */

import fs from 'node:fs';
import path from 'node:path';
import { auditTarget, inspectSourceMap } from './audit.js';
import { sanitizeTarget } from './sanitize.js';
import { parseSourceMapJson } from './parser.js';
import { resolvePosition } from './vlq.js';
import {
  formatAuditText,
  formatAuditJson,
  formatAuditSarif,
  formatSanitizeText,
  formatInspectText,
  formatResolveText,
} from './reporters.js';

export const VERSION = '0.1.0';

const HELP_TEXT = `mapveil v${VERSION} — Offline ECMA-426 source map security auditor, VLQ resolver & sanitizer

Usage:
  mapveil audit <path> [options]
  mapveil sanitize <src> [options]
  mapveil resolve <map-file> <line:col> [--format text|json]
  mapveil inspect <map-file> [--format text|json]

Audit options:
  --profile <name>          prod (default) | symbolication | strict
  --format <fmt>            text (default) | json | sarif
  --out <file>              Write report output to file instead of stdout
  --fail-on <level>         error (default) | warning | none
  --allow-sources-content   Disable MV001 (allow embedded sourcesContent)
  --allow-public-url        Disable MV006 (allow public sourceMappingURL pragmas)
  --require-debug-id        Enforce MV012 (require ECMA-426 debugId)
  --ignore <name>           Ignore directory or relative path (repeatable)
  --max-file-mb <N>         Max file size in MiB (1..512, default: 50)

Sanitize options:
  --out <dir>               Destination directory for sanitized output
  --archive-maps <dir>      Archive raw .map files privately & omit them from --out
  --strip-url               Strip external sourceMappingURL pragmas from JS/CSS
  --no-strip-sources-content  Keep sourcesContent inside .map files
  --no-strip-inline         Keep inline data: source maps
  --no-normalize-paths      Keep original sources/sourceRoot paths
  --dry-run                 Preview changes without writing files
  --format <fmt>            text (default) | json

General:
  -h, --help                Show this help
  -v, --version             Show version
`;

function parseBoundedInt(raw, flagName, min, max) {
  if (!/^-?\d+$/.test(String(raw))) {
    throw new Error(`Invalid integer value for ${flagName}: ${raw}`);
  }
  const val = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(val) || val < min || val > max) {
    throw new Error(`${flagName} must be between ${min} and ${max} (got ${raw})`);
  }
  return val;
}

function parseLineCol(spec) {
  const m = /^(\d+):(\d+)$/.exec(spec);
  if (!m) {
    throw new Error(`Expected <line:col> (e.g. 1:42), got '${spec}'`);
  }
  const line = parseBoundedInt(m[1], 'line', 1, 10_000_000);
  const col = parseBoundedInt(m[2], 'column', 0, 100_000_000);
  return { line, col };
}

/**
 * Run the mapveil CLI with an argv array (excluding node & script path).
 * Returns `{ exitCode, stdout, stderr }`.
 */
export function runCli(argv) {
  let stdout = '';
  let stderr = '';

  try {
    if (!argv || argv.length === 0) {
      return { exitCode: 0, stdout: HELP_TEXT, stderr: '' };
    }

    const first = argv[0];
    if (first === '-h' || first === '--help') {
      return { exitCode: 0, stdout: HELP_TEXT, stderr: '' };
    }
    if (first === '-v' || first === '--version') {
      return { exitCode: 0, stdout: `mapveil ${VERSION}\n`, stderr: '' };
    }

    const cmd = first;
    const rest = argv.slice(1);

    if (cmd === 'audit') {
      return handleAudit(rest);
    }
    if (cmd === 'sanitize') {
      return handleSanitize(rest);
    }
    if (cmd === 'resolve') {
      return handleResolve(rest);
    }
    if (cmd === 'inspect') {
      return handleInspect(rest);
    }

    return {
      exitCode: 2,
      stdout: '',
      stderr: `Unknown command '${cmd}'. Run 'mapveil --help' for usage.\n`,
    };
  } catch (err) {
    stderr = `Error: ${err.message}\n`;
    return { exitCode: 2, stdout, stderr };
  }
}

function splitArgs(args, valueFlags, boolFlags) {
  const positionals = [];
  const opts = { ignore: [] };
  let afterDoubleDash = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (afterDoubleDash) {
      positionals.push(arg);
      continue;
    }
    if (arg === '--') {
      afterDoubleDash = true;
      continue;
    }
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
      continue;
    }
    if (boolFlags.has(arg)) {
      opts[arg] = true;
      continue;
    }
    if (valueFlags.has(arg)) {
      if (i + 1 >= args.length) {
        throw new Error(`Missing value for option '${arg}'`);
      }
      const val = args[++i];
      if (arg === '--ignore') {
        opts.ignore.push(val);
      } else {
        opts[arg] = val;
      }
      continue;
    }
    if (arg.startsWith('--') && arg.includes('=')) {
      const eq = arg.indexOf('=');
      const key = arg.slice(0, eq);
      const val = arg.slice(eq + 1);
      if (valueFlags.has(key)) {
        if (key === '--ignore') opts.ignore.push(val);
        else opts[key] = val;
        continue;
      }
    }
    if (arg.startsWith('-')) {
      throw new Error(`Unknown option '${arg}'`);
    }
    positionals.push(arg);
  }

  return { positionals, opts };
}

function handleAudit(args) {
  const valueFlags = new Set(['--profile', '--format', '--out', '--fail-on', '--ignore', '--max-file-mb']);
  const boolFlags = new Set(['--allow-sources-content', '--allow-public-url', '--require-debug-id']);
  const { positionals, opts } = splitArgs(args, valueFlags, boolFlags);

  if (opts.help) return { exitCode: 0, stdout: HELP_TEXT, stderr: '' };
  if (positionals.length === 0) {
    throw new Error('audit requires a target <path> (file or directory).');
  }

  const target = positionals[0];
  const profile = opts['--profile'] || 'prod';
  if (!['prod', 'symbolication', 'strict'].includes(profile)) {
    throw new Error(`Invalid --profile '${profile}' (expected prod, symbolication, or strict).`);
  }

  const format = opts['--format'] || 'text';
  if (!['text', 'json', 'sarif'].includes(format)) {
    throw new Error(`Invalid --format '${format}' (expected text, json, or sarif).`);
  }

  const failOn = opts['--fail-on'] || 'error';
  if (!['error', 'warning', 'none'].includes(failOn)) {
    throw new Error(`Invalid --fail-on '${failOn}' (expected error, warning, or none).`);
  }

  const maxFileMb = opts['--max-file-mb'] !== undefined
    ? parseBoundedInt(opts['--max-file-mb'], '--max-file-mb', 1, 512)
    : 50;

  const report = auditTarget(target, {
    profile,
    allowSourcesContent: Boolean(opts['--allow-sources-content']),
    allowPublicUrl: Boolean(opts['--allow-public-url']),
    requireDebugId: Boolean(opts['--require-debug-id']),
    ignore: opts.ignore,
    maxFileBytes: maxFileMb * 1024 * 1024,
  });

  let rendered;
  if (format === 'json') rendered = formatAuditJson(report);
  else if (format === 'sarif') rendered = formatAuditSarif(report, VERSION);
  else rendered = formatAuditText(report);

  let stdout = '';
  if (opts['--out']) {
    const outPath = path.resolve(opts['--out']);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, rendered, 'utf8');
    stdout = `Report written to ${opts['--out']} (errors: ${report.summary.errors}, warnings: ${report.summary.warnings})\n`;
  } else {
    stdout = rendered;
  }

  let exitCode = 0;
  if (failOn === 'error' && report.summary.errors > 0) exitCode = 1;
  else if (failOn === 'warning' && (report.summary.errors > 0 || report.summary.warnings > 0)) exitCode = 1;

  return { exitCode, stdout, stderr: '' };
}

function handleSanitize(args) {
  const valueFlags = new Set(['--out', '--archive-maps', '--format']);
  const boolFlags = new Set([
    '--strip-url',
    '--no-strip-sources-content',
    '--no-strip-inline',
    '--no-normalize-paths',
    '--dry-run',
  ]);
  const { positionals, opts } = splitArgs(args, valueFlags, boolFlags);

  if (opts.help) return { exitCode: 0, stdout: HELP_TEXT, stderr: '' };
  if (positionals.length === 0) {
    throw new Error('sanitize requires a source <path>.');
  }

  const format = opts['--format'] || 'text';
  if (!['text', 'json'].includes(format)) {
    throw new Error(`Invalid --format '${format}' (expected text or json).`);
  }

  const report = sanitizeTarget(positionals[0], {
    outDir: opts['--out'],
    archiveMapsDir: opts['--archive-maps'],
    stripUrl: opts['--strip-url'] ? true : undefined,
    stripSourcesContent: !opts['--no-strip-sources-content'],
    stripInline: !opts['--no-strip-inline'],
    normalizePaths: !opts['--no-normalize-paths'],
    dryRun: Boolean(opts['--dry-run']),
  });

  const stdout = format === 'json'
    ? `${JSON.stringify(report, null, 2)}\n`
    : formatSanitizeText(report);

  return { exitCode: 0, stdout, stderr: '' };
}

function handleResolve(args) {
  const valueFlags = new Set(['--format']);
  const boolFlags = new Set();
  const { positionals, opts } = splitArgs(args, valueFlags, boolFlags);

  if (opts.help) return { exitCode: 0, stdout: HELP_TEXT, stderr: '' };
  if (positionals.length < 2) {
    throw new Error('resolve requires <map-file> and <line:col> (e.g. mapveil resolve app.js.map 1:42).');
  }

  const format = opts['--format'] || 'text';
  if (!['text', 'json'].includes(format)) {
    throw new Error(`Invalid --format '${format}' (expected text or json).`);
  }

  const mapFile = positionals[0];
  const { line, col } = parseLineCol(positionals[1]);

  const resolvedPath = path.resolve(mapFile);
  if (!fs.existsSync(resolvedPath) || !fs.statSync(resolvedPath).isFile()) {
    throw new Error(`Source map file not found: ${mapFile}`);
  }
  const stat = fs.statSync(resolvedPath);
  if (stat.size > 50 * 1024 * 1024) {
    throw new Error(`Source map exceeds 50 MiB safety limit: ${mapFile}`);
  }
  const parsed = parseSourceMapJson(fs.readFileSync(resolvedPath, 'utf8'));
  if (!parsed.ok) {
    throw new Error(parsed.error);
  }

  const res = resolvePosition(parsed.map, line, col);
  const stdout = format === 'json'
    ? `${JSON.stringify(res, null, 2)}\n`
    : formatResolveText(res, mapFile, positionals[1]);

  return { exitCode: res.found ? 0 : 1, stdout, stderr: '' };
}

function handleInspect(args) {
  const valueFlags = new Set(['--format']);
  const boolFlags = new Set();
  const { positionals, opts } = splitArgs(args, valueFlags, boolFlags);

  if (opts.help) return { exitCode: 0, stdout: HELP_TEXT, stderr: '' };
  if (positionals.length === 0) {
    throw new Error('inspect requires <map-file>.');
  }

  const format = opts['--format'] || 'text';
  if (!['text', 'json'].includes(format)) {
    throw new Error(`Invalid --format '${format}' (expected text or json).`);
  }

  const info = inspectSourceMap(positionals[0]);
  const stdout = format === 'json'
    ? `${JSON.stringify(info, null, 2)}\n`
    : formatInspectText(info);

  return { exitCode: 0, stdout, stderr: '' };
}
