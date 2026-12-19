/**
 * Output reporters for mapveil: human-readable text, JSON, and SARIF 2.1.0.
 */

import { RULES, formatBytes } from './rules.js';

export function formatAuditText(report) {
  const lines = [];
  lines.push(`mapveil audit — ${report.target} (profile: ${report.profile})`);
  lines.push(
    `Scanned: ${report.summary.filesScanned} file(s) ` +
    `(${report.summary.jsFiles} JS, ${report.summary.cssFiles} CSS, ${report.summary.mapFiles} MAP) | ` +
    `Errors: ${report.summary.errors} | Warnings: ${report.summary.warnings}`,
  );

  if (report.skipped && report.skipped.length > 0) {
    lines.push(`Skipped: ${report.skipped.length} item(s)`);
    for (const s of report.skipped) {
      lines.push(`  [SKIP] ${s.file}: ${s.reason}`);
    }
  }

  if (report.findings.length === 0) {
    lines.push('PASS: No source map security, privacy, or integrity issues found.');
    return `${lines.join('\n')}\n`;
  }

  lines.push('');
  for (const f of report.findings) {
    const tag = f.severity === 'error' ? 'ERROR' : 'WARN ';
    lines.push(`[${tag}] ${f.ruleId} (${f.ruleName}) ${f.file}:${f.line}`);
    lines.push(`        ${f.message}`);
  }

  return `${lines.join('\n')}\n`;
}

export function formatAuditJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function formatAuditSarif(report, version = '0.1.0') {
  const rulesList = Object.values(RULES).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.title },
    help: { text: r.help },
    defaultConfiguration: {
      level: r.severity === 'error' ? 'error' : 'warning',
    },
  }));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: f.severity === 'error' ? 'error' : 'warning',
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.file.replace(/ \(inline map\)$/, '').split('/').map((seg) => encodeURIComponent(seg)).join('/'),
          },
          region: {
            startLine: Math.max(1, f.line || 1),
            startColumn: Math.max(1, f.column || 1),
          },
        },
      },
    ],
  }));

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mapveil',
            version,
            informationUri: 'https://github.com/sniplayergamer-hash/mapveil',
            rules: rulesList,
          },
        },
        results,
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}

export function formatSanitizeText(report) {
  const lines = [];
  const mode = report.dryRun ? 'DRY-RUN' : 'APPLIED';
  lines.push(`mapveil sanitize [${mode}] — ${report.source}`);
  if (report.outDir) lines.push(`Output dir:   ${report.outDir}`);
  if (report.archiveMapsDir) lines.push(`Private maps: ${report.archiveMapsDir}`);
  const saved = report.bytesBefore - report.bytesAfter;
  lines.push(
    `Files processed: ${report.filesProcessed} | Maps sanitized: ${report.mapsSanitized} | ` +
    `Maps archived: ${report.mapsArchived}`,
  );
  lines.push(
    `Stripped sourcesContent: ${report.sourcesContentStripped} | Paths normalized: ${report.pathsNormalized} | ` +
    `Inline pragmas removed: ${report.inlinePragmasRemoved} | External pragmas removed: ${report.externalPragmasRemoved}`,
  );
  lines.push(
    `Size: ${formatBytes(report.bytesBefore)} -> ${formatBytes(report.bytesAfter)} ` +
    `(saved ${formatBytes(Math.max(0, saved))})`,
  );

  if (report.actions.length > 0) {
    lines.push('');
    for (const a of report.actions) {
      lines.push(`  - ${a.file}: ${a.action}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

export function formatInspectText(info) {
  const lines = [];
  lines.push(`mapveil inspect — ${info.file}`);
  lines.push(`Format:   ECMA-426 v${info.version ?? '?'} (${info.indexed ? `Indexed, ${info.sectionCount} section(s)` : 'Standard'})`);
  lines.push(`Debug ID: ${info.debugId ?? '(none)'}`);
  lines.push(`Size:     ${formatBytes(info.rawBytes)} (sourcesContent: ${formatBytes(info.sourcesContentBytes)} / ${info.sourcesContentPercent}%)`);
  lines.push(`Entries:  ${info.sourcesCount} source(s), ${info.sourcesContentFiles} embedded sourcesContent, ${info.namesCount} name(s)`);
  lines.push(
    `VLQ:      ${info.vlqValid ? 'VALID' : `INVALID (${info.vlqErrors.length} error(s))`} ` +
    `(${info.vlqStats.lineCount} line(s), ${info.vlqStats.totalSegments} segment(s), ${info.vlqStats.namedSegments} named)`,
  );
  if (info.sampleSources.length > 0) {
    lines.push('Sources (sample):');
    for (const s of info.sampleSources) {
      lines.push(`  - ${s}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

export function formatResolveText(res, mapFile, query) {
  if (!res.found) {
    return `mapveil resolve — ${mapFile} @ ${query}\nUNMAPPED: ${res.reason}\n`;
  }
  const lines = [
    `mapveil resolve — ${mapFile} @ ${query}`,
    `Generated: line ${res.generated.line}, col ${res.generated.column}`,
    `Original:  ${res.original.source}:${res.original.line}:${res.original.column}${res.original.name ? ` (${res.original.name})` : ''}`,
  ];
  if (res.snippet !== null) {
    lines.push(`Snippet:   ${res.snippet.trim()}`);
  }
  return `${lines.join('\n')}\n`;
}
