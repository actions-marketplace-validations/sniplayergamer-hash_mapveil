/**
 * Public programmatic ESM API for mapveil.
 */

export { VERSION, runCli } from './cli.js';
export { auditTarget, discoverFiles, inspectSourceMap } from './audit.js';
export { sanitizeTarget, sanitizeMapObject, sanitizeBundleText, normalizeSourcePath } from './sanitize.js';
export { decodeVlqValue, parseMappings, validateMapVlq, resolvePosition } from './vlq.js';
export { extractPragmas, decodeInlineDataUrl, parseSourceMapJson, validateSourceMapStructure, collectSubMaps } from './parser.js';
export { scanTextForSecrets, maskSecret } from './secrets.js';
export { RULES, PROFILES, auditSourceMapObject, auditNpmExposure } from './rules.js';
export {
  formatAuditText,
  formatAuditJson,
  formatAuditSarif,
  formatSanitizeText,
  formatInspectText,
  formatResolveText,
} from './reporters.js';
