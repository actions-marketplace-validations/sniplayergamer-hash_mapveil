export declare const VERSION: string;

export type AuditProfile = 'prod' | 'symbolication' | 'strict';
export type Severity = 'error' | 'warning';

export interface AuditOptions {
  profile?: AuditProfile;
  allowSourcesContent?: boolean;
  allowPublicUrl?: boolean;
  requireDebugId?: boolean;
  ignore?: string[];
  maxFileBytes?: number;
}

export interface AuditFinding {
  ruleId: string;
  ruleName: string;
  severity: Severity;
  file: string;
  line: number;
  column: number;
  message: string;
  help: string;
  detail?: Record<string, unknown>;
}

export interface AuditReport {
  target: string;
  profile: AuditProfile;
  summary: {
    filesScanned: number;
    jsFiles: number;
    cssFiles: number;
    mapFiles: number;
    skippedFiles: number;
    errors: number;
    warnings: number;
    totalFindings: number;
  };
  skipped: Array<{ file: string; reason: string }>;
  findings: AuditFinding[];
}

export interface SanitizeOptions {
  outDir?: string;
  archiveMapsDir?: string;
  stripUrl?: boolean;
  stripSourcesContent?: boolean;
  stripInline?: boolean;
  normalizePaths?: boolean;
  dryRun?: boolean;
  inPlace?: boolean;
}

export interface SanitizeReport {
  source: string;
  outDir: string | null;
  archiveMapsDir: string | null;
  dryRun: boolean;
  filesProcessed: number;
  mapsSanitized: number;
  mapsArchived: number;
  sourcesContentStripped: number;
  pathsNormalized: number;
  inlinePragmasRemoved: number;
  externalPragmasRemoved: number;
  bytesBefore: number;
  bytesAfter: number;
  actions: Array<Record<string, unknown>>;
}

export interface ResolveResult {
  found: boolean;
  reason?: string;
  generated?: { line: number; column: number };
  original?: { source: string | null; line: number; column: number; name: string | null };
  snippet?: string | null;
}

export interface InspectResult {
  file: string;
  version: number | null;
  indexed: boolean;
  sectionCount: number;
  debugId: string | null;
  rawBytes: number;
  sourcesCount: number;
  sourcesContentFiles: number;
  sourcesContentBytes: number;
  sourcesContentPercent: number;
  namesCount: number;
  vlqValid: boolean;
  vlqErrors: string[];
  vlqStats: {
    lineCount: number;
    totalSegments: number;
    mappedSegments: number;
    namedSegments: number;
  };
  sampleSources: string[];
}

export declare function auditTarget(targetPath: string, options?: AuditOptions): AuditReport;
export declare function inspectSourceMap(mapFilePath: string): InspectResult;
export declare function sanitizeTarget(srcPath: string, options?: SanitizeOptions): SanitizeReport;
export declare function normalizeSourcePath(rawPath: string): string;
export declare function resolvePosition(map: Record<string, unknown>, line1Based: number, column0Based: number): ResolveResult;
export declare function validateMapVlq(map: Record<string, unknown>, options?: { maxErrors?: number }): {
  valid: boolean;
  errors: string[];
  stats: { lineCount: number; totalSegments: number; mappedSegments: number; namedSegments: number };
};
export declare function formatAuditText(report: AuditReport): string;
export declare function formatAuditJson(report: AuditReport): string;
export declare function formatAuditSarif(report: AuditReport, version?: string): string;
export declare function runCli(argv: string[]): { exitCode: number; stdout: string; stderr: string };
