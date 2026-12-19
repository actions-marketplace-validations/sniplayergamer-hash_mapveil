# mapveil

**Zero-dependency offline ECMA-426 source map security auditor, secret/path-leak scanner, Base64-VLQ stack-frame resolver, and deterministic production sanitizer for Node.js 18+.**

`mapveil` inspects `dist/`, `build/`, `.next/static/`, single `.map`/`.js`/`.css` files, and npm package roots *after* your bundler runs—catching `sourcesContent` disclosure (including bundler opt-out bypasses such as Terser [CVE-2026-140012](https://github.com/advisories/GHSA-6jpm-p5cq-9q44)), inline `data:` source maps, embedded credentials, leaked developer paths, npm publish `.map` exposure, and corrupt Base64-VLQ mappings before artifacts reach a CDN or npm registry.

- **Zero runtime dependencies** — pure Node.js 18+ ESM (`node:*` built-ins only), zero network calls, 100% offline.
- **4 focused subcommands** — `audit`, `sanitize`, `resolve`, and `inspect`.
- **CI & GitHub Code Scanning ready** — outputs Text, JSON, and SARIF 2.1.0, plus a Marketplace-ready Composite GitHub Action (`action.yml`).
- **Fail-closed secret handling** — detected credentials (`MV003`) are always masked (e.g. `AKIA****MPLE`) and never echoed raw into logs, JSON, or SARIF.

---

## Install & Quick Start

Run directly from GitHub without installing globally (requires Node.js 18+):

```bash
npx github:sniplayergamer-hash/mapveil audit examples
```

Or add it as a devDependency from GitHub:

```bash
npm install --save-dev github:sniplayergamer-hash/mapveil
```

Or clone and run locally:

```bash
git clone https://github.com/sniplayergamer-hash/mapveil.git
cd mapveil
node bin/mapveil.js audit examples
```

---

## Verified CLI Output

### 1. `audit` — Catch leaks before deploy or `npm publish`

```bash
node bin/mapveil.js audit examples --fail-on none
```

```text
mapveil audit — examples (profile: prod)
Scanned: 3 file(s) (2 JS, 0 CSS, 1 MAP) | Errors: 5 | Warnings: 1

[ERROR] MV006 (public-sourcemappingurl-pragma) dist/app.min.js:3
        Public sourceMappingURL pragma points to 'app.min.js.map'.
[ERROR] MV001 (embedded-sources-content) dist/app.min.js.map:1
        Source map embeds original source code in sourcesContent (1 file(s), 142 B).
[WARN ] MV004 (developer-absolute-path-leak) dist/app.min.js.map:1
        Developer absolute path(s) leaked in source map: /Users/alice/acme-billing/src/billing.ts.
[ERROR] MV003 (embedded-secret-leak) dist/app.min.js.map:2
        AWS Access Key ID detected in /Users/alice/acme-billing/src/billing.ts:2 (AKIA****MPLE).
[ERROR] MV002 (inline-data-sourcemap) dist/inline.min.js:2
        Inline data: source map embedded directly in JS bundle.
[ERROR] MV013 (npm-publish-map-exposure) package.json:1
        1 source map file(s) would be packed into `npm publish` (dist/app.min.js.map).
```

### 2. `sanitize` — Strip leaks or split private `.map` files for Sentry/Datadog

Preview changes without touching disk:

```bash
node bin/mapveil.js sanitize examples/dist --dry-run --strip-url
```

```text
mapveil sanitize [DRY-RUN] — examples/dist
Files processed: 3 | Maps sanitized: 1 | Maps archived: 0
Stripped sourcesContent: 1 | Paths normalized: 1 | Inline pragmas removed: 1 | External pragmas removed: 1
Size: 811 B -> 320 B (saved 491 B)

  - app.min.js: sanitized-bundle
  - app.min.js.map: sanitized-map
  - inline.min.js: sanitized-bundle
```

Emit a map-free CDN directory while archiving raw `.map` files privately for error-tracker upload:

```bash
node bin/mapveil.js sanitize examples/dist --out /tmp/prod-dist --archive-maps /tmp/private-maps
node bin/mapveil.js audit /tmp/prod-dist --fail-on warning
```

### 3. `resolve` — Offline Base64-VLQ stack-frame resolver

Works on both standard ECMA-426 v3 maps and Indexed Source Maps (`sections`):

```bash
node bin/mapveil.js resolve examples/dist/app.min.js.map 1:16
```

```text
mapveil resolve — examples/dist/app.min.js.map @ 1:16
Generated: line 1, col 16
Original:  /Users/alice/acme-billing/src/billing.ts:1:16 (charge)
Snippet:   export function charge(amount: number): number {
```

### 4. `inspect` — Inventory & VLQ health summary

```bash
node bin/mapveil.js inspect examples/dist/app.min.js.map
```

```text
mapveil inspect — examples/dist/app.min.js.map
Format:   ECMA-426 v3 (Standard)
Debug ID: 8f14e45f-ceea-467a-9b34-1234567890ab
Size:     453 B (sourcesContent: 142 B / 31.3%)
Entries:  1 source(s), 1 embedded sourcesContent, 2 name(s)
VLQ:      VALID (1 line(s), 9 segment(s), 3 named)
Sources (sample):
  - /Users/alice/acme-billing/src/billing.ts
```

---

## Audit Rules (`MV001–MV014`) & Profiles

| Rule | Default (`prod`) | `symbolication` | What it detects |
| :--- | :---: | :---: | :--- |
| `MV001` | error | off | Embedded `sourcesContent` exposing original source code |
| `MV002` | error | error | Inline `data:` source map embedded inside JS/CSS bundle |
| `MV003` | error | error | Suspected API key, token, JWT, PEM key, or credential URL (always masked) |
| `MV004` | warning | warning | Developer machine absolute path (`/Users/...`, `/home/...`, `C:\Users\...`) |
| `MV005` | warning | warning | `localhost`, RFC 1918 private IP, `.internal`, or `git+ssh://` URL |
| `MV006` | error | off | Public `//# sourceMappingURL=` pragma exposed in production bundle |
| `MV007` | warning | warning | Broken or orphaned `sourceMappingURL` target missing on disk |
| `MV008` | warning | warning | Path traversal, symlink escape outside root, or unsafe URI scheme |
| `MV009` | error | error | Invalid ECMA-426 v3 JSON structure, `sections` ordering, or depth > 16 |
| `MV010` | error | error | Corrupt Base64-VLQ `mappings` or out-of-bounds `sourceIndex`/`nameIndex` |
| `MV011` | warning | warning | Deprecated `//@ sourceMappingURL=` syntax |
| `MV012` | off* | warning | Missing or mismatched ECMA-426 `debugId` (*explicit mismatch is always `error`) |
| `MV013` | error | error | `.map` files would be included in `npm publish` tarball (`package.json#files` / `.npmignore`) |
| `MV014` | warning | warning | Oversized map (> 5 MiB or > 80% `sourcesContent`) or sensitive filenames (`.env`, `.npmrc`, `id_rsa`) |

Use `--profile strict` to escalate all warnings to errors.

---

## GitHub Action (SARIF 2.1.0 + Code Scanning)

```yaml
- name: Audit production source maps
  uses: sniplayergamer-hash/mapveil@main
  with:
    path: dist
    profile: prod
    fail-on: error
    sarif-file: mapveil.sarif

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: mapveil.sarif
```

---

## Programmatic ESM API (TypeScript types included)

```js
import { auditTarget, sanitizeTarget, resolvePosition, formatAuditSarif } from 'mapveil';

const report = auditTarget('./dist', { profile: 'prod' });
if (report.summary.errors > 0) {
  console.error(formatAuditSarif(report));
}

sanitizeTarget('./dist', {
  outDir: './dist-cdn',
  archiveMapsDir: './private-sourcemaps',
});
```

---

## Honest Comparison with Existing Tools

| Capability | `mapveil` | [`jkup/source-map-validator`](https://github.com/jkup/source-map-validator) | [`ben-ng/sourcemap-validator`](https://github.com/ben-ng/sourcemap-validator) | [`getsentry/sourcemaps.io`](https://github.com/getsentry/sourcemaps.io) | [`sentry-cli`](https://docs.sentry.io/platforms/javascript/sourcemaps/troubleshooting_js/legacy-uploading-methods/) | [`jonluca/source-map-cloner`](https://github.com/jonluca/source-map-cloner) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 100% offline, zero runtime deps | Yes | Core only (CLI uses `commander`) | No | No (hosted web app) | Native binary | No (HTTP crawler) |
| ECMA-426 + Base64-VLQ validation | Yes | Yes (deep token/coverage checks) | Yes (basic) | Yes | Yes | No |
| `sourcesContent` & secret leak audit | Yes (masked) | No | No | No | No | Offensive scraping |
| Developer path & `npm publish` exposure | Yes | No | No | No | No | No |
| Deterministic sanitizer & `--archive-maps` | Yes | No | No | No | No | No |
| Offline VLQ `resolve` subcommand | Yes | No | No | Web UI only | No | No |
| SARIF 2.1.0 & GitHub Action | Yes | No | No | No | No | No |

---

## When to Use / When NOT to Use

**Use `mapveil` when:**
- You want a zero-dependency post-build CI gate before deploying `dist/` to a CDN or running `npm publish`.
- You want to guarantee `sourcesContent`, inline `data:` maps, developer machine paths, and accidental credentials never ship—even if a bundler or minifier ignores `includeSources: false`.
- You want to cleanly split build output into a map-free CDN folder (`--out`) and a private error-tracker archive (`--archive-maps`), or resolve a minified `line:col` stack frame offline.

**Do NOT use `mapveil` when:**
- You want deep identifier-by-identifier bundler accuracy testing against original TypeScript ASTs (use [`jkup/source-map-validator`](https://github.com/jkup/source-map-validator) Level 3 validation).
- You want to audit already-deployed live remote URLs over HTTP (use [`getsentry/sourcemaps.io`](https://github.com/getsentry/sourcemaps.io) or [`jonluca/source-map-cloner`](https://github.com/jonluca/source-map-cloner)).
- You need to upload source maps to Sentry or Datadog (run `mapveil sanitize --archive-maps` first, then upload the private archive with `sentry-cli` or `datadog-ci`).

---

## License

MIT — see [LICENSE](./LICENSE).
