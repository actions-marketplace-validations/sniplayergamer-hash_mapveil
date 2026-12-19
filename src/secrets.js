/**
 * Fail-closed, ReDoS-safe secret & credential scanner for source maps.
 * NEVER returns raw secret values — every finding is masked before leaving this module.
 */

const SECRET_PATTERNS = [
  {
    id: 'aws-access-key',
    label: 'AWS Access Key ID',
    regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
  },
  {
    id: 'github-token',
    label: 'GitHub Token',
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b/g,
  },
  {
    id: 'stripe-live-key',
    label: 'Stripe Live Secret Key',
    regex: /\b(sk_live_[0-9A-Za-z]{16,128}|rk_live_[0-9A-Za-z]{16,128})\b/g,
  },
  {
    id: 'slack-token',
    label: 'Slack Token',
    regex: /\b(xox[baprs]-[0-9A-Za-z-]{16,128})\b/g,
  },
  {
    id: 'anthropic-key',
    label: 'Anthropic API Key',
    regex: /\b(sk-ant-[A-Za-z0-9_-]{20,128})\b/g,
  },
  {
    id: 'openai-key',
    label: 'OpenAI API Key',
    regex: /\b(sk-proj-[A-Za-z0-9_-]{20,160})\b/g,
  },
  {
    id: 'google-api-key',
    label: 'Google API Key',
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
  },
  {
    id: 'private-key-pem',
    label: 'Private Key PEM Block',
    regex: /(-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----)/g,
  },
  {
    id: 'jwt-token',
    label: 'JSON Web Token (JWT)',
    regex: /\b(eyJ[A-Za-z0-9_-]{10,128}\.eyJ[A-Za-z0-9_-]{10,256}\.[A-Za-z0-9_-]{16,256})\b/g,
  },
  {
    id: 'credential-url',
    label: 'Credential-Bearing URL',
    regex: /\b((?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^/\s:@"'`]{1,64}:[^/\s@"'`]{4,128}@[^\s"'`]{1,128})/gi,
  },
  {
    id: 'generic-secret-assign',
    label: 'Hardcoded Secret Assignment',
    regex: /\b(?:api[_-]?key|api[_-]?secret|auth[_-]?token|access[_-]?token|client[_-]?secret|private[_-]?key|db[_-]?password|database[_-]?password|jwt[_-]?secret)\s*[:=]\s*["'`]([A-Za-z0-9_/+=-]{16,128})["'`]/gi,
  },
];

// Known safe placeholder fragments to reduce false positives in tests/docs
const PLACEHOLDER_RE = /(?:example|changeme|placeholder|your[_-]|dummy|fake|test[_-]?key|xxxx|000000|12345678)/i;

/**
 * Mask a matched secret string so raw credentials are never emitted to logs, SARIF, or JSON.
 */
export function maskSecret(raw) {
  if (typeof raw !== 'string' || raw.length === 0) return '****';
  if (raw.startsWith('-----BEGIN')) {
    return '-----BEGIN **** PRIVATE KEY-----';
  }
  if (raw.includes('://') && raw.includes('@')) {
    const schemeEnd = raw.indexOf('://') + 3;
    const atIdx = raw.indexOf('@', schemeEnd);
    const hostAndPath = raw.slice(atIdx).split(/[?#]/)[0];
    return `${raw.slice(0, schemeEnd)}****:****${hostAndPath}`;
  }
  if (raw.length <= 8) return '****';
  return `${raw.slice(0, 4)}****${raw.slice(-4)}`;
}

/**
 * Scan a text blob (such as a `sourcesContent[i]` string) line-by-line for secrets.
 * Returns masked findings only.
 */
export function scanTextForSecrets(text, sourceLabel = '<inline>', maxFindings = 25) {
  if (typeof text !== 'string' || text.length === 0) return [];
  const findings = [];
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length && findings.length < maxFindings; i++) {
    const line = lines[i];
    // Skip absurdly long single lines in chunks of 4096 chars with 128-char overlap to prevent slow scans
    const chunks = line.length > 8192 ? sliceWithOverlap(line, 4096, 128) : [line];

    for (const chunk of chunks) {
      for (const pat of SECRET_PATTERNS) {
        pat.regex.lastIndex = 0;
        let match;
        while ((match = pat.regex.exec(chunk)) !== null) {
          const captured = match[1] || match[0];
          if (pat.id === 'generic-secret-assign' && PLACEHOLDER_RE.test(captured)) {
            continue;
          }
          findings.push({
            kind: pat.id,
            label: pat.label,
            source: sourceLabel,
            line: i + 1,
            masked: maskSecret(captured),
          });
          if (findings.length >= maxFindings) break;
        }
        if (findings.length >= maxFindings) break;
      }
      if (findings.length >= maxFindings) break;
    }
  }

  return findings;
}

function sliceWithOverlap(str, chunkSize, overlap) {
  const out = [];
  for (let pos = 0; pos < str.length; pos += chunkSize - overlap) {
    out.push(str.slice(pos, pos + chunkSize));
    if (pos + chunkSize >= str.length) break;
  }
  return out;
}
