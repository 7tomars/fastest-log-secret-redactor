// Log secret redactor: keys, then emails, then cards, in that order.
// Byte-wise via latin1 so every non-ASCII byte passes through untouched.
// Key and email passes anchor on '_' / '@' with native indexOf instead of
// regex-scanning every word character; cards use one regex replace pass on
// the already-redacted text so placeholder boundaries behave as specified.
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const KEY_TAG = '[KEY]';
const EMAIL_TAG = '[EMAIL]';
const CARD_TAG = '[CARD]';
const CARD_RE = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

function isKeyChar(c: number): boolean {
  return (
    (c >= 48 && c <= 57) || // 0-9
    (c >= 65 && c <= 90) || // A-Z
    (c >= 97 && c <= 122) || // a-z
    c === 95 || // _
    c === 45 // -
  );
}

function isLocalChar(c: number): boolean {
  return (
    (c >= 48 && c <= 57) ||
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    c === 46 || // .
    c === 95 || // _
    c === 37 || // %
    c === 43 || // +
    c === 45 // -
  );
}

function isDomainChar(c: number): boolean {
  return (
    (c >= 48 && c <= 57) ||
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    c === 46 || // .
    c === 45 // -
  );
}

function isLetter(c: number): boolean {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}

// (sk|pk|mfk)_[A-Za-z0-9_-]{12,}  -- every match owns a '_', so jump
// between underscores and only inspect the prefix and tail around each.
function scrubKeys(text: string): string {
  let parts: string[] | null = null;
  let copyFrom = 0;
  let scan = 0;
  for (;;) {
    const under = text.indexOf('_', scan);
    if (under < 0) break;
    scan = under + 1;
    let start = -1;
    if (under >= 2) {
      const a = text.charCodeAt(under - 2);
      const b = text.charCodeAt(under - 1);
      if (b === 107 && (a === 115 || a === 112)) start = under - 2; // sk_ / pk_
    }
    if (start < 0 && under >= 3) {
      if (
        text.charCodeAt(under - 3) === 109 && // m
        text.charCodeAt(under - 2) === 102 && // f
        text.charCodeAt(under - 1) === 107 // k
      ) {
        start = under - 3;
      }
    }
    if (start < copyFrom) continue;
    let end = under + 1;
    while (end < text.length && isKeyChar(text.charCodeAt(end))) end++;
    if (end - under - 1 < 12) continue;
    if (parts === null) parts = [];
    parts.push(text.slice(copyFrom, start), KEY_TAG);
    copyFrom = end;
    scan = end;
  }
  if (parts === null) return text;
  parts.push(text.slice(copyFrom));
  return parts.join('');
}

// [A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}  -- anchor on '@'.
// Local part is the maximal local-char run before it (capped at the end of
// the previous match); the domain takes the rightmost dot that still leaves
// a domain char before it and two letters after it, mirroring backtracking.
function scrubEmails(text: string): string {
  let parts: string[] | null = null;
  let copyFrom = 0;
  let scan = 0;
  for (;;) {
    const at = text.indexOf('@', scan);
    if (at < 0) break;
    scan = at + 1;
    let start = at;
    while (start > copyFrom && isLocalChar(text.charCodeAt(start - 1))) start--;
    if (start === at) continue;
    let runEnd = at + 1;
    while (runEnd < text.length && isDomainChar(text.charCodeAt(runEnd))) runEnd++;
    let end = -1;
    for (let dot = runEnd - 1; dot > at + 1; dot--) {
      if (text.charCodeAt(dot) !== 46) continue;
      let tld = dot + 1;
      while (tld < text.length && isLetter(text.charCodeAt(tld))) tld++;
      if (tld - dot - 1 >= 2) {
        end = tld;
        break;
      }
    }
    if (end < 0) continue;
    if (parts === null) parts = [];
    parts.push(text.slice(copyFrom, start), EMAIL_TAG);
    copyFrom = end;
    scan = end;
  }
  if (parts === null) return text;
  parts.push(text.slice(copyFrom));
  return parts.join('');
}

function redact(text: string): string {
  let out = text;
  if (out.includes('_')) out = scrubKeys(out);
  if (out.includes('@')) out = scrubEmails(out);
  out = out.replace(CARD_RE, CARD_TAG);
  return out;
}

const inputDir = process.env.MAKEFUN_INPUT_DIR ?? '/input';
const outputDir = process.env.MAKEFUN_OUTPUT_DIR ?? '/output';
const entry = readdirSync(inputDir)
  .filter((name) => name.endsWith('.in'))
  .sort()[0];
if (entry !== undefined) {
  const raw = readFileSync(join(inputDir, entry), 'latin1');
  mkdirSync(outputDir, { recursive: true });
  writeFileSync(join(outputDir, entry.slice(0, -3) + '.out'), redact(raw), 'latin1');
}
