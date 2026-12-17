// Fastest log secret redactor.
//
// Semantics are exactly three global JavaScript regex replacements, in order:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                -> [CARD]
//
// The text is handled as a latin1 string (one char per input byte). Every
// pattern above only matches ASCII, and \b/\d are ASCII-only without the u
// flag, so bytes >= 0x80 behave exactly like the non-ASCII characters they
// belong to: they never match and are never word characters. Re-encoding as
// latin1 therefore reproduces every non-matched byte exactly (CRLF, edge
// spaces, multibyte UTF-8), with no newline added or removed.
//
// Passes 1 and 2 are hand-written linear scanners instead of the regexes:
// the email regex backtracks quadratically over long [A-Za-z0-9._%+-] runs
// that are not followed by a valid domain (hex/base64 blobs in logs), which
// dominates the runtime, and the key scanner beats its regex too. Pass 3
// keeps the regex, which V8 runs faster than a JS scan. The scanners
// reproduce the regexes exactly:
//
// Keys: every match contains exactly one prefix underscore; underscores are
// visited left to right via indexOf, the two/three chars before each are
// checked for sk/pk/mfk, and the [A-Za-z0-9_-] run after it must reach 12
// and is consumed greedily whole. A match may start inside a word. After a
// failed prefix the search resumes right after its underscore, so a later
// prefix inside the failed run is still found.
//
// Emails: a match's local part is the maximal local-char run ending at its
// '@' (the greedy + cannot stop earlier: the next char would not be '@'),
// bounded below by where the previous match ended. The domain is the
// maximal [A-Za-z0-9.-] run after '@'; greedy backtracking picks the
// rightmost '.' in that run that has at least one domain char before it and
// at least two letters after it, and the match ends after the full letter
// run following that dot. '@' positions are tried left to right; a failed
// '@' never blocks a later one, and matches never overlap.
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Character-class tables indexed by byte value (latin1 chars are <= 255).
const KEY = new Uint8Array(256); // [A-Za-z0-9_-]
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 0; c < 256; c++) {
  const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const alnum = letter || (c >= 48 && c <= 57);
  LETTER[c] = letter ? 1 : 0;
  KEY[c] = alnum || c === 95 || c === 45 ? 1 : 0;
  LOCAL[c] = alnum || c === 46 || c === 95 || c === 37 || c === 43 || c === 45 ? 1 : 0;
  DOMAIN[c] = alnum || c === 46 || c === 45 ? 1 : 0;
}

function redactKeys(s) {
  const n = s.length;
  let out = null;
  let copied = 0;
  let pos = 0;
  for (;;) {
    const u = s.indexOf('_', pos);
    if (u < 0) break;
    const a = s.charCodeAt(u - 1);
    const b = s.charCodeAt(u - 2);
    let start = -1;
    if (a === 107 && (b === 115 || b === 112)) start = u - 2; // sk_ / pk_
    else if (a === 107 && b === 102 && s.charCodeAt(u - 3) === 109) start = u - 3; // mfk_
    if (start < pos) {
      pos = u + 1;
      continue;
    }
    let end = u + 1;
    while (end < n && KEY[s.charCodeAt(end)]) end++;
    if (end - u < 13) {
      // Fewer than 12 key chars after the underscore.
      pos = u + 1;
      continue;
    }
    out = (out === null ? '' : out) + s.slice(copied, start) + '[KEY]';
    copied = end;
    pos = end;
  }
  return out === null ? s : out + s.slice(copied);
}

function redactEmails(s) {
  const n = s.length;
  let out = null;
  let copied = 0; // s[0..copied) already emitted
  let pos = 0; // regex search resumes here
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    let start = at;
    while (start > pos && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start === at) {
      pos = at + 1;
      continue;
    }
    // Scan the maximal domain run, remembering the rightmost usable dot.
    let dot = -1;
    let i = at + 1;
    while (i < n) {
      const c = s.charCodeAt(i);
      if (!DOMAIN[c]) break;
      if (
        c === 46 && // '.'
        i > at + 1 &&
        i + 2 < n &&
        LETTER[s.charCodeAt(i + 1)] &&
        LETTER[s.charCodeAt(i + 2)]
      ) {
        dot = i;
      }
      i++;
    }
    if (dot < 0) {
      pos = at + 1;
      continue;
    }
    let end = dot + 1;
    while (end < n && LETTER[s.charCodeAt(end)]) end++;
    out = (out === null ? '' : out) + s.slice(copied, start) + '[EMAIL]';
    copied = end;
    pos = end;
  }
  return out === null ? s : out + s.slice(copied);
}

function redact(buf) {
  let s = buf.toString('latin1');
  s = redactKeys(s);
  s = redactEmails(s);
  s = s.replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');
  return Buffer.from(s, 'latin1');
}

const inDir = existsSync('/input') ? '/input' : './input';
const outDir = inDir === '/input' ? '/output' : './output';
mkdirSync(outDir, { recursive: true });
for (const name of readdirSync(inDir).sort()) {
  if (!name.endsWith('.in')) continue;
  const out = redact(readFileSync(inDir + '/' + name));
  writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', out);
}
