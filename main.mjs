// Fastest Log Secret Redactor: Mask PII & Keys (make.fun bounty entry).
//
// Reads the single /input/<id>.in log and writes /output/<id>.out with, in
// this exact order, every /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/ replaced by
// [KEY], then every /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/
// replaced by [EMAIL], then every /\b(?:\d{4}[- ]?){3}\d{4}\b/ replaced by
// [CARD]. Every other byte is left as it was. Least CPU time wins.
//
// Why not the three replace calls? Measured on the 1.8 MB practice log,
// the email replace alone costs roughly twenty times the other two put
// together: its local-part class matches at almost every word character,
// so the engine starts a doomed match attempt at nearly every position
// and only fails when no '@' follows. The patterns all have a rare anchor
// character, though, so this program jumps between anchors with the
// native indexOf instead:
//
//   keys   anchor on '_' (a key prefix is sk, pk or mfk right before it),
//          then walk the key-character run; 12 or more means a key.
//   emails anchor on '@', walk the local-part run backwards and the
//          domain run forwards, then take the rightmost dot that has at
//          least two letters after it and at least one domain character
//          before it -- exactly where the greedy domain part plus
//          backtracking lands. Key intervals act as barriers on both
//          sides, because the [KEY] placeholder written by the first
//          pass breaks any local part or domain that would cross it, so
//          email intervals computed on the original text are the ones
//          the second pass would find.
//   cards  one regex exec loop over the text with keys and emails
//          already replaced, so every boundary the placeholder brackets
//          create (a card glued to the end of an email, say) is seen
//          exactly as the third pass sees it. The trailing \b becomes
//          (?!\w): after a digit they mean the same thing, and the
//          lookahead measured about twice as fast.
//
// The input is valid UTF-8 and every character the patterns name is
// ASCII, with \b and \d read the JavaScript way (word characters are
// [A-Za-z0-9_] only). So the file is handled as latin1 -- one character
// per byte -- which keeps non-ASCII bytes untouched and skips the UTF-8
// decode/encode round trip. Output is assembled by copying byte ranges
// of the input buffer into a fresh buffer with the placeholders between
// them, never by joining thousands of string slices.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const file = readdirSync(inDir).find((f) => f.endsWith('.in'));
const buf = readFileSync(inDir + '/' + file);
const s = buf.toString('latin1');
const n = s.length;

// Character classes as bit flags: 1 key char, 2 email local, 4 email
// domain, 8 letter. Bytes at or above 128 get no flags, which is right:
// they are in none of the patterns' classes and are not word characters.
const T = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const al = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const di = c >= 48 && c <= 57;
  if (al || di || c === 95 || c === 45) T[c] |= 1;
  if (al || di || c === 46 || c === 95 || c === 37 || c === 43 || c === 45) T[c] |= 2;
  if (al || di || c === 46 || c === 45) T[c] |= 4;
  if (al) T[c] |= 8;
}

// Pass 1: key intervals as a flat [start, end, start, end, ...] list.
// Anchoring on '_' visits candidates in the order their matches would
// start (the prefixes differ in length by one, and no two prefixes can
// overlap), and anything inside a match already taken is skipped, which
// is the leftmost, non-overlapping scan the global regex does. A failed
// candidate needs no rescan inside it: its run is shorter than 12, so
// any prefix inside it has an even shorter run.
const keys = [];
{
  let i = -1;
  let consumed = 0;
  while ((i = s.indexOf('_', i + 1)) >= 0) {
    if (i < consumed || s.charCodeAt(i - 1) !== 107) continue; // 'k'
    const a = s.charCodeAt(i - 2);
    let start;
    if (a === 115 || a === 112) start = i - 2; // sk_ or pk_
    else if (a === 102 && s.charCodeAt(i - 3) === 109) start = i - 3; // mfk_
    else continue;
    if (start < consumed) continue;
    let j = i + 1;
    while (j < n && (T[s.charCodeAt(j)] & 1)) j++;
    if (j - i - 1 >= 12) {
      keys.push(start, j);
      consumed = j;
    }
  }
}

// Pass 2: email intervals, computed on the original text with the key
// intervals as barriers. For a given '@' the domain decides validity on
// its own -- if no dot in the domain run can end the match, no local
// start rescues it, and the next '@' is tried; if one can, the match
// starts at the beginning of the local run (or where the previous match
// or a key placeholder cut it). That is the regex's leftmost match.
const emails = [];
{
  let at = -1;
  let consumed = 0;
  let ki = 0; // first key interval ending after the current '@'
  while ((at = s.indexOf('@', at + 1)) >= 0) {
    if (at < consumed) continue;
    while (ki < keys.length && keys[ki + 1] <= at) ki += 2;
    let ls = at;
    while (ls > 0 && (T[s.charCodeAt(ls - 1)] & 2)) ls--;
    if (ki >= 2 && keys[ki - 1] > ls) ls = keys[ki - 1]; // [KEY] breaks the local part
    if (ls < consumed) ls = consumed;
    if (ls >= at) continue;
    let de = at + 1;
    while (de < n && (T[s.charCodeAt(de)] & 4)) de++;
    if (ki < keys.length && keys[ki] < de) de = keys[ki]; // [KEY] breaks the domain
    // Rightmost dot with a domain character before it and 2+ letters
    // after it; the match ends after that letter run.
    let dot = de - 1;
    let end = -1;
    while (dot >= at + 2) {
      dot = s.lastIndexOf('.', dot);
      if (dot < at + 2 || dot >= de) break;
      let le = dot + 1;
      while (le < de && (T[s.charCodeAt(le)] & 8)) le++;
      if (le - dot - 1 >= 2) {
        end = le;
        break;
      }
      dot--;
    }
    if (end < 0) continue;
    emails.push(ls, end);
    consumed = end;
  }
}

const KEY_PH = Buffer.from('[KEY]');
const EMAIL_PH = Buffer.from('[EMAIL]');
const CARD_PH = Buffer.from('[CARD]');

// Copy `src` into a new buffer with the two sorted, non-overlapping
// interval lists replaced by their placeholders. Sizes are exact, so
// the output buffer is allocated once and filled with native copies.
function build(src, ivA, phA, ivB, phB) {
  let size = src.length;
  for (let i = 0; i < ivA.length; i += 2) size += phA.length - (ivA[i + 1] - ivA[i]);
  for (let i = 0; i < ivB.length; i += 2) size += phB.length - (ivB[i + 1] - ivB[i]);
  const out = Buffer.allocUnsafe(size);
  let prev = 0;
  let o = 0;
  let a = 0;
  let b = 0;
  while (a < ivA.length || b < ivB.length) {
    let st;
    let en;
    let ph;
    if (b >= ivB.length || (a < ivA.length && ivA[a] < ivB[b])) {
      st = ivA[a];
      en = ivA[a + 1];
      ph = phA;
      a += 2;
    } else {
      st = ivB[b];
      en = ivB[b + 1];
      ph = phB;
      b += 2;
    }
    o += src.copy(out, o, prev, st);
    o += ph.copy(out, o);
    prev = en;
  }
  src.copy(out, o, prev);
  return out;
}

// Text with keys and emails replaced; pass 3 runs on this, exactly as
// the brief's order demands.
const inter = build(buf, keys, KEY_PH, emails, EMAIL_PH);
const interS = inter.toString('latin1');

const cards = [];
{
  const re = /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}(?!\w)/g;
  let m;
  while ((m = re.exec(interS))) cards.push(m.index, m.index + m[0].length);
}

writeFileSync(outDir + '/' + file.replace(/\.in$/, '.out'), build(inter, cards, CARD_PH, [], CARD_PH));
