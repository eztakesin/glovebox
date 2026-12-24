// Small text helpers shared by the scanner, the agent tools and the reports.

/** Shannon entropy in bits per character. */
export function shannonEntropy(str) {
  if (!str) return 0;
  const counts = new Map();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** True when a buffer looks like binary data rather than text. */
export function isProbablyBinary(buf) {
  const n = Math.min(buf.length, 8192);
  if (n === 0) return false;
  let weird = 0;
  for (let i = 0; i < n; i++) {
    const b = buf[i];
    if (b === 0) return true;
    if (b < 7 || (b > 14 && b < 32 && b !== 27)) weird++;
  }
  return weird / n > 0.3;
}

/** Share of characters that are printable text (used to judge decoded blobs). */
export function printableRatio(str) {
  if (!str) return 0;
  let ok = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    // U+FFFD is what invalid UTF-8 turns into: a sign of binary data, not text.
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || (c >= 160 && c !== 0xfffd)) ok++;
  }
  return ok / str.length;
}

/**
 * Make untrusted text safe to print on a terminal: escape sequences and other
 * control characters in repository content must never reach the screen raw.
 */
export function sanitizeForTerminal(s) {
  return String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]|[\u{e0000}-\u{e007f}]/gu, (ch) => {
    const cp = ch.codePointAt(0);
    return `<U+${cp.toString(16).toUpperCase().padStart(4, '0')}>`;
  });
}

/**
 * Collapse long runs of spaces/tabs into a visible marker. Attackers push code
 * hundreds of columns to the right so that it is off-screen in an editor.
 */
export function collapseSpaces(line, minRun = 24) {
  const re = new RegExp(`[ \\t]{${minRun},}`, 'g');
  return line.replace(re, (run) => `⟪${run.length} spaces⟫`);
}

/** Shorten a long line but keep both ends, because the payload is usually at the end. */
export function clipLine(line, max = 400) {
  const collapsed = collapseSpaces(line);
  if (collapsed.length <= max) return collapsed;
  const head = Math.floor(max * 0.6);
  const tail = max - head;
  return `${collapsed.slice(0, head)}⟪…${collapsed.length - max} chars cut…⟫${collapsed.slice(-tail)}`;
}

export function clip(str, max = 240) {
  const s = String(str);
  return s.length <= max ? s : `${s.slice(0, max - 1)}…`;
}

/** Whitespace-insensitive form used to compare a model's quote with file text. */
export function normalizeForMatch(s) {
  return String(s).replace(/⟪\d+ spaces⟫/g, ' ').replace(/⟪…\d+ chars cut…⟫/g, ' ').replace(/\s+/g, ' ').trim();
}

export function humanBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

/** Damerau-Levenshtein distance (optimal string alignment), small strings only. */
export function editDistance(a, b) {
  if (a === b) return 0;
  const al = a.length, bl = b.length;
  if (Math.abs(al - bl) > 2) return 3;
  const d = Array.from({ length: al + 1 }, () => new Array(bl + 1).fill(0));
  for (let i = 0; i <= al; i++) d[i][0] = i;
  for (let j = 0; j <= bl; j++) d[0][j] = j;
  for (let i = 1; i <= al; i++) {
    for (let j = 1; j <= bl; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }
  return d[al][bl];
}

/** Very small glob: supports *, ** and ?. */
export function globToRegExp(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') { re += '.*'; i++; if (glob[i + 1] === '/') i++; }
      else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`, 'i');
}
