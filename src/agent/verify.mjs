// Every line the model quotes as evidence is checked against the file it is
// supposed to come from. A claim without a matching quote never reaches the
// "evidence" section of the report.
import { normalizeForMatch } from '../util/text.mjs';

const CUT_MARK = /⟪…\d+ chars cut…⟫/;

function partsOf(quote) {
  return String(quote).split(CUT_MARK).map((p) => normalizeForMatch(p)).filter((p) => p.length >= 6);
}

function containsInOrder(haystack, parts) {
  let from = 0;
  for (const p of parts) {
    const idx = haystack.indexOf(p, from);
    if (idx < 0) return false;
    from = idx + p.length;
  }
  return true;
}

/**
 * @param {import('../source/repo.mjs').Repo} repo
 * @param {Array<{path?:string,start_line?:number,end_line?:number,quote?:string,decoded_from?:string,why?:string}>} evidence
 * @param {{decodedTexts?: Map<string,string>}} [ctx]
 */
export function verifyEvidence(repo, evidence, ctx = {}) {
  const decodedTexts = ctx.decodedTexts ?? new Map();
  return (Array.isArray(evidence) ? evidence : []).map((e, index) => {
    const base = { index, path: String(e?.path ?? ''), start_line: Number(e?.start_line) || 0, end_line: Number(e?.end_line) || Number(e?.start_line) || 0, quote: String(e?.quote ?? ''), why: String(e?.why ?? ''), decoded_from: e?.decoded_from ? String(e.decoded_from) : undefined };
    const parts = partsOf(base.quote);
    if (!parts.length || parts.join('').replace(/\s/g, '').length < 8) return { ...base, status: 'unverified', note: 'quote is empty or too short to check' };

    if (base.decoded_from) {
      const text = decodedTexts.get(base.decoded_from);
      if (text && containsInOrder(normalizeForMatch(text), parts)) return { ...base, status: 'verified-decoded' };
      // fall through: the model may have quoted the file itself
    }

    const lines = repo.lines(base.path);
    if (!lines) {
      // The quote may come from decoded output without saying so.
      for (const [ref, text] of decodedTexts) {
        if (containsInOrder(normalizeForMatch(text), parts)) return { ...base, decoded_from: ref, status: 'verified-decoded' };
      }
      return { ...base, status: 'unverified', note: repo.has(base.path) ? 'file is binary' : 'no such file' };
    }

    const lo = Math.max(1, base.start_line - 3);
    const hi = Math.min(lines.length, Math.max(base.end_line, base.start_line) + 3);
    if (base.start_line > 0) {
      const windowText = normalizeForMatch(lines.slice(lo - 1, hi).join('\n'));
      if (containsInOrder(windowText, parts)) return { ...base, status: 'verified' };
    }
    // Right text, wrong line numbers: find where it really is.
    const first = parts[0];
    for (let i = 0; i < lines.length; i++) {
      const span = normalizeForMatch(lines.slice(i, Math.min(lines.length, i + 12)).join('\n'));
      if (!span.includes(first.slice(0, Math.min(first.length, 60)))) continue;
      if (normalizeForMatch(lines[i]).includes(first.slice(0, Math.min(first.length, 30))) && containsInOrder(span, parts)) {
        const lenLines = Math.max(1, base.end_line - base.start_line + 1);
        return { ...base, start_line: i + 1, end_line: Math.min(lines.length, i + lenLines), status: 'relocated', note: 'quote found at different line numbers than the model gave' };
      }
    }
    for (const [ref, text] of decodedTexts) {
      if (containsInOrder(normalizeForMatch(text), parts)) return { ...base, decoded_from: ref, status: 'verified-decoded' };
    }
    return { ...base, status: 'unverified', note: 'quote does not appear in the file' };
  });
}

export const isVerified = (e) => e.status === 'verified' || e.status === 'relocated' || e.status === 'verified-decoded';
