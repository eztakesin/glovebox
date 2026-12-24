// Safe, data-only decoders. Nothing here evaluates anything.
import { printableRatio } from '../util/text.mjs';

const B64 = /^[A-Za-z0-9+/_-]+={0,2}$/;
const HEX = /^(?:[0-9a-fA-F]{2})+$/;

export function decodeBase64(s) {
  const clean = s.replace(/\s+/g, '');
  if (clean.length < 8 || !B64.test(clean)) return null;
  try { return Buffer.from(clean.replace(/-/g, '+').replace(/_/g, '/'), 'base64'); } catch { return null; }
}

export function decodeHex(s) {
  const clean = s.replace(/\s+/g, '').replace(/^0x/i, '');
  if (clean.length < 8 || !HEX.test(clean)) return null;
  return Buffer.from(clean, 'hex');
}

export function decodeCharCodes(list) {
  const nums = list.split(/[^0-9xa-fA-F]+/).filter(Boolean).map((n) => (n.startsWith('0x') ? parseInt(n, 16) : parseInt(n, 10)));
  if (nums.length < 4 || nums.some((n) => !Number.isFinite(n) || n < 0 || n > 0x10ffff)) return null;
  try { return Buffer.from(String.fromCodePoint(...nums)); } catch { return null; }
}

export function decodeEscapes(s) {
  if (!/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/.test(s)) return null;
  const out = s
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  return Buffer.from(out);
}

export function decodeUrl(s) {
  if (!/%[0-9a-fA-F]{2}/.test(s)) return null;
  try { return Buffer.from(decodeURIComponent(s)); } catch { return null; }
}

export function rot13(s) {
  return Buffer.from(s.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  }));
}

const DECODERS = {
  base64: decodeBase64,
  hex: decodeHex,
  charcodes: decodeCharCodes,
  escapes: decodeEscapes,
  url: decodeUrl,
  rot13,
};

/**
 * Decode with a named encoding, or try the likely ones with "auto".
 * @returns {{encoding:string, text:string|null, bytes:number, printable:number}|null}
 */
export function decode(input, encoding = 'auto') {
  const tryOne = (name) => {
    const buf = DECODERS[name]?.(input);
    if (!buf || !buf.length) return null;
    const text = buf.toString('utf8');
    const printable = printableRatio(text);
    return { encoding: name, text: printable >= 0.85 ? text : null, bytes: buf.length, printable };
  };
  if (encoding !== 'auto') return tryOne(encoding);
  for (const name of ['escapes', 'charcodes', 'hex', 'base64', 'url']) {
    const r = tryOne(name);
    if (r && r.text !== null) return r;
  }
  return tryOne('base64') ?? tryOne('hex');
}

/**
 * Peel nested encodings (base64 inside base64, reversed strings and so on).
 * Returns each readable layer, outermost first.
 */
export function decodeLayers(input, maxDepth = 4) {
  const layers = [];
  let current = input;
  for (let depth = 0; depth < maxDepth; depth++) {
    let r = decode(current.trim(), 'auto');
    if ((!r || r.text === null) && depth === 0) {
      // A reversed base64 string is a common, cheap disguise.
      const rev = decode([...current.trim()].reverse().join(''), 'base64');
      if (rev && rev.text !== null) r = { ...rev, encoding: 'reversed+base64' };
    }
    if (!r || r.text === null) break;
    layers.push(r);
    // Keep peeling only while the result is itself one encoded blob.
    const t = r.text.trim();
    if (t !== current && (/^[A-Za-z0-9+/_-]{16,}={0,2}$/.test(t) || /^(?:[0-9a-fA-F]{2}){12,}$/.test(t))) { current = t; continue; }
    break;
  }
  return layers;
}
