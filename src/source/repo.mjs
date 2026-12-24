import { isProbablyBinary } from '../util/text.mjs';

/**
 * A repository held entirely in memory. Nothing in it is ever executed or
 * written back to disk.
 */
export class Repo {
  constructor(origin, kind) {
    this.origin = origin;
    this.kind = kind; // 'directory' | 'archive' | 'remote' | 'memory'
    /** @type {Map<string, {path:string,size:number,mode:number,type:string,linkname:string,data:Buffer,truncated:boolean,binary:boolean}>} */
    this.files = new Map();
    this.notes = [];
    this.meta = {};
    this._text = new Map();
    this._lines = new Map();
  }

  add(entry) {
    const path = normalizePath(entry.path);
    if (path === null) {
      this.notes.push(`entry with an unsafe path was ignored: ${JSON.stringify(String(entry.path).slice(0, 120))}`);
      this.meta.unsafePaths = (this.meta.unsafePaths || 0) + 1;
      return;
    }
    if (!path) return;
    const data = entry.data ?? Buffer.alloc(0);
    this.files.set(path, {
      path,
      size: entry.size ?? data.length,
      mode: entry.mode ?? 0o644,
      type: entry.type ?? 'file',
      linkname: entry.linkname ?? '',
      data,
      truncated: Boolean(entry.truncated),
      binary: entry.type === 'symlink' ? false : isProbablyBinary(data),
    });
  }

  has(path) { return this.files.has(path); }
  get(path) { return this.files.get(path); }
  paths() { return [...this.files.keys()].sort(); }

  /** File content as text, or null for binary/missing files. */
  text(path) {
    if (this._text.has(path)) return this._text.get(path);
    const f = this.files.get(path);
    const t = !f || f.binary || f.type !== 'file' ? null : f.data.toString('utf8');
    this._text.set(path, t);
    return t;
  }

  lines(path) {
    if (this._lines.has(path)) return this._lines.get(path);
    const t = this.text(path);
    const l = t === null ? null : t.split(/\r\n|\n|\r/);
    this._lines.set(path, l);
    return l;
  }

  totalBytes() {
    let n = 0;
    for (const f of this.files.values()) n += f.size;
    return n;
  }

  static fromObject(files, origin = 'memory') {
    const repo = new Repo(origin, 'memory');
    for (const [path, content] of Object.entries(files)) {
      if (content && typeof content === 'object' && !Buffer.isBuffer(content)) {
        repo.add({ path, ...content, data: content.data ? Buffer.from(content.data) : Buffer.alloc(0) });
      } else {
        repo.add({ path, data: Buffer.isBuffer(content) ? content : Buffer.from(String(content)) });
      }
    }
    return repo;
  }
}

/** Normalise an archive path; returns null for paths that try to escape the root. */
export function normalizePath(p) {
  let s = String(p).replace(/\\/g, '/');
  if (s.startsWith('/') || /^[A-Za-z]:\//.test(s)) return null;
  const parts = [];
  for (const part of s.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') return null;
    parts.push(part);
  }
  return parts.join('/');
}
