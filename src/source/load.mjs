import { promises as fs } from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { promisify } from 'node:util';
import { Repo } from './repo.mjs';
import { parseTar } from './tar.mjs';
import { fetchRemoteArchive, parseRepoUrl } from './remote.mjs';

const gunzip = promisify(zlib.gunzip);

export const LIMITS = {
  maxFiles: 25000,
  maxFileBytes: 1_500_000,
  maxTotalBytes: 300 * 1024 * 1024,
  maxArchiveBytes: 200 * 1024 * 1024,
  maxInflatedBytes: 800 * 1024 * 1024,
  maxVendoredFiles: 4000,
};

// Parts of .git that can carry executable configuration travel with a zipped
// repository, so they are read. Object storage is not.
const GIT_KEEP = /^\.git\/(config|hooks\/[^/]+|info\/attributes)$/;

function keepPath(rel) {
  if (rel === '.git' || rel.startsWith('.git/')) return GIT_KEEP.test(rel) || rel === '.git' || rel === '.git/hooks' || rel === '.git/info';
  return true;
}

/**
 * Load a repository from a directory, a .tar/.tar.gz/.tgz file or a repository URL.
 * @returns {Promise<Repo>}
 */
export async function loadRepo(spec, opts = {}) {
  if (/^https?:\/\//i.test(spec)) return loadRemote(spec, opts);
  const stat = await fs.lstat(spec).catch(() => null);
  if (!stat) throw new Error(`not found: ${spec}`);
  if (stat.isDirectory()) return loadDirectory(spec);
  if (/\.(tar\.gz|tgz|tar)$/i.test(spec)) {
    const raw = await fs.readFile(spec);
    return loadArchiveBuffer(raw, { origin: spec, kind: 'archive', stripComponents: opts.stripComponents ?? 'auto' });
  }
  throw new Error(`unsupported input: ${spec} (give a directory, a .tar.gz/.tgz/.tar file, or a repository URL)`);
}

export async function loadDirectory(root) {
  const repo = new Repo(path.resolve(root), 'directory');
  let total = 0;
  let vendored = 0;
  const stack = [''];
  while (stack.length) {
    const rel = stack.pop();
    const abs = path.join(root, rel);
    let dirents;
    try { dirents = await fs.readdir(abs, { withFileTypes: true }); } catch { repo.notes.push(`could not list ${rel || '.'}`); continue; }
    dirents.sort((a, b) => (a.name < b.name ? 1 : -1));
    for (const d of dirents) {
      const childRel = rel ? `${rel}/${d.name}` : d.name;
      if (!keepPath(childRel)) continue;
      const childAbs = path.join(root, childRel);
      if (d.isSymbolicLink()) {
        // Never follow links: record where they point and move on.
        const target = await fs.readlink(childAbs).catch(() => '');
        repo.add({ path: childRel, type: 'symlink', linkname: target, size: 0 });
        continue;
      }
      if (d.isDirectory()) { stack.push(childRel); continue; }
      if (!d.isFile()) continue;
      if (repo.files.size >= LIMITS.maxFiles) { noteOnce(repo, `more than ${LIMITS.maxFiles} files; the rest were not read`); continue; }
      if (/(^|\/)node_modules\//.test(childRel) && !/package\.json$/.test(childRel)) {
        if (++vendored > LIMITS.maxVendoredFiles) { noteOnce(repo, `node_modules is committed and large; only the first ${LIMITS.maxVendoredFiles} files inside it were read`); continue; }
      }
      const st = await fs.stat(childAbs).catch(() => null);
      if (!st) continue;
      if (total + Math.min(st.size, LIMITS.maxFileBytes) > LIMITS.maxTotalBytes) { noteOnce(repo, 'total size limit reached; the rest were not read'); continue; }
      const keep = Math.min(st.size, LIMITS.maxFileBytes);
      let data = Buffer.alloc(0);
      try {
        const fh = await fs.open(childAbs, 'r');
        try { data = Buffer.alloc(keep); await fh.read(data, 0, keep, 0); } finally { await fh.close(); }
      } catch { repo.notes.push(`could not read ${childRel}`); continue; }
      total += keep;
      repo.add({ path: childRel, data, size: st.size, mode: st.mode & 0o7777, truncated: st.size > keep });
    }
  }
  return repo;
}

function noteOnce(repo, msg) { if (!repo.notes.includes(msg)) repo.notes.push(msg); }

export async function loadArchiveBuffer(raw, { origin, kind = 'archive', stripComponents = 'auto', maxInflatedBytes = LIMITS.maxInflatedBytes } = {}) {
  if (raw.length > LIMITS.maxArchiveBytes) throw new Error('archive is larger than the size limit');
  let tarBuf = raw;
  if (raw[0] === 0x1f && raw[1] === 0x8b) {
    try { tarBuf = await gunzip(raw, { maxOutputLength: maxInflatedBytes }); }
    catch (err) { throw new Error(`could not decompress archive: ${err.code === 'ERR_BUFFER_TOO_LARGE' ? 'it expands beyond the size limit (possible decompression bomb)' : err.message}`); }
  }
  const { entries, notes } = parseTar(tarBuf, { maxEntries: LIMITS.maxFiles + 5000, maxFileBytes: LIMITS.maxFileBytes });
  const repo = new Repo(origin, kind);
  repo.notes.push(...notes);

  // Host archives wrap everything in one top-level folder ("repo-<sha>/").
  let strip = 0;
  if (stripComponents === 'auto') {
    const tops = new Set(entries.filter((e) => e.path !== 'pax_global_header').map((e) => e.path.replace(/\\/g, '/').replace(/^\.\//, '').split('/')[0]));
    if (tops.size === 1 && entries.some((e) => e.path.includes('/'))) strip = 1;
  } else strip = Number(stripComponents) || 0;

  let vendored = 0;
  for (const e of entries) {
    if (e.path === 'pax_global_header') continue;
    let p = e.path.replace(/\\/g, '/').replace(/^\.\//, '');
    if (strip) {
      const idx = p.indexOf('/');
      if (idx < 0) continue;
      p = p.slice(idx + 1);
    }
    if (!p || e.type === 'dir') continue;
    if (!keepPath(p)) continue;
    if (e.type !== 'file' && e.type !== 'symlink' && e.type !== 'hardlink') continue;
    if (/(^|\/)node_modules\//.test(p) && !/package\.json$/.test(p) && ++vendored > LIMITS.maxVendoredFiles) { noteOnce(repo, `node_modules is committed and large; only the first ${LIMITS.maxVendoredFiles} files inside it were read`); continue; }
    if (repo.files.size >= LIMITS.maxFiles) { noteOnce(repo, `more than ${LIMITS.maxFiles} files; the rest were not read`); break; }
    repo.add({ ...e, path: p, type: e.type === 'hardlink' ? 'symlink' : e.type });
  }
  return repo;
}

async function loadRemote(url, opts) {
  const ref = parseRepoUrl(url);
  if (!ref) throw new Error(`cannot tell which repository this URL points to: ${url}`);
  const { buffer, archiveUrl } = await fetchRemoteArchive(ref, opts);
  const repo = await loadArchiveBuffer(buffer, { origin: url, kind: 'remote', stripComponents: 'auto' });
  repo.meta.remote = { ...ref, archiveUrl };
  return repo;
}
