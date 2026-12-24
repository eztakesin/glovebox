// Static pass: collect signals, work out what runs automatically and which
// files those triggers reach, and give a verdict that needs no model.
import { scanTextFile, unwrapLiteral, analyzeDecoded } from './rules-code.mjs';
import { scanConfig } from './rules-config.mjs';
import * as P from './patterns.mjs';
import { clip } from '../util/text.mjs';

export const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
export const VERDICT_RANK = { 'no-red-flags': 0, caution: 1, suspicious: 2, malicious: 3 };

const dirOf = (p) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
function resolveRel(dir, rel) {
  const parts = [];
  for (const part of `${dir}/${rel}`.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') { if (!parts.length) return null; parts.pop(); continue; }
    parts.push(part);
  }
  return parts.join('/');
}

const IMPORT_RE = /(?:require\s*\(\s*|import\s*\(\s*|from\s+|import\s+)(['"`])(\.{1,2}\/[^'"`\n]{1,200})\1/g;
const FILE_LITERAL_RE = /(['"`])((?:\.{1,2}\/)?[\w@./-]{1,160}\.(?:[cm]?js|json|ts|py|sh|bin|dat|txt|woff2?|ttf|png|jpe?g|svg|ico|wasm|node|env))\1/g;

/** Files a JavaScript/TypeScript/Python file pulls in, as far as plain text can tell. */
function edgesOf(repo, path) {
  const text = repo.text(path);
  if (!text || text.length > 800000) return [];
  const out = new Set();
  const dir = dirOf(path);
  const tryAdd = (rel) => {
    const base = resolveRel(dir, rel);
    if (base === null) return;
    for (const ext of ['', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.json', '.py', '/index.js', '/index.ts', '/index.mjs', '/index.cjs']) {
      const p = base + ext;
      if (repo.has(p) && repo.get(p).type === 'file') { out.add(p); return; }
    }
  };
  let m;
  IMPORT_RE.lastIndex = 0;
  while ((m = IMPORT_RE.exec(text))) tryAdd(m[2]);
  FILE_LITERAL_RE.lastIndex = 0;
  let n = 0;
  while ((m = FILE_LITERAL_RE.exec(text)) && n++ < 200) {
    tryAdd(m[2]);
    const fromRoot = m[2].replace(/^\.?\//, '');
    if (repo.has(fromRoot)) out.add(fromRoot);
  }
  if (P.PY_EXT.test(path)) {
    const py = /^\s*(?:from\s+(\.*[\w.]*)\s+import|import\s+([\w.]+))/gm;
    while ((m = py.exec(text))) {
      const mod = (m[1] ?? m[2] ?? '').replace(/^\.+/, '').replace(/\./g, '/');
      if (!mod) continue;
      for (const cand of [`${dir ? `${dir}/` : ''}${mod}.py`, `${mod}.py`, `${mod}/__init__.py`]) if (repo.has(cand)) out.add(cand);
    }
  }
  out.delete(path);
  return [...out];
}

/**
 * @param {import('../source/repo.mjs').Repo} repo
 */
export function scanRepo(repo) {
  const raw = [];
  const triggers = [];
  const add = (f) => raw.push(f);
  const addTrigger = (t) => triggers.push({ id: `T${triggers.length + 1}`, ...t });

  scanConfig(repo, add, addTrigger);

  const assetCode = [];
  for (const path of repo.paths()) {
    const f = repo.get(path);
    if (f.type !== 'file' || f.binary) continue;
    const vendored = /(^|\/)node_modules\//.test(path);
    if (/^\.git\//.test(path)) {
      if (/^\.git\/hooks\//.test(path) && !path.endsWith('.sample')) scanTextFile(repo, path, add, { forceLang: 'shell' });
      continue;
    }
    if (P.ASSET_EXT.test(path) && !/\.svg$/i.test(path)) {
      // A "font" or "image" that is actually text is a classic hiding place.
      const text = repo.text(path) ?? '';
      if (text.length > 40 && (P.JS_DYN.test(text) || P.JS_PROC.test(text) || /\brequire\s*\(|\bfunction\s*\(|=>\s*\{|\bimport\s+/.test(text) || /^[A-Za-z0-9+/=\s]{200,}$/.test(text.slice(0, 4000)))) {
        const looksCode = /\brequire\s*\(|\bfunction\b|=>|\beval\b|child_process/.test(text);
        add({ rule: 'asset-contains-code', severity: 'high', category: 'obfuscation', path, line: 1, excerpt: clip(text.replace(/\s+/g, ' '), 200), message: looksCode ? 'This file has the extension of a font or image but contains program text.' : 'This file has the extension of a font or image but contains encoded text instead of binary data.' });
        assetCode.push(path);
        scanTextFile(repo, path, add, { forceLang: 'js', bundled: false });
        if (!looksCode) scanWholeFileBlob(repo, path, add);
      }
      continue;
    }
    if (/\.svg$/i.test(path)) {
      const text = repo.text(path) ?? '';
      if (/<script\b|\son(?:load|error|click)\s*=/.test(text)) add({ rule: 'svg-script', severity: 'medium', category: 'obfuscation', path, line: 1, excerpt: clip((text.match(/<script[^>]*>[^<]{0,160}|\son\w+\s*=\s*"[^"]{0,160}/) ?? [''])[0], 240), message: 'An SVG image carries script.' });
      continue;
    }
    if (vendored && !/package\.json$/.test(path) && !P.JS_EXT.test(path)) continue;
    const base = path.slice(path.lastIndexOf('/') + 1);
    if (/^(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|composer\.lock|go\.sum)$/.test(base)) continue;
    const isShellish = /^(?:Makefile|makefile|GNUmakefile|justfile|Justfile|Dockerfile[^/]*|Procfile)$/.test(base) || /^\.husky\/[^/.]+$/.test(path);
    scanTextFile(repo, path, add, isShellish ? { forceLang: 'shell' } : {});
  }

  // ---- what do the triggers reach? ----------------------------------------
  const reach = new Map(); // path -> Set(trigger id)
  for (const t of triggers) {
    const seen = new Set();
    let frontier = [...(t.targets ?? [])];
    for (let depth = 0; depth < 5 && frontier.length && seen.size < 500; depth++) {
      const next = [];
      for (const p of frontier) {
        if (seen.has(p)) continue;
        seen.add(p);
        if (!reach.has(p)) reach.set(p, new Set());
        reach.get(p).add(t.id);
        // A local package dependency: its own lifecycle scripts run as well.
        if (/package\.json$/.test(p)) {
          try {
            const pj = JSON.parse(repo.text(p) ?? '{}');
            for (const name of P.LIFECYCLE_SCRIPTS) {
              const cmd = pj.scripts?.[name];
              if (cmd) for (const tok of String(cmd).split(/[\s;&|]+/)) { const cand = resolveRel(dirOf(p), tok); if (cand && repo.has(cand)) next.push(cand); }
            }
            if (pj.main) { const cand = resolveRel(dirOf(p), pj.main); if (cand && repo.has(cand)) next.push(cand); }
          } catch { /* ignore */ }
          continue;
        }
        next.push(...edgesOf(repo, p));
      }
      frontier = next;
    }
    t.reaches = [...seen].sort();
  }

  const autoIds = new Set(triggers.filter((t) => t.auto).map((t) => t.id));

  // ---- finalise findings -----------------------------------------------------
  const findings = raw.map((f) => {
    const r = reach.get(f.path);
    const reachIds = r ? [...r] : [];
    const autoReach = reachIds.filter((id) => autoIds.has(id));
    let severity = f.severity;
    if (autoReach.length) {
      if (f.rule === 'process-exec' && severity === 'low') severity = 'medium';
      if (f.rule === 'dynamic-eval' && severity === 'medium') severity = 'high';
    }
    if (f.rule === 'env-dump' && f.data?.needsNet) {
      const hasNet = raw.some((o) => o.path === f.path && ['raw-ip-endpoint', 'payload-host', 'remote-code-exec', 'network-near-eval', 'host-fingerprint', 'credential-paths'].includes(o.rule)) || (repo.text(f.path) && (P.JS_NET.test(repo.text(f.path)) || P.PY_NET.test(repo.text(f.path))));
      if (hasNet) severity = 'high';
    }
    return { ...f, severity, reach: reachIds, autoReach };
  });
  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.path.localeCompare(b.path) || a.line - b.line);
  const decoded = new Map();
  findings.forEach((f, i) => {
    f.id = `F${i + 1}`;
    if (f.data?.decoded) { decoded.set(f.id, f.data.decoded); f.data = { ...f.data, decoded: undefined, decodedPreview: clip(f.data.decoded, 600), decodedLength: f.data.decoded.length }; }
  });

  // ---- chains: an automatic trigger that leads to something dangerous ---------
  const chains = [];
  const dangerous = (f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.high && ['execution', 'obfuscation', 'theft', 'network'].includes(f.category);
  for (const t of triggers) {
    // The trigger's own command can be the payload ("postinstall": "curl … | sh").
    const direct = findings.filter((f) => f.path === t.path && Math.abs(f.line - t.line) <= 1 && f.severity === 'critical' && ['trigger', 'execution'].includes(f.category));
    const reached = findings.filter((f) => dangerous(f) && f.reach.includes(t.id));
    if (direct.length || reached.length) {
      chains.push({ trigger: t.id, when: t.when, auto: t.auto, command: t.command, findings: [...new Set([...direct, ...reached].map((f) => f.id))], worst: [...direct, ...reached].reduce((w, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[w] ? f.severity : w), 'low') });
    }
  }

  const verdict = staticVerdict(findings, chains);
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;

  return { findings, triggers, chains, decoded, verdict, counts, stats: repoStats(repo) };
}

/** A whole file that is one encoded blob (for example a fake font). */
function scanWholeFileBlob(repo, path, add) {
  const text = (repo.text(path) ?? '').replace(/\s+/g, '');
  if (text.length < 200 || text.length > 2_000_000) return;
  const un = unwrapLiteral(text);
  if (!un || !un.text) return;
  const a = analyzeDecoded(un.text);
  if (!a.severity) return;
  add({ rule: 'encoded-payload', severity: a.severity, category: 'obfuscation', path, line: 1, excerpt: clip(text, 160), message: `The whole file is one encoded string (${un.chain.join(' → ')}) that decodes to text that ${a.reasons.slice(0, 3).join(', ')}.`, data: { decoded: un.text, chain: un.chain, reasons: a.reasons } });
}

export function staticVerdict(findings, chains, cleared = new Set()) {
  const live = findings.filter((f) => !cleared.has(f.id));
  const liveIds = new Set(live.map((f) => f.id));
  const autoCritical = chains.some((c) => c.auto && c.findings.some((id) => liveIds.has(id) && findings.find((f) => f.id === id)?.severity === 'critical'));
  if (autoCritical) return { level: 'malicious', reason: 'something that runs automatically leads to code that downloads, decodes or executes a hidden payload' };
  if (live.some((f) => f.severity === 'critical')) return { level: 'suspicious', reason: 'at least one critical signal' };
  if (live.some((f) => f.severity === 'high')) return { level: 'suspicious', reason: 'at least one high-severity signal' };
  if (live.some((f) => f.severity === 'medium')) return { level: 'caution', reason: 'only medium-severity signals' };
  return { level: 'no-red-flags', reason: 'no signals above low severity' };
}

function repoStats(repo) {
  const byExt = new Map();
  let files = 0;
  let binary = 0;
  for (const f of repo.files.values()) {
    if (f.type !== 'file') continue;
    files++;
    if (f.binary) binary++;
    const m = /\.([A-Za-z0-9]{1,8})$/.exec(f.path);
    const ext = m ? m[1].toLowerCase() : '(none)';
    byExt.set(ext, (byExt.get(ext) || 0) + 1);
  }
  const top = [...byExt.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([ext, n]) => `${ext}:${n}`);
  const topLevel = [...new Set(repo.paths().map((p) => p.split('/')[0]))].slice(0, 40);
  return { files, binary, bytes: repo.totalBytes(), extensions: top, topLevel };
}
