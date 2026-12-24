// Read-only tools the investigating model can call. None of them executes
// repository code, writes to disk or touches anything outside the in-memory
// copy of the repository (the two lookup tools read public registries).
import { clipLine, clip, globToRegExp, humanBytes } from '../util/text.mjs';
import { decode, decodeLayers } from '../static/decode.mjs';
import { analyzeDecoded, unwrapLiteral } from '../static/rules-code.mjs';

const MAX_RESULT_CHARS = 9000;

export const VERDICT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['verdict', 'confidence', 'headline', 'summary', 'kill_chain', 'evidence', 'cleared', 'unknowns', 'next_steps'],
  properties: {
    verdict: { type: 'string', enum: ['malicious', 'suspicious', 'caution', 'no-red-flags'] },
    confidence: { type: 'number', minimum: 0, maximum: 1 },
    headline: { type: 'string', description: 'One sentence a busy developer can act on.' },
    summary: { type: 'string', description: 'Two to five sentences: what the repository does when used as instructed.' },
    kill_chain: {
      type: 'array',
      description: 'For each way the repository would run code: the developer action that starts it and what follows, in order.',
      items: {
        type: 'object', additionalProperties: false, required: ['trigger', 'steps', 'evidence'],
        properties: {
          trigger: { type: 'string', description: 'The developer action, e.g. "npm install" or "open the folder in VS Code".' },
          steps: { type: 'array', items: { type: 'string' } },
          evidence: { type: 'array', items: { type: 'integer' }, description: 'Indexes into the evidence array.' },
        },
      },
    },
    evidence: {
      type: 'array',
      items: {
        type: 'object', additionalProperties: false, required: ['path', 'start_line', 'end_line', 'quote', 'why'],
        properties: {
          path: { type: 'string' },
          start_line: { type: 'integer' },
          end_line: { type: 'integer' },
          quote: { type: 'string', description: 'Exact text copied from the file (or from decoded output). It is checked mechanically.' },
          decoded_from: { type: 'string', description: 'Set to the finding id or decoded reference when the quote comes from decoded output rather than the file itself.' },
          why: { type: 'string' },
        },
      },
    },
    cleared: {
      type: 'array',
      description: 'Static signals you read and found harmless.',
      items: { type: 'object', additionalProperties: false, required: ['finding_id', 'reason'], properties: { finding_id: { type: 'string' }, reason: { type: 'string' } } },
    },
    unknowns: { type: 'array', items: { type: 'string' }, description: 'What you could not determine, e.g. a payload hosted elsewhere.' },
    next_steps: { type: 'array', items: { type: 'string' } },
  },
};

const fn = (name, description, parameters) => ({ type: 'function', function: { name, description, parameters } });

export function toolDefinitions({ registry = true, webSearch = false } = {}) {
  const defs = [
    fn('list_files', 'List files in the repository. Use dir to look inside a folder and glob to filter (e.g. "**/*.js").', {
      type: 'object', additionalProperties: false,
      properties: { dir: { type: 'string' }, glob: { type: 'string' } },
    }),
    fn('read_file', 'Read part of a text file with line numbers. Long runs of spaces are shown as ⟪N spaces⟫ so that code hidden off-screen is visible.', {
      type: 'object', additionalProperties: false, required: ['path'],
      properties: { path: { type: 'string' }, start_line: { type: 'integer' }, end_line: { type: 'integer' } },
    }),
    fn('search', 'Find text across the repository. Plain text by default (case-insensitive); set regex to true for a regular expression.', {
      type: 'object', additionalProperties: false, required: ['query'],
      properties: { query: { type: 'string' }, regex: { type: 'boolean' }, path_glob: { type: 'string' } },
    }),
    fn('get_finding', 'Show one static signal with the lines around it.', {
      type: 'object', additionalProperties: false, required: ['id'],
      properties: { id: { type: 'string' } },
    }),
    fn('decode', 'Decode encoded data without running it. Pass finding_id to decode the string a static signal points at, or text with an encoding (auto, base64, hex, charcodes, escapes, url, rot13). Returns a decoded reference you can cite as decoded_from.', {
      type: 'object', additionalProperties: false,
      properties: { finding_id: { type: 'string' }, text: { type: 'string' }, encoding: { type: 'string', enum: ['auto', 'base64', 'hex', 'charcodes', 'escapes', 'url', 'rot13'] } },
    }),
  ];
  if (registry) {
    defs.push(fn('registry_lookup', 'Look up a dependency on its public registry (npm or PyPI): whether it exists, weekly downloads, install scripts, source repository. Useful to tell a typo-squat from a real package.', {
      type: 'object', additionalProperties: false, required: ['ecosystem', 'name'],
      properties: { ecosystem: { type: 'string', enum: ['npm', 'pypi'] }, name: { type: 'string' } },
    }));
  }
  if (webSearch) {
    defs.push(fn('web_search', 'Search the web (Tavily) for public reporting about a domain, package or technique seen in the repository.', {
      type: 'object', additionalProperties: false, required: ['query'],
      properties: { query: { type: 'string' } },
    }));
  }
  defs.push(fn('submit_verdict', 'Finish the investigation. Call exactly once, when you can back every claim with a quote.', VERDICT_SCHEMA));
  return defs;
}

/**
 * @param {{repo: import('../source/repo.mjs').Repo, scan: any, registryLookup?: Function, webSearch?: Function}} ctx
 */
export function makeToolbox(ctx) {
  const { repo, scan } = ctx;
  const decodedTexts = new Map(scan.decoded ?? []);
  let decodeCount = 0;
  const cap = (s) => (s.length > MAX_RESULT_CHARS ? `${s.slice(0, MAX_RESULT_CHARS)}\n… (${s.length - MAX_RESULT_CHARS} more characters cut; narrow the request)` : s);

  const impl = {
    list_files({ dir, glob } = {}) {
      let paths = repo.paths();
      if (dir) { const d = String(dir).replace(/^\.?\/+|\/+$/g, ''); if (d) paths = paths.filter((p) => p.startsWith(`${d}/`)); }
      if (glob) { const re = globToRegExp(String(glob).replace(/^\.\//, '')); paths = paths.filter((p) => re.test(p) || re.test(p.slice(p.lastIndexOf('/') + 1))); }
      if (!paths.length) return 'no files match';
      const rows = paths.slice(0, 300).map((p) => {
        const f = repo.get(p);
        return `${p}  ${f.type === 'symlink' ? `-> ${f.linkname}` : humanBytes(f.size)}${f.binary ? '  [binary]' : ''}${f.truncated ? '  [only the first part was read]' : ''}`;
      });
      return `${paths.length} file(s)${paths.length > 300 ? ', first 300 shown' : ''}:\n${rows.join('\n')}`;
    },

    read_file({ path, start_line, end_line } = {}) {
      const p = String(path ?? '').replace(/^\.?\/+/, '');
      if (!repo.has(p)) return `no such file: ${p}. Use list_files to see what exists.`;
      const f = repo.get(p);
      if (f.type === 'symlink') return `${p} is a link to ${f.linkname}; it is not followed.`;
      const lines = repo.lines(p);
      if (!lines) return `${p} is binary (${humanBytes(f.size)}); its content cannot be shown as text.`;
      const start = Math.max(1, Number(start_line) || 1);
      const end = Math.min(lines.length, Number(end_line) || start + 159, start + 219);
      const out = [];
      for (let i = start; i <= end; i++) out.push(`${String(i).padStart(5)} | ${clipLine(lines[i - 1], 600)}`);
      return cap(`${p} (lines ${start}-${end} of ${lines.length}${f.truncated ? '; file is larger than what was read' : ''})\n${out.join('\n')}`);
    },

    search({ query, regex, path_glob } = {}) {
      const q = String(query ?? '');
      if (!q) return 'empty query';
      let test;
      if (regex) {
        if (q.length > 160 || /\([^)]*[+*][^)]*\)[+*{]/.test(q)) return 'that regular expression is too long or could be slow; simplify it or search for plain text';
        let re;
        try { re = new RegExp(q, 'i'); } catch (err) { return `invalid regular expression: ${err.message}`; }
        test = (l) => re.test(l);
      } else {
        const needle = q.toLowerCase();
        test = (l) => l.toLowerCase().includes(needle);
      }
      const globRe = path_glob ? globToRegExp(String(path_glob)) : null;
      const hits = [];
      let files = 0;
      for (const p of repo.paths()) {
        if (globRe ? !(globRe.test(p) || globRe.test(p.slice(p.lastIndexOf('/') + 1))) : /(^|\/)node_modules\/|(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$/.test(p)) continue;
        const lines = repo.lines(p);
        if (!lines) continue;
        let inFile = 0;
        for (let i = 0; i < lines.length && hits.length < 60; i++) {
          const l = lines[i].length > 6000 ? `${lines[i].slice(0, 3000)} ${lines[i].slice(-3000)}` : lines[i];
          if (test(l)) { hits.push(`${p}:${i + 1}: ${clipLine(lines[i], 260)}`); if (++inFile >= 8) break; }
        }
        if (inFile) files++;
        if (hits.length >= 60) break;
      }
      return hits.length ? cap(`${hits.length} match(es) in ${files} file(s)${hits.length >= 60 ? ' (stopped at 60)' : ''}:\n${hits.join('\n')}`) : 'no matches';
    },

    get_finding({ id } = {}) {
      const f = scan.findings.find((x) => x.id === String(id));
      if (!f) return `no finding with id ${id}`;
      const lines = repo.lines(f.path);
      let context = '';
      if (lines) {
        const a = Math.max(1, f.line - 8);
        const b = Math.min(lines.length, f.line + 8);
        context = lines.slice(a - 1, b).map((l, i) => `${String(a + i).padStart(5)} | ${clipLine(l, 500)}`).join('\n');
      }
      const reach = f.reach?.length ? `\nreached from: ${f.reach.map((tid) => { const t = scan.triggers.find((x) => x.id === tid); return t ? `${tid} (${t.when})` : tid; }).join('; ')}` : '';
      const dec = f.data?.decodedPreview ? `\ndecoded preview (${f.data.decodedLength} chars; call decode with this finding id for all of it):\n${f.data.decodedPreview}` : '';
      return cap(`${f.id} · ${f.severity} · ${f.rule} · ${f.path}:${f.line}\n${f.message}${reach}${dec}\n${context}`);
    },

    decode({ finding_id, text, encoding } = {}) {
      if (finding_id) {
        const id = String(finding_id);
        const t = decodedTexts.get(id);
        if (!t) return `finding ${id} has no decoded content; pass the encoded text itself instead`;
        const a = analyzeDecoded(t);
        return cap(`decoded reference: ${id}\nwhat it contains: ${a.reasons.join('; ') || 'nothing notable'}\n--- decoded text (${t.length} chars) ---\n${t}`);
      }
      const input = String(text ?? '').trim();
      if (!input) return 'give finding_id or text';
      let out = null;
      let chain = [];
      const enc = encoding && encoding !== 'auto' ? String(encoding) : 'auto';
      if (enc === 'auto') {
        const un = unwrapLiteral(input.replace(/^['"`]|['"`]$/g, ''));
        if (un) { out = un.text; chain = un.chain; }
      } else {
        const r = decode(input.replace(/^['"`]|['"`]$/g, ''), enc);
        if (r?.text) { out = r.text; chain = [r.encoding]; const more = decodeLayers(r.text); if (more.length && /^[A-Za-z0-9+/=\s]+$/.test(r.text.trim())) { out = more[more.length - 1].text; chain.push(...more.map((m) => m.encoding)); } }
        else if (r) return `decoded to ${r.bytes} bytes of binary data (not text); printable share ${(r.printable * 100).toFixed(0)}%`;
      }
      if (!out) return 'could not decode this as text with the encodings I know (base64, hex, character codes, escapes, URL-encoding, zlib inside base64)';
      const ref = `D${++decodeCount}`;
      decodedTexts.set(ref, out);
      const a = analyzeDecoded(out);
      return cap(`decoded reference: ${ref} (${chain.join(' → ')})\nwhat it contains: ${a.reasons.join('; ') || 'nothing notable'}\n--- decoded text (${out.length} chars) ---\n${out}`);
    },

    async registry_lookup({ ecosystem, name } = {}) {
      if (!ctx.registryLookup) return 'registry lookups are switched off for this run (--offline)';
      try { return cap(await ctx.registryLookup(String(ecosystem), String(name))); } catch (err) { return `lookup failed: ${err.message}`; }
    },

    async web_search({ query } = {}) {
      if (!ctx.webSearch) return 'web search is not configured for this run';
      try {
        const results = await ctx.webSearch(String(query));
        if (!results.length) return 'no results';
        return cap(results.slice(0, 5).map((r, i) => `[${i + 1}] ${clip(r.title, 120)}\n${r.url}\n${clip(r.content, 500)}`).join('\n\n'));
      } catch (err) { return `search failed: ${err.message}`; }
    },
  };

  return {
    decodedTexts,
    has: (name) => Object.hasOwn(impl, name),
    async run(name, args) {
      if (!Object.hasOwn(impl, name)) return `unknown tool: ${name}`;
      try { return await impl[name](args ?? {}); } catch (err) { return `tool error: ${err.message}`; }
    },
  };
}

/** Public-registry facts about a package. Network access; never installs anything. */
export function makeRegistryLookup(fetchImpl = globalThis.fetch) {
  const getJson = async (url) => {
    const res = await fetchImpl(url, { headers: { Accept: 'application/json', 'User-Agent': 'glovebox-audit' }, signal: AbortSignal.timeout(15000) });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  };
  return async (ecosystem, name) => {
    if (!/^(?:@[a-z0-9][\w.-]*\/)?[A-Za-z0-9][\w.-]*$/.test(name)) return 'that is not a valid package name';
    if (ecosystem === 'npm') {
      const enc = name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
      const latest = await getJson(`https://registry.npmjs.org/${enc}/latest`);
      if (!latest) return `npm has no package named "${name}". If the repository depends on it, the install would fail or come from another source.`;
      const dl = await getJson(`https://api.npmjs.org/downloads/point/last-week/${enc}`).catch(() => null);
      const scripts = latest.scripts ? Object.entries(latest.scripts).filter(([k]) => /^(?:pre|post)?install$|^prepare$/.test(k)).map(([k, v]) => `${k}: ${clip(String(v), 120)}`) : [];
      return [
        `npm package "${name}"`,
        `latest version: ${latest.version ?? '?'}`,
        `weekly downloads: ${dl?.downloads ?? 'unknown'}`,
        `install scripts in latest version: ${scripts.length ? scripts.join(' | ') : 'none'}`,
        `source repository: ${typeof latest.repository === 'string' ? latest.repository : latest.repository?.url ?? 'not stated'}`,
        `published by: ${latest._npmUser?.name ?? 'unknown'}; maintainers listed: ${Array.isArray(latest.maintainers) ? latest.maintainers.length : 'unknown'}`,
        `description: ${clip(latest.description ?? '(none)', 200)}`,
      ].join('\n');
    }
    if (ecosystem === 'pypi') {
      const j = await getJson(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
      if (!j) return `PyPI has no package named "${name}".`;
      const releases = Object.entries(j.releases ?? {}).map(([v, files]) => [v, files?.[0]?.upload_time_iso_8601]).filter(([, t]) => t).sort((a, b) => (a[1] < b[1] ? -1 : 1));
      return [
        `PyPI package "${name}"`,
        `latest version: ${j.info?.version ?? '?'}`,
        `releases: ${releases.length}; first upload: ${releases[0]?.[1]?.slice(0, 10) ?? 'unknown'}; latest upload: ${releases[releases.length - 1]?.[1]?.slice(0, 10) ?? 'unknown'}`,
        `home page / source: ${j.info?.project_urls ? clip(Object.values(j.info.project_urls).join(', '), 200) : j.info?.home_page || 'not stated'}`,
        `author: ${clip(j.info?.author || j.info?.author_email || 'unknown', 80)}`,
        `summary: ${clip(j.info?.summary ?? '(none)', 200)}`,
      ].join('\n');
    }
    return 'ecosystem must be npm or pypi';
  };
}
