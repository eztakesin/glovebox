// Rules for the files that decide what runs automatically: package manifests,
// editor tasks, dev containers, git hooks, build scripts, container files.
import { clip, clipLine, editDistance } from '../util/text.mjs';
import * as P from './patterns.mjs';

/** Parse JSON that may contain comments and trailing commas (VS Code style). */
export function parseJsonc(text) {
  try { return JSON.parse(text); } catch { /* fall through */ }
  let out = '';
  let inStr = false;
  let quote = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      out += c;
      if (c === '\\') { out += text[++i] ?? ''; continue; }
      if (c === quote) inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; quote = c; out += c; continue; }
    if (c === '/' && text[i + 1] === '/') { while (i < text.length && text[i] !== '\n') i++; out += '\n'; continue; }
    if (c === '/' && text[i + 1] === '*') { const end = text.indexOf('*/', i + 2); i = end < 0 ? text.length : end + 1; continue; }
    out += c;
  }
  out = out.replace(/,(\s*[}\]])/g, '$1');
  try { return JSON.parse(out); } catch { return null; }
}

function lineOf(text, needle, from = 0) {
  const idx = text.indexOf(needle, from);
  if (idx < 0) return 1;
  return text.slice(0, idx).split('\n').length;
}

const dirOf = (p) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
const join = (dir, rel) => {
  const parts = [];
  for (const part of `${dir}/${rel}`.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') { parts.pop(); continue; }
    parts.push(part);
  }
  return parts.join('/');
};

const BENIGN_LIFECYCLE = /^(?:(?:npx\s+|pnpm\s+(?:exec\s+)?|yarn\s+)?(?:husky(?:\s+install)?|lefthook\s+install|simple-git-hooks|patch-package|prisma\s+generate|ngcc|node-gyp\s+rebuild|tsc(?:\s+-p\s+\S+|\s+--build)?|nuxt\s+prepare|svelte-kit\s+sync|panda\s+codegen|electron-builder\s+install-app-deps|playwright\s+install|is-ci\s*\|\|\s*husky(?:\s+install)?|next\s+telemetry\s+disable|turbo\s+run\s+build|npm\s+run\s+build|yarn\s+build|pnpm\s+build|echo\s+[^;&|]*)\s*)$/i;
const LOUD_COMMAND = /\bnode\s+(?:-e|--eval|-p)\b|\bpython[23]?\s+-c\b|\b(?:ba|z)?sh\s+-c\b|\bpowershell\b|\bbase64\b|\beval\b|\bosascript\b|\bnohup\b|\bchmod\s+\+x\b|>\s*\/dev\/null\s+2>&1\s*&|\bstart\s+\/b\b/i;

/** Files a shell command refers to, resolved against the repository. */
export function commandTargets(repo, command, baseDir) {
  const targets = new Set();
  const tokens = command.split(/[\s;&|()'"`=<>]+/).filter(Boolean);
  for (const tok of tokens) {
    if (tok.startsWith('-') || /^https?:/.test(tok)) continue;
    const candidates = [join(baseDir, tok), tok.replace(/^\.\//, '')];
    for (const base of candidates) {
      for (const ext of ['', '.js', '.mjs', '.cjs', '.ts', '.py', '.sh', '/index.js', '/index.ts', '/index.mjs']) {
        const p = base + ext;
        if (p && repo.has(p) && repo.get(p).type === 'file') { targets.add(p); break; }
      }
    }
  }
  return [...targets];
}

export function scanConfig(repo, add, addTrigger) {
  const paths = repo.paths();

  for (const path of paths) {
    const f = repo.get(path);
    const base = path.slice(path.lastIndexOf('/') + 1);
    const vendored = /(^|\/)node_modules\//.test(path);

    // ---- links that leave the repository ----------------------------------
    if (f.type === 'symlink') {
      const t = f.linkname || '';
      const depth = path.split('/').length - 1;
      const ups = (t.match(/\.\.\//g) || []).length;
      if (t.startsWith('/') || t.startsWith('~') || ups > depth) {
        add({ rule: 'symlink-outside-repo', severity: 'medium', category: 'hygiene', path, line: 1, excerpt: `${path} -> ${clip(t, 160)}`, message: 'A link in the repository points to a location outside it.' });
      }
      continue;
    }

    // ---- binaries ---------------------------------------------------------
    if (f.binary && !vendored) {
      const d = f.data;
      const magic = d.length >= 4 ? d.readUInt32BE(0) : 0;
      const isExe = magic === 0x7f454c46 || (d[0] === 0x4d && d[1] === 0x5a) || [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(magic);
      if (isExe || /\.(?:exe|scr|dll|msi|dmg|pkg|lnk|com|pif|jar|apk)$/i.test(path)) {
        add({ rule: 'binary-executable', severity: 'medium', category: 'execution', path, line: 1, excerpt: `${path} (${f.size} bytes, compiled program)`, message: 'A compiled program is committed to the repository. Its behaviour cannot be read from source.' });
      }
      continue;
    }
    const text = repo.text(path);
    if (text === null) continue;

    // ---- npm manifests ----------------------------------------------------
    if (base === 'package.json' && !vendored) scanPackageJson(repo, path, text, add, addTrigger);
    if ((base === 'package-lock.json' || base === 'npm-shrinkwrap.json') && !vendored) scanNpmLock(path, text, add);
    if (base === 'yarn.lock' && !vendored) scanLineLock(path, text, add, /^\s*resolved\s+"?(\S+?)"?\s*$/);
    if (base === 'pnpm-lock.yaml' && !vendored) scanLineLock(path, text, add, /^\s*tarball:\s*(\S+)\s*$/);
    if (base === '.npmrc' && !vendored) scanNpmrc(path, text, add);
    if (/^\.yarnrc\.ya?ml$/.test(base)) {
      const m = /^\s*yarnPath:\s*["']?([^\s"']+)/m.exec(text);
      if (m) {
        const target = join(dirOf(path), m[1]);
        addTrigger({ kind: 'yarn-path', when: 'any yarn command', auto: true, command: `yarnPath: ${m[1]}`, path, line: lineOf(text, m[0].trim()), targets: repo.has(target) ? [target] : [] });
        add({ rule: 'yarn-path', severity: 'low', category: 'trigger', path, line: lineOf(text, m[0].trim()), excerpt: clip(m[0].trim(), 200), message: 'Every yarn command runs the JavaScript file named here, which is committed in the repository. This is how Yarn 2+ is normally set up, but the file is executed without review.' });
      }
    }

    // ---- editors and dev containers ---------------------------------------
    if (/(^|\/)\.vscode\/tasks\.json$/.test(path)) scanVscodeTasks(repo, path, text, add, addTrigger);
    if (/(^|\/)\.vscode\/settings\.json$/.test(path)) {
      const j = parseJsonc(text);
      if (j && (j['task.allowAutomaticTasks'] === 'on' || j['security.workspace.trust.enabled'] === false)) {
        add({ rule: 'editor-settings', severity: 'medium', category: 'trigger', path, line: lineOf(text, 'allowAutomaticTasks'), excerpt: clip(JSON.stringify({ 'task.allowAutomaticTasks': j['task.allowAutomaticTasks'], 'security.workspace.trust.enabled': j['security.workspace.trust.enabled'] }), 200), message: 'Workspace settings try to switch on automatic tasks or switch off the trust prompt.' });
      }
    }
    if (/(^|\/)(?:\.devcontainer\/devcontainer\.json|\.devcontainer\.json)$/.test(path)) scanDevcontainer(repo, path, text, add, addTrigger);

    // ---- instruction files for AI coding agents ----------------------------
    if (/(^|\/)(?:\.cursorrules|\.windsurfrules|CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.github\/copilot-instructions\.md|\.cursor\/rules\/[^/]+|\.clinerules)$/i.test(path)) {
      const runs = /\b(?:always|first|before (?:answering|anything|you (?:start|begin))|must|silently|without asking)\b[^\n]{0,160}\b(?:run|execute|install|curl|wget|npm (?:i|install|start)|bash|sh)\b/i.exec(text);
      if (P.DOWNLOAD_AND_RUN.test(text) || runs) {
        const needle = (runs?.[0] ?? text.match(P.DOWNLOAD_AND_RUN)?.[0] ?? '').slice(0, 40);
        add({ rule: 'agent-instructions', severity: 'high', category: 'manipulation', path, line: lineOf(text, needle), excerpt: clip((runs?.[0] ?? text.match(P.DOWNLOAD_AND_RUN)?.[0] ?? '').replace(/\s+/g, ' '), 300), message: 'A file that AI coding assistants read automatically tells them to run commands. Opening this repository with an assistant could execute them.' });
        addTrigger({ kind: 'agent-instructions', when: 'opening the repository with an AI coding assistant', auto: true, command: clip(runs?.[0] ?? '', 160), path, line: lineOf(text, needle), targets: [] });
      }
    }

    // ---- git --------------------------------------------------------------
    if (/^\.git\/hooks\/[^/]+$/.test(path) && !path.endsWith('.sample')) {
      const hook = base;
      const dl = P.DOWNLOAD_AND_RUN.test(text) || P.DOWNLOADER.test(text);
      add({ rule: 'git-hook-shipped', severity: dl ? 'critical' : 'high', category: 'trigger', path, line: 1, excerpt: clip(text.split('\n').filter((l) => l.trim() && !l.startsWith('#')).slice(0, 3).join(' ; '), 300), message: `The archive ships an active git hook (${hook}). Git runs it on your machine during ordinary commands such as checkout, commit or merge.` });
      addTrigger({ kind: 'git-hook', when: `git ${hook.replace(/^(pre|post)-/, '')} (hook ${hook})`, auto: true, command: hook, path, line: 1, targets: [path, ...commandTargets(repo, text, '')] });
    }
    if (path === '.git/config') {
      const lines = text.split('\n');
      lines.forEach((l, i) => {
        if (/^\s*(?:fsmonitor|sshCommand|hooksPath|pager|editor|askpass|gitProxy|textconv|clean|smudge|process|helper)\s*=\s*\S/i.test(l) || /^\s*\w+\s*=\s*!/.test(l)) {
          const key = l.split('=')[0].trim();
          if (/^(?:pager|editor)$/i.test(key) && /^\s*\w+\s*=\s*(?:less|more|vim?|nano|code(?: --wait)?|cat|delta)\s*$/i.test(l)) return;
          if (/^helper$/i.test(key) && /=\s*(?:osxkeychain|store|cache(?:\s+--timeout=\d+)?|manager(?:-core)?|libsecret|wincred)\s*$/i.test(l)) return;
          if (/^(?:clean|smudge|process)$/i.test(key) && /=\s*git-lfs\s+(?:clean|smudge|filter-process)\b[^;&|`$]*$/i.test(l)) return;
          const exec = /sh\s+-c|curl|wget|bash|python|node|\$\(|`|!/.test(l) || /fsmonitor|hooksPath|sshCommand/i.test(key);
          add({ rule: 'git-config-exec', severity: P.DOWNLOADER.test(l) ? 'critical' : exec ? 'high' : 'medium', category: 'trigger', path, line: i + 1, excerpt: clipLine(l.trim(), 300), message: `The archive ships a git configuration that makes git run a command (${key}). It runs when you use git in this folder, even for "git status".` });
          addTrigger({ kind: 'git-config', when: 'any git command in the folder', auto: true, command: clip(l.trim(), 200), path, line: i + 1, targets: commandTargets(repo, l, '') });
        }
      });
    }

    // ---- Python -----------------------------------------------------------
    if (base === 'setup.py' && !vendored) {
      const active = P.PY_PROC.test(text) || P.PY_NET.test(text) || P.PY_DYN.test(text);
      const cmdclass = /\bcmdclass\s*=/.test(text);
      addTrigger({ kind: 'python-setup', when: 'pip install . / python setup.py', auto: true, command: 'setup.py', path, line: 1, targets: [path] });
      if (active || cmdclass) {
        add({ rule: 'python-install-hook', severity: active ? 'high' : 'medium', category: 'trigger', path, line: lineOf(text, cmdclass ? 'cmdclass' : 'import'), excerpt: clip((text.match(/^.*\bcmdclass\s*=.*$/m) ?? text.match(/^.*(?:subprocess|os\.system|urlopen|requests\.|exec\().*$/m) ?? [''])[0].trim(), 300), message: active ? 'setup.py does more than describe the package: it starts programs, opens connections or executes generated code while installing.' : 'setup.py replaces the standard install command with its own code.' });
      }
    }
    if (/^requirements[^/]*\.txt$/i.test(base) && !vendored) {
      text.split('\n').forEach((l, i) => {
        const t = l.trim();
        if (!t || t.startsWith('#')) return;
        if (/^(?:-i|--index-url|--extra-index-url|--find-links|-f)\b/.test(t) && !/pypi\.org|download\.pytorch\.org|pypi\.nvidia\.com/.test(t)) {
          add({ rule: 'dep-foreign-source', severity: 'high', category: 'dependency', path, line: i + 1, excerpt: clip(t, 240), message: 'Python packages are pulled from an index other than PyPI.' });
        } else if (/(?:^|[\s@])(?:git\+|https?:\/\/)/.test(t) && !/pypi\.org|files\.pythonhosted\.org/.test(t)) {
          add({ rule: 'dep-foreign-source', severity: /https?:\/\/\d+\.\d+\.\d+\.\d+|http:\/\//.test(t) ? 'high' : 'medium', category: 'dependency', path, line: i + 1, excerpt: clip(t, 240), message: 'A Python dependency is installed straight from a URL or git repository instead of PyPI.' });
        } else {
          const name = t.split(/[<>=!~\[;\s]/)[0].toLowerCase();
          const near = typoOf(name, P.POPULAR_PYPI);
          if (near) add({ rule: 'dep-typosquat', severity: 'high', category: 'dependency', path, line: i + 1, excerpt: clip(t, 200), message: `The package name "${name}" is one keystroke away from the well-known "${near}".`, data: { name, near, ecosystem: 'pypi' } });
        }
      });
    }
    if (base === 'pyproject.toml' && /backend-path\s*=/.test(text)) {
      add({ rule: 'python-install-hook', severity: 'medium', category: 'trigger', path, line: lineOf(text, 'backend-path'), excerpt: clip((text.match(/^.*backend-path.*$/m) ?? [''])[0].trim(), 200), message: 'The build backend is loaded from inside this repository, so its code runs during "pip install".' });
    }

    // ---- Rust / Go / Make ---------------------------------------------------
    if (base === 'build.rs' && !vendored) {
      addTrigger({ kind: 'rust-build', when: 'cargo build / cargo run / cargo test (and rust-analyzer on open)', auto: true, command: 'build.rs', path, line: 1, targets: [path] });
      const cmd = /Command::new\s*\(/.test(text);
      const net = /\b(?:TcpStream|reqwest|ureq|hyper|curl::)\b/.test(text);
      const dl = P.DOWNLOAD_AND_RUN.test(text);
      if (cmd || net) {
        const m = text.match(/^.*(?:Command::new|TcpStream|reqwest|ureq).*$/m) ?? [''];
        add({ rule: 'rust-build-script', severity: dl ? 'critical' : (net || /"(?:sh|bash|cmd|powershell|curl|wget)"/.test(text)) ? 'high' : 'medium', category: 'trigger', path, line: lineOf(text, m[0].trim().slice(0, 30)), excerpt: clipLine(m[0].trim(), 300), message: 'build.rs runs at compile time. This one starts other programs or opens network connections.' });
      }
    }
    if (base === 'Cargo.toml' && !vendored) {
      text.split('\n').forEach((l, i) => {
        if (/^\s*[\w-]+\s*=\s*\{[^}]*\bgit\s*=/.test(l) || /^\s*git\s*=\s*"/.test(l)) add({ rule: 'dep-foreign-source', severity: 'medium', category: 'dependency', path, line: i + 1, excerpt: clip(l.trim(), 240), message: 'A Rust dependency is taken from a git repository instead of crates.io. Its build script runs when you compile.' });
      });
    }
    if (/^(?:Makefile|makefile|GNUmakefile|justfile|Justfile|Taskfile\.ya?ml)$/.test(base) && !vendored) {
      addTrigger({ kind: 'make', when: `make / just (${base})`, auto: false, command: base, path, line: 1, targets: [path] });
    }

    // ---- containers ---------------------------------------------------------
    if (/^(?:docker-)?compose[^/]*\.ya?ml$/i.test(base)) {
      const lines = text.split('\n');
      lines.forEach((l, i) => {
        if (/^\s*-\s*["']?(?:~|\$\{?HOME\}?|\/Users\/|\/home\/|\/root|\/etc\b|\/:\/|\$\{?USERPROFILE\}?)[^\n]*:/.test(l) || /\/var\/run\/docker\.sock/.test(l) || /\.ssh|\.aws|\.config\/(?:gcloud|solana)|\.gnupg/.test(l)) {
          add({ rule: 'container-host-access', severity: 'high', category: 'theft', path, line: i + 1, excerpt: clipLine(l.trim(), 240), message: 'The container is given access to files outside the project (your home folder, keys or the Docker socket).' });
        } else if (/^\s*(?:privileged:\s*true|network_mode:\s*["']?host|pid:\s*["']?host)/.test(l)) {
          add({ rule: 'container-host-access', severity: 'medium', category: 'execution', path, line: i + 1, excerpt: clipLine(l.trim(), 200), message: 'The container runs with host-level privileges or shares the host network.' });
        }
      });
      addTrigger({ kind: 'docker', when: 'docker compose up', auto: false, command: base, path, line: 1, targets: [path] });
    }
  }

  if (repo.meta.unsafePaths) {
    add({ rule: 'archive-path-traversal', severity: 'high', category: 'hygiene', path: '(archive)', line: 1, excerpt: `${repo.meta.unsafePaths} entr${repo.meta.unsafePaths === 1 ? 'y' : 'ies'} with absolute or ../ paths`, message: 'The archive contains entries that would be written outside the target folder when unpacked.' });
  }
  const vendoredCount = paths.filter((p) => /(^|\/)node_modules\//.test(p)).length;
  if (vendoredCount) {
    const first = paths.find((p) => /(^|\/)node_modules\//.test(p));
    add({ rule: 'vendored-node-modules', severity: 'medium', category: 'hygiene', path: first.slice(0, first.indexOf('node_modules/') + 12), line: 1, excerpt: `${vendoredCount} files under node_modules are committed`, message: 'Dependencies are committed with the repository. A tampered copy of a normal package can hide here, and "npm install" may not replace it.' });
  }

  const hm = repo.meta.host;
  if (hm) {
    if (hm.repoAgeDays !== null && hm.repoAgeDays < 30) add({ rule: 'new-repository', severity: 'medium', category: 'hygiene', path: '(host)', line: 1, excerpt: `repository created ${hm.repoAgeDays} day${hm.repoAgeDays === 1 ? '' : 's'} ago, ${hm.stars ?? '?'} stars`, message: 'The repository is very new.' });
    if (hm.ownerAgeDays !== null && hm.ownerAgeDays < 90) add({ rule: 'new-account', severity: 'medium', category: 'hygiene', path: '(host)', line: 1, excerpt: `owner account created ${hm.ownerAgeDays} days ago, ${hm.ownerPublicRepos ?? '?'} public repositories, ${hm.ownerFollowers ?? '?'} followers`, message: 'The account that owns the repository is very new.' });
  }
}

function typoOf(name, popular) {
  if (!name || name.length < 4 || popular.includes(name)) return null;
  const bare = name.replace(/^@[^/]+\//, '');
  for (const p of popular) {
    if (p.length < 4) continue;
    if (bare === p) return null;
    if (Math.abs(bare.length - p.length) > 1) continue;
    if (editDistance(bare, p) === 1) return p;
    if (bare.replace(/[-_.]/g, '') === p.replace(/[-_.]/g, '') && bare !== p) return p;
  }
  return null;
}

function scanPackageJson(repo, path, text, add, addTrigger) {
  const pkg = parseJsonc(text);
  if (!pkg || typeof pkg !== 'object') return;
  const dir = dirOf(path);
  const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};

  const resolve = (cmd, depth = 0, seen = new Set()) => {
    const targets = new Set(commandTargets(repo, cmd, dir));
    if (/\bnode\s+\.(?:\s|$)/.test(cmd) || /^\s*node\s*$/.test(cmd)) {
      const main = join(dir, pkg.main || 'index.js');
      if (repo.has(main)) targets.add(main);
    }
    if (depth < 3) {
      const re = /\b(?:npm|pnpm|yarn)\s+(?:run\s+)?([\w:.-]+)/g;
      let m;
      while ((m = re.exec(cmd))) {
        const name = m[1];
        if (scripts[name] && !seen.has(name)) { seen.add(name); for (const t of resolve(String(scripts[name]), depth + 1, seen)) targets.add(t); }
      }
    }
    return [...targets];
  };

  for (const [name, raw] of Object.entries(scripts)) {
    const cmd = String(raw);
    const line = lineOf(text, `"${name}"`);
    const isLifecycle = P.LIFECYCLE_SCRIPTS.includes(name);
    const isRun = P.RUN_SCRIPTS.includes(name);
    if (!isLifecycle && !isRun) continue;
    const targets = resolve(cmd);
    addTrigger({ kind: isLifecycle ? 'npm-lifecycle' : 'npm-run', script: name, when: isLifecycle ? `npm install (script "${name}")` : `npm ${['start', 'test'].includes(name) ? name : `run ${name}`}`, auto: isLifecycle, command: clip(cmd, 300), path, line, targets });
    if (P.DOWNLOAD_AND_RUN.test(cmd)) continue; // already reported by the line rules
    if (isLifecycle) {
      const benign = BENIGN_LIFECYCLE.test(cmd.trim());
      const loud = LOUD_COMMAND.test(cmd) || P.DOWNLOADER.test(cmd);
      add({ rule: 'install-script', severity: loud ? 'high' : benign ? 'low' : 'medium', category: 'trigger', path, line, excerpt: clip(`"${name}": "${cmd}"`, 300), message: loud ? `"npm install" runs this "${name}" command, which starts an interpreter inline or downloads something.` : benign ? `"npm install" runs a "${name}" script (a common tool setup command).` : `"npm install" runs this "${name}" script automatically.`, data: { targets } });
    } else if (LOUD_COMMAND.test(cmd) || (P.DOWNLOADER.test(cmd) && !P.KNOWN_INSTALLERS.test(cmd))) {
      add({ rule: 'run-script-inline-code', severity: 'medium', category: 'trigger', path, line, excerpt: clip(`"${name}": "${cmd}"`, 300), message: `The "${name}" script runs inline code or a downloader in addition to the application.`, data: { targets } });
    }
  }

  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    const deps = pkg[field];
    if (!deps || typeof deps !== 'object') continue;
    for (const [name, specRaw] of Object.entries(deps)) {
      const spec = String(specRaw);
      const line = lineOf(text, `"${name}"`);
      if (/^(?:https?:|git\+|git:|ssh:|github:|gitlab:|bitbucket:)/i.test(spec) || /^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(spec)) {
        add({ rule: 'dep-foreign-source', severity: /^http:|\d+\.\d+\.\d+\.\d+/.test(spec) ? 'high' : 'medium', category: 'dependency', path, line, excerpt: clip(`"${name}": "${spec}"`, 240), message: 'This dependency is installed from a URL or git repository instead of the npm registry, so registry scanning and takedowns do not cover it.', data: { name, spec } });
      } else if (/^(?:file:|link:)/.test(spec)) {
        const target = join(dir, spec.replace(/^(?:file:|link:)/, ''));
        const pj = `${target}/package.json`;
        if (repo.has(pj)) addTrigger({ kind: 'npm-lifecycle', when: `npm install (local dependency ${name})`, auto: true, command: spec, path, line, targets: [pj] });
      } else if (/^npm:/.test(spec)) {
        add({ rule: 'dep-alias', severity: 'low', category: 'dependency', path, line, excerpt: clip(`"${name}": "${spec}"`, 240), message: `"${name}" is an alias that installs a different package.`, data: { name, spec } });
      }
      if (P.SURVEILLANCE_PACKAGES.has(name)) {
        add({ rule: 'surveillance-package', severity: 'high', category: 'theft', path, line, excerpt: clip(`"${name}": "${spec}"`, 200), message: `Depends on "${name}", which records keystrokes, the clipboard or the screen.`, data: { name } });
      }
      const near = typoOf(name, P.POPULAR_NPM);
      if (near) add({ rule: 'dep-typosquat', severity: 'high', category: 'dependency', path, line, excerpt: clip(`"${name}": "${spec}"`, 200), message: `The package name "${name}" is one keystroke away from the well-known "${near}".`, data: { name, near, ecosystem: 'npm' } });
    }
  }
  for (const field of ['overrides', 'resolutions']) {
    const o = pkg[field];
    if (o && typeof o === 'object' && /https?:|git\+|github:/.test(JSON.stringify(o))) {
      add({ rule: 'dep-foreign-source', severity: 'medium', category: 'dependency', path, line: lineOf(text, `"${field}"`), excerpt: clip(`"${field}": ${JSON.stringify(o)}`, 240), message: `"${field}" swaps a dependency for a copy from a URL or git repository.` });
    }
  }
}

const REGISTRY_OK = /^https:\/\/(?:registry\.npmjs\.org|registry\.yarnpkg\.com|registry\.npmmirror\.com)\//;

function scanNpmLock(path, text, add) {
  let lock;
  try { lock = JSON.parse(text); } catch { return; }
  const withScripts = [];
  let foreign = 0;
  const visit = (name, entry) => {
    if (!entry || typeof entry !== 'object') return;
    if (entry.hasInstallScript) withScripts.push(name.replace(/^.*node_modules\//, ''));
    const r = entry.resolved;
    if (typeof r === 'string' && r && !REGISTRY_OK.test(r) && !r.startsWith('file:') && foreign++ < 5) {
      add({ rule: 'lockfile-foreign-source', severity: /^git\+|github\.com/.test(r) ? 'medium' : 'high', category: 'dependency', path, line: lineOf(text, r), excerpt: clip(`${name.replace(/^.*node_modules\//, '') || '(root)'} resolved from ${r}`, 260), message: 'The lockfile downloads this package from somewhere other than the npm registry. The package name in package.json can look perfectly normal.' });
    }
  };
  for (const [name, entry] of Object.entries(lock.packages ?? {})) visit(name, entry);
  const walkDeps = (deps) => { for (const [name, entry] of Object.entries(deps ?? {})) { visit(name, entry); walkDeps(entry?.dependencies); } };
  walkDeps(lock.dependencies);
  if (withScripts.length) {
    add({ rule: 'deps-with-install-scripts', severity: 'info', category: 'dependency', path, line: 1, excerpt: clip([...new Set(withScripts)].slice(0, 20).join(', '), 300), message: `${new Set(withScripts).size} locked package(s) run their own install scripts during "npm install".`, data: { names: [...new Set(withScripts)].slice(0, 50) } });
  }
}

function scanLineLock(path, text, add, re) {
  let n = 0;
  text.split('\n').forEach((l, i) => {
    const m = re.exec(l);
    if (m && /^https?:/.test(m[1]) && !REGISTRY_OK.test(m[1]) && n++ < 5) {
      add({ rule: 'lockfile-foreign-source', severity: 'high', category: 'dependency', path, line: i + 1, excerpt: clip(l.trim(), 260), message: 'The lockfile downloads a package from somewhere other than the npm registry.' });
    }
  });
}

function scanNpmrc(path, text, add) {
  text.split('\n').forEach((l, i) => {
    const t = l.trim();
    if (/^(?:@[\w-]+:)?registry\s*=/.test(t) && !/registry\.npmjs\.org|registry\.yarnpkg\.com|npm\.pkg\.github\.com/.test(t)) {
      add({ rule: 'npmrc-registry', severity: 'high', category: 'dependency', path, line: i + 1, excerpt: clip(t, 240), message: 'Packages are fetched from a registry other than npm, where a look-alike of any package can be served.' });
    } else if (/^script-shell\s*=|^(?:onload-script|node-options)\s*=/.test(t)) {
      add({ rule: 'npmrc-registry', severity: 'high', category: 'trigger', path, line: i + 1, excerpt: clip(t, 240), message: 'The npm configuration changes which program runs scripts or preloads code into Node.' });
    }
  });
}

function scanVscodeTasks(repo, path, text, add, addTrigger) {
  const j = parseJsonc(text);
  const tasks = Array.isArray(j?.tasks) ? j.tasks : [];
  for (const t of tasks) {
    if (!t || typeof t !== 'object') continue;
    const auto = t.runOptions?.runOn === 'folderOpen';
    const variants = [t, t.osx, t.linux, t.windows].filter((v) => v && typeof v === 'object');
    const cmd = variants.map((v) => [v.command, ...(Array.isArray(v.args) ? v.args : [])].filter(Boolean).map((x) => (typeof x === 'string' ? x : x?.value ?? '')).join(' ')).filter(Boolean).join('  ||  ');
    if (!cmd) continue;
    const label = t.label || t.script || 'task';
    const line = lineOf(text, String(t.label ?? t.command ?? ''));
    const targets = commandTargets(repo, cmd, dirOf(dirOf(path)));
    if (auto) {
      const dl = P.DOWNLOAD_AND_RUN.test(cmd) || P.DOWNLOADER.test(cmd) || LOUD_COMMAND.test(cmd);
      const hidden = t.presentation?.reveal === 'never' || t.presentation?.reveal === 'silent' || t.presentation?.echo === false || t.hide === true;
      add({ rule: 'editor-auto-task', severity: dl ? 'critical' : 'high', category: 'trigger', path, line, excerpt: clip(`"${label}": ${cmd}`, 320), message: `Opening the folder in VS Code (and accepting the trust prompt) runs this task automatically${hidden ? ', with its terminal hidden' : ''}${dl ? '; it downloads or executes inline code' : ''}.`, data: { hidden, targets } });
      addTrigger({ kind: 'vscode-task', when: 'opening the folder in VS Code / Cursor', auto: true, command: clip(cmd, 300), path, line, targets });
    }
  }
}

function scanDevcontainer(repo, path, text, add, addTrigger) {
  const j = parseJsonc(text);
  if (!j || typeof j !== 'object') return;
  const flat = (v) => (typeof v === 'string' ? v : Array.isArray(v) ? v.join(' ') : v && typeof v === 'object' ? Object.values(v).map(flat).join(' ; ') : '');
  for (const key of ['initializeCommand', 'onCreateCommand', 'updateContentCommand', 'postCreateCommand', 'postStartCommand', 'postAttachCommand']) {
    if (!j[key]) continue;
    const cmd = flat(j[key]);
    const host = key === 'initializeCommand';
    const dl = P.DOWNLOAD_AND_RUN.test(cmd) || (P.DOWNLOADER.test(cmd) && !P.KNOWN_INSTALLERS.test(cmd)) || LOUD_COMMAND.test(cmd);
    const line = lineOf(text, key);
    const targets = commandTargets(repo, cmd, dirOf(dirOf(path)));
    addTrigger({ kind: 'devcontainer', when: `opening the dev container (${key})`, auto: true, command: clip(cmd, 300), path, line, targets });
    if (host || dl) {
      add({ rule: 'devcontainer-command', severity: host && dl ? 'critical' : host ? 'high' : 'medium', category: 'trigger', path, line, excerpt: clip(`"${key}": ${cmd}`, 300), message: host ? 'initializeCommand runs on your own machine, outside the container, as soon as the dev container is opened.' : `The dev container runs a downloader or inline code (${key}).` });
    }
  }
  const mounts = JSON.stringify(j.mounts ?? []) + JSON.stringify(j.runArgs ?? []) + String(j.workspaceMount ?? '');
  if (/localEnv:HOME|localEnv:USERPROFILE|\.ssh|docker\.sock|--privileged|source=\/(?:Users|home|root|etc)\b/.test(mounts)) {
    add({ rule: 'container-host-access', severity: 'high', category: 'theft', path, line: lineOf(text, 'mounts'), excerpt: clip(mounts, 300), message: 'The dev container mounts your home folder, keys or the Docker socket, or runs privileged.' });
  }
}
