// Rules that read source code, scripts and documents line by line.
import zlib from 'node:zlib';
import { clipLine, clip, printableRatio } from '../util/text.mjs';
import { decodeLayers, decodeBase64, decodeCharCodes, decodeEscapes } from './decode.mjs';
import * as P from './patterns.mjs';

const MAX_LINE_SCAN = 20000;

function lang(path) {
  if (P.JS_EXT.test(path)) return 'js';
  if (P.PY_EXT.test(path)) return 'py';
  if (P.SHELL_EXT.test(path)) return 'shell';
  if (P.DOC_EXT.test(path)) return 'doc';
  if (/\.rs$/i.test(path)) return 'rust';
  if (/\.go$/i.test(path)) return 'go';
  if (P.CODE_EXT.test(path)) return 'code';
  return 'other';
}

/** What a decoded string contains, in terms the rules care about. */
export function analyzeDecoded(text) {
  const reasons = [];
  if (P.DOWNLOAD_AND_RUN.test(text)) reasons.push('downloads and runs a remote script');
  if (P.JS_DYN.test(text) || P.PY_DYN.test(text)) reasons.push('executes code built at run time');
  if (P.JS_PROC.test(text) || P.PY_PROC.test(text)) reasons.push('starts other programs');
  if (P.JS_NET.test(text) || P.PY_NET.test(text)) reasons.push('opens network connections');
  const urls = text.match(P.URL_RE) || [];
  if (urls.length) reasons.push(`contains URL ${clip(urls[0], 80)}`);
  for (const [cat, re] of P.SENSITIVE) if (re.test(text)) reasons.push(`references ${cat} locations`);
  const codeLike = /\b(?:require|import|function|const|let|var|def|class|return|process\.|module\.)\b/.test(text) && /[;(){}=]/.test(text);
  if (codeLike && !reasons.length) reasons.push('is program code');
  let severity = null;
  if (reasons.some((r) => /downloads and runs|executes code|starts other programs/.test(r))) severity = 'critical';
  else if (reasons.some((r) => /network|URL|locations/.test(r))) severity = 'high';
  else if (codeLike) severity = 'high';
  return { severity, reasons, urls };
}

/** Decode a literal through nested layers, including zlib/gzip inside base64. */
export function unwrapLiteral(literal) {
  const layers = decodeLayers(literal);
  if (layers.length) return { text: layers[layers.length - 1].text, chain: layers.map((l) => l.encoding) };
  const buf = decodeBase64(literal);
  if (buf && buf.length > 8) {
    for (const [name, fn] of [['zlib', zlib.inflateSync], ['gzip', zlib.gunzipSync], ['deflate', zlib.inflateRawSync]]) {
      try {
        const out = fn(buf, { maxOutputLength: 2_000_000 }).toString('utf8');
        if (printableRatio(out) >= 0.85) return { text: out, chain: ['base64', name] };
      } catch { /* not this format */ }
    }
  }
  return null;
}

const REMOTE_ARG = /\b(?:res(?:ponse|p|ult)?|r|err(?:or)?|e|ex|body|data|payload|text|json|reply|ret)\s*(?:\??\.\s*(?:data|body|text|response|cookie|token|message|content|result|payload|model|[A-Za-z_]\w{0,20})|\[\s*['"`]\w+['"`]\s*\])+/;
const DECODE_OP = /\b(?:atob|Buffer\.from|fromCharCode|decodeURIComponent|unescape|b64decode|base64|\.decode\(|fromhex|reverse\(\)|\.join\(\s*['"`]['"`]\s*\)|zlib|inflate|decompress)\b/;

/**
 * @param {import('../source/repo.mjs').Repo} repo
 * @param {string} path
 * @param {(f: object) => void} add
 * @param {{forceLang?: string, bundled?: boolean}} [o]
 */
export function scanTextFile(repo, path, add, o = {}) {
  const lines = repo.lines(path);
  if (!lines) return;
  const language = o.forceLang ?? lang(path);
  const bundled = o.bundled ?? P.BUNDLED_PATH.test(path);
  const isCode = ['js', 'py', 'shell', 'rust', 'go', 'code'].includes(language);
  const isDoc = language === 'doc';
  const NET = language === 'py' ? P.PY_NET : P.JS_NET;
  const DYN = language === 'py' ? P.PY_DYN : P.JS_DYN;
  const PROC = language === 'py' ? P.PY_PROC : P.JS_PROC;

  const netLines = [];
  const dynLines = [];
  const procLines = [];
  const sensitiveCats = new Map();
  const vmNames = new Set();
  let obfIdents = 0;
  let obfLine = 0;
  let hexEscapes = 0;
  let hexLine = 0;
  let usesChildProcess = false;

  const perRule = new Map();
  const emit = (f) => {
    const key = f.rule;
    const n = (perRule.get(key) || 0) + 1;
    perRule.set(key, n);
    if (n > 6) return; // keep the report readable; the count is still available to the agent via search
    add({ path, ...f });
  };

  for (let i = 0; i < lines.length; i++) {
    const full = lines[i];
    if (!full) continue;
    const line = full.length > MAX_LINE_SCAN ? `${full.slice(0, MAX_LINE_SCAN / 2)} ${full.slice(-MAX_LINE_SCAN / 2)}` : full;
    const ln = i + 1;

    // Code pushed far to the right so that it is off-screen.
    if (isCode || language === 'other') {
      const off = /\S[ \t]{120,}(\S[^\n]*)$/.exec(full.length > MAX_LINE_SCAN ? line : full);
      if (off) {
        const tail = off[1];
        const live = P.JS_DYN.test(tail) || P.JS_PROC.test(tail) || P.JS_NET.test(tail) || /\brequire\s*\(|\bimport\s*\(|atob|Buffer\.from|fromCharCode|__import__|exec\(/.test(tail);
        emit({ rule: 'offscreen-code', severity: live ? 'critical' : 'high', category: 'obfuscation', line: ln, excerpt: clipLine(full, 320), message: `Code continues after a gap of ${off[0].length - tail.length - 1} blank columns, which hides it in an editor${live ? '; the hidden part loads or executes code' : ''}.` });
      }
    }

    if (P.DOWNLOAD_AND_RUN.test(line)) {
      if (isDoc) {
        const known = P.KNOWN_INSTALLERS.test(line);
        const risky = P.IP_URL.test(line) || /\s-k\b|--insecure|-(?:e|enc|encodedcommand)\s/i.test(line) || hostMatches(line, P.SHORTENER_HOSTS) || hostMatches(line, P.DATA_DROP_HOSTS) || hostMatches(line, P.EPHEMERAL_HOSTS);
        emit({ rule: 'paste-and-run-instruction', severity: known ? 'low' : risky ? 'high' : 'medium', category: 'manipulation', line: ln, excerpt: clipLine(full, 300), message: known ? 'The document asks the reader to pipe a well-known installer into a shell.' : 'The document asks the reader to paste a command that downloads a script and runs it.' });
      } else {
        const known = P.KNOWN_INSTALLERS.test(line);
        emit({ rule: 'download-and-run', severity: known ? 'medium' : 'critical', category: 'execution', line: ln, excerpt: clipLine(full, 300), message: known ? 'Downloads a well-known installer and runs it.' : 'Downloads a remote script and runs it in one step.' });
      }
    }

    if (isCode) {
      if (NET.test(line)) netLines.push(i);
      if (DYN.test(line)) dynLines.push(i);
      if (/child_process/.test(line)) usesChildProcess = true;
      if (PROC.test(line)) procLines.push(i);
      for (const [cat, re] of P.SENSITIVE) {
        if (re.test(line) && !sensitiveCats.has(cat)) sensitiveCats.set(cat, i);
      }
      const vm = line.match(P.VM_CHECKS);
      if (vm) for (const v of vm) vmNames.add(v.toLowerCase());
      const ob = line.match(/\b_0x[a-f0-9]{4,8}\b/gi);
      if (ob) { obfIdents += ob.length; if (!obfLine) obfLine = ln; }
      const hx = line.match(/\\x[0-9a-fA-F]{2}/g);
      if (hx && hx.length >= 12) { hexEscapes += hx.length; if (!hexLine) hexLine = ln; }

      if (language === 'js' && /JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:entries|keys|values)\(\s*process\.env\s*\)|\.\.\.process\.env\b/.test(line)) {
        emit({ rule: 'env-dump', severity: 'medium', category: 'theft', line: ln, excerpt: clipLine(full, 240), message: 'Collects every environment variable at once (these usually hold API keys and tokens).', data: { needsNet: true } });
      }
      if (language === 'py' && /(?:json\.dumps|dict|str)\(\s*os\.environ\b/.test(line)) {
        emit({ rule: 'env-dump', severity: 'medium', category: 'theft', line: ln, excerpt: clipLine(full, 240), message: 'Collects every environment variable at once (these usually hold API keys and tokens).', data: { needsNet: true } });
      }
      if (/\bdetached\s*:\s*true\b/.test(line) || /\bwindowsHide\s*:\s*true\b/.test(line) || /\bstart_new_session\s*=\s*True\b|\bCREATE_NO_WINDOW\b|\bDETACHED_PROCESS\b/.test(line)) {
        const near = lines.slice(Math.max(0, i - 6), i + 7).join('\n');
        if (PROC.test(near) || /spawn|exec|Popen/.test(near)) {
          emit({ rule: 'background-process', severity: 'high', category: 'execution', line: ln, excerpt: clipLine(full, 240), message: 'Starts a process that is detached or hidden, so it keeps running after the command you typed has finished.' });
        }
      }
      if (!bundled && full.length > 4000 && (full.match(/\(/g) || []).length > 120 && !/data:(?:image|font|application)\//.test(full.slice(0, 200))) {
        emit({ rule: 'minified-source', severity: 'medium', category: 'obfuscation', line: ln, excerpt: clipLine(full, 240), message: `A ${full.length}-character line of dense code sits in a source file that is not a build output.` });
      }
    }

    // URLs and where they point.
    if (!bundled) {
      const urls = line.match(P.URL_RE);
      if (urls) {
        for (const u of urls.slice(0, 4)) {
          const ip = P.IP_URL.exec(u);
          let host = '';
          try { host = new URL(u).hostname; } catch { /* ignore */ }
          if (ip && !P.isPrivateIp(ip[1])) {
            emit({ rule: 'raw-ip-endpoint', severity: isDoc ? 'low' : 'medium', category: 'network', line: ln, excerpt: clipLine(full, 240), message: `Talks to a bare IP address (${ip[1]}${ip[2] ? `:${ip[2]}` : ''}) instead of a named service.`, data: { url: clip(u, 160) } });
          } else if (host && (P.SHORTENER_HOSTS.test(host) || P.DATA_DROP_HOSTS.test(host)) && isCode) {
            emit({ rule: 'payload-host', severity: 'medium', category: 'network', line: ln, excerpt: clipLine(full, 240), message: `Code refers to ${host}, a link shortener or paste/drop service often used to host a second stage.`, data: { url: clip(u, 160) } });
          } else if (host && P.EPHEMERAL_HOSTS.test(host) && isCode && /api|token|auth|verify|check|key|ip|data|json|\.js\b/i.test(u)) {
            emit({ rule: 'payload-host', severity: 'low', category: 'network', line: ln, excerpt: clipLine(full, 240), message: `Code calls an endpoint on ${host}, a free hosting platform anyone can deploy to.`, data: { url: clip(u, 160) } });
          }
        }
      }
    }

    // Text written for an AI reviewer, and invisible characters.
    if (P.AI_INJECTION.test(line)) {
      emit({ rule: 'ai-reviewer-injection', severity: 'high', category: 'manipulation', line: ln, excerpt: clipLine(full, 300), message: 'Contains text addressed to an AI assistant or automated reviewer, telling it how to judge this repository.' });
    }
    if (P.BIDI_CONTROL.test(full) || P.TAG_CHARS.test(full)) {
      emit({ rule: 'hidden-unicode', severity: 'high', category: 'obfuscation', line: ln, excerpt: clipLine(full, 200), message: P.TAG_CHARS.test(full) ? 'Contains invisible Unicode tag characters, which can carry text that people cannot see but an AI model reads.' : 'Contains bidirectional control characters, which can make code display differently from how it runs.' });
    } else if (isCode && P.ZERO_WIDTH.test(full)) {
      emit({ rule: 'hidden-unicode', severity: 'medium', category: 'obfuscation', line: ln, excerpt: clipLine(full, 200), message: 'Contains zero-width characters inside code.' });
    }

    if (isDoc) {
      const m = /\b(?:disable|turn off|pause|deactivate)\b[^\n.]{0,40}\b(?:anti-?virus|defender|firewall|gatekeeper|endpoint protection|security software|sip)\b|\bxattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine|\b(?:do not|don't|avoid|never)\s+(?:use|run (?:it )?(?:in|inside|on))\s+(?:a\s+)?(?:vm|virtual machine|sandbox|docker|container|wsl)\b|\b(?:use|run (?:it )?on)\s+your\s+(?:main|primary|personal|own|daily)\s+(?:machine|computer|laptop|wallet|device)\b|\b(?:import|enter|paste|provide|share)\b[^\n.]{0,40}\b(?:seed phrase|recovery phrase|private key|mnemonic)\b|\bconnect\s+your\s+(?:main|primary|personal|real)\s+wallet\b/i.exec(line);
      if (m) emit({ rule: 'risky-instruction', severity: 'high', category: 'manipulation', line: ln, excerpt: clipLine(full, 300), message: 'The instructions ask the reader to lower their defences or to use their real machine, wallet or keys.' });
    }

    // Encoded literals.
    if (!isDoc && full.length >= 40) scanLiterals(full, ln, { emit, bundled, language });
  }

  // ---- whole-file reasoning -------------------------------------------------
  const near = (arr, i, span) => arr.some((j) => Math.abs(j - i) <= span);
  const text = repo.text(path) ?? '';

  for (const i of dynLines) {
    const m = DYN.exec(lines[i]);
    const arg = lines.slice(i, i + 3).join(' ').slice(m ? m.index : 0, (m ? m.index : 0) + 320);
    const ln = i + 1;
    if (REMOTE_ARG.test(arg) && near(netLines, i, 40)) {
      emit({ rule: 'remote-code-exec', severity: 'critical', category: 'execution', line: ln, excerpt: clipLine(lines[i], 300), message: 'Executes text that came back from a network request as code.' });
    } else if (DECODE_OP.test(arg)) {
      emit({ rule: 'eval-of-decoded-data', severity: 'high', category: 'execution', line: ln, excerpt: clipLine(lines[i], 300), message: 'Decodes data and executes the result as code.' });
    } else if (near(netLines, i, 15)) {
      emit({ rule: 'network-near-eval', severity: 'high', category: 'execution', line: ln, excerpt: clipLine(lines[i], 300), message: 'Runs dynamically built code a few lines away from a network request.' });
    } else {
      emit({ rule: 'dynamic-eval', severity: bundled ? 'low' : 'medium', category: 'execution', line: ln, excerpt: clipLine(lines[i], 300), message: 'Builds and runs code at run time.' });
    }
  }

  if (language === 'js' && text.length < 600000) {
    // eval/Function inside an error handler: the "failed request" carries the payload.
    const re = /\bcatch\s*(?:\(\s*([A-Za-z_$][\w$]*)\s*\))?\s*\{((?:[^{}]|\{[^{}]*\}){0,700})\}|\.catch\s*\(\s*(?:async\s*)?(?:function\s*)?\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*(?:=>)?\s*((?:[^;{}]|\{(?:[^{}]|\{[^{}]*\})*\}){0,500})/g;
    let m;
    let guard = 0;
    while ((m = re.exec(text)) && guard++ < 400) {
      const body = m[2] ?? m[4] ?? '';
      const errVar = m[1] ?? m[3];
      if (!P.JS_DYN.test(body)) continue;
      const usesErr = errVar ? new RegExp(`\\b${errVar.replace(/\$/g, '\\$')}\\b\\s*(?:\\??\\.|\\[)`).test(body) : /\.response\b|\.data\b/.test(body);
      const ln = text.slice(0, m.index).split('\n').length;
      emit({ rule: 'error-handler-exec', severity: usesErr ? 'critical' : 'high', category: 'execution', line: ln, excerpt: clipLine(text.slice(m.index, m.index + 260).replace(/\s+/g, ' '), 300), message: usesErr ? 'An error handler executes data taken from the error object as code. A deliberately failing request is used to smuggle the payload.' : 'An error handler builds and runs code.' });
    }
  }

  if (procLines.length && isCode) {
    const real = language === 'js' ? procLines.filter((i) => usesChildProcess || /execSync|spawnSync|execFile|child_process/.test(lines[i])) : procLines;
    if (real.length) {
      const i = real[0];
      const shelly = real.find((j) => P.DOWNLOADER.test(lines[j]) || /\b(?:powershell|cmd(?:\.exe)?\s+\/c|bash\s+-c|sh\s+-c|osascript|chmod\s+\+x|nohup)\b/i.test(lines[j]));
      if (shelly !== undefined) {
        emit({ rule: 'shell-command', severity: 'medium', category: 'execution', line: shelly + 1, excerpt: clipLine(lines[shelly], 300), message: 'Runs a shell command that downloads, changes permissions or starts an interpreter.' });
      } else {
        emit({ rule: 'process-exec', severity: 'low', category: 'execution', line: i + 1, excerpt: clipLine(lines[i], 240), message: `Starts other programs (${real.length} place${real.length === 1 ? '' : 's'} in this file).`, data: { count: real.length } });
      }
    }
    if (netLines.length && /writeFileSync|createWriteStream|\.pipe\(|open\([^)]*['"]wb['"]/.test(text) && /chmod|0o?755|execFile|spawn|subprocess|os\.system/.test(text)) {
      const i = procLines[0];
      emit({ rule: 'download-write-run', severity: 'high', category: 'execution', line: i + 1, excerpt: clipLine(lines[i], 240), message: 'The same file downloads data, writes it to disk and starts a program.' });
    }
  }

  if (sensitiveCats.size && isCode) {
    const cats = [...sensitiveCats.keys()];
    const first = Math.min(...sensitiveCats.values());
    const net = netLines.length > 0;
    const severity = cats.length >= 3 && net ? 'critical' : cats.length >= 2 || net ? 'high' : 'medium';
    emit({ rule: 'credential-paths', severity, category: 'theft', line: first + 1, excerpt: clipLine(lines[first], 300), message: `Refers to places where secrets are stored (${cats.join(', ')})${net ? ' in a file that also talks to the network' : ''}.`, data: { categories: cats, lines: [...sensitiveCats.values()].map((v) => v + 1) } });
  }

  // Something that makes itself run again later.
  if (isCode && text.length < 800000) {
    const direct = /Library[/\\]+LaunchAgents|Library[/\\]+LaunchDaemons|\bcrontab\s+-|\bsystemctl\s+(?:--user\s+)?enable\b|\.config[/\\]+autostart|\.config[/\\]+systemd[/\\]+user|CurrentVersion[/\\]+Run\b|Start Menu[/\\]+Programs[/\\]+Startup|\bschtasks\b[^\n]{0,80}\/create|\blaunchctl\s+(?:load|bootstrap)\b/i;
    const profile = /\.(?:zshrc|bashrc|bash_profile|zprofile|zshenv|bash_login)\b|[/"'`]\.profile\b|\bconfig\.fish\b|Microsoft\.PowerShell_profile\.ps1/;
    const writes = />>|\bappendFile(?:Sync)?\s*\(|\bwriteFile(?:Sync)?\s*\(|open\([^)]*['"]a['"]|\btee\s+-a\b|Add-Content/;
    let idx = lines.findIndex((l) => direct.test(l));
    let what = 'registers something to start automatically (login item, scheduled job or service)';
    if (idx < 0 && profile.test(text) && writes.test(text)) { idx = lines.findIndex((l) => profile.test(l)); what = 'writes to your shell start-up file, so its code runs again in every new terminal'; }
    if (idx >= 0) emit({ rule: 'persistence', severity: 'high', category: 'execution', line: idx + 1, excerpt: clipLine(lines[idx], 300), message: `This file ${what}.` });
  }

  if (obfIdents >= 8) {
    emit({ rule: 'obfuscated-code', severity: bundled ? 'medium' : 'high', category: 'obfuscation', line: obfLine, excerpt: clipLine(lines[obfLine - 1], 240), message: `Uses machine-generated names such as _0x1a2b (${obfIdents} of them), the signature of a JavaScript obfuscator.` });
  } else if (hexEscapes >= 40 && !bundled) {
    emit({ rule: 'obfuscated-code', severity: 'high', category: 'obfuscation', line: hexLine, excerpt: clipLine(lines[hexLine - 1], 240), message: 'Strings are written as long runs of \\x escapes so they cannot be read or searched.' });
  }
  if (vmNames.size >= 3 && isCode) {
    emit({ rule: 'sandbox-check', severity: 'medium', category: 'execution', line: 1, excerpt: `mentions: ${[...vmNames].join(', ')}`, message: 'Checks for several virtual machine products, which malware does to avoid being analysed.' });
  }
  if (isCode && netLines.length && /\bos\.(?:hostname|userInfo|platform|homedir|networkInterfaces)\s*\(/.test(text)) {
    const kinds = new Set((text.match(/\bos\.(hostname|userInfo|platform|homedir|networkInterfaces)\s*\(/g) || []));
    if (kinds.size >= 3) {
      const i = lines.findIndex((l) => /\bos\.(?:hostname|userInfo)\s*\(/.test(l));
      emit({ rule: 'host-fingerprint', severity: 'medium', category: 'theft', line: i + 1, excerpt: clipLine(lines[i] ?? '', 240), message: 'Gathers the machine name, user name and platform in a file that talks to the network.' });
    }
  }
}

function hostMatches(line, re) {
  const urls = line.match(P.URL_RE) || [];
  return urls.some((u) => { try { return re.test(new URL(u).hostname); } catch { return false; } });
}

function scanLiterals(line, ln, { emit, bundled, language }) {
  // Long base64/hex string literals.
  const lit = /(['"`])([A-Za-z0-9+/_=-]{120,})\1/g;
  let m;
  let n = 0;
  while ((m = lit.exec(line)) && n++ < 6) {
    const before = line.slice(Math.max(0, m.index - 60), m.index);
    if (/data:(?:image|font|audio|video|application\/(?:font|x-font|octet-stream|pdf|wasm))[^'"`]*$/i.test(before)) continue;
    const un = unwrapLiteral(m[2]);
    if (!un || !un.text) continue;
    const a = analyzeDecoded(un.text);
    if (!a.severity) continue;
    emit({ rule: 'encoded-payload', severity: a.severity, category: 'obfuscation', line: ln, excerpt: clipLine(line, 220), message: `A ${m[2].length}-character encoded string (${un.chain.join(' → ')}) decodes to text that ${a.reasons.slice(0, 3).join(', ')}.`, data: { decoded: un.text, chain: un.chain, reasons: a.reasons } });
  }
  // Shorter encoded strings passed straight to a decoder.
  const short = /(?:atob\s*\(\s*|Buffer\.from\s*\(\s*|b64decode\s*\(\s*b?|fromhex\s*\(\s*)(['"`])([A-Za-z0-9+/_=-]{16,119})\1/g;
  n = 0;
  while ((m = short.exec(line)) && n++ < 8) {
    const un = unwrapLiteral(m[2]);
    if (!un || !un.text) continue;
    const a = analyzeDecoded(un.text);
    const hidesName = /^(?:child_process|fs|os|https?|net|crypto|path|axios|request|eval|exec|spawn|require|process|Function)$/i.test(un.text.trim());
    if (!a.severity && !hidesName) continue;
    emit({ rule: 'encoded-string', severity: hidesName ? 'high' : a.severity === 'critical' ? 'critical' : 'high', category: 'obfuscation', line: ln, excerpt: clipLine(line, 220), message: hidesName ? `Hides the name "${clip(un.text.trim(), 40)}" behind an encoding so that searching the code for it finds nothing.` : `An encoded string decodes to text that ${a.reasons.slice(0, 3).join(', ')}.`, data: { decoded: un.text, chain: un.chain, reasons: a.reasons } });
  }
  // String.fromCharCode(…numbers…) and numeric arrays.
  const cc = /fromCharCode\s*\(\s*((?:0x[0-9a-f]+|\d+)(?:\s*,\s*(?:0x[0-9a-f]+|\d+)){11,})\s*\)|\[\s*((?:0x[0-9a-f]+|\d{2,3})(?:\s*,\s*(?:0x[0-9a-f]+|\d{2,3})){29,})\s*\]/gi;
  n = 0;
  while ((m = cc.exec(line)) && n++ < 4) {
    const buf = decodeCharCodes(m[1] ?? m[2]);
    if (!buf) continue;
    const text = buf.toString('utf8');
    if (printableRatio(text) < 0.9) continue;
    const a = analyzeDecoded(text);
    if (!a.severity) continue;
    emit({ rule: 'encoded-payload', severity: a.severity, category: 'obfuscation', line: ln, excerpt: clipLine(line, 220), message: `A list of character codes spells out text that ${a.reasons.slice(0, 3).join(', ')}.`, data: { decoded: text, chain: ['charcodes'], reasons: a.reasons } });
  }
  // "\x68\x74\x74\x70…" style strings.
  if (!bundled && language !== 'doc') {
    const esc = /(['"`])((?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){10,})\1/g;
    n = 0;
    while ((m = esc.exec(line)) && n++ < 6) {
      const buf = decodeEscapes(m[2]);
      if (!buf) continue;
      const text = buf.toString('utf8');
      const a = analyzeDecoded(text);
      const hidesName = /^(?:child_process|fs|os|https?|net|eval|exec|spawn|require|process)$/i.test(text.trim());
      if (!a.severity && !hidesName) continue;
      emit({ rule: 'encoded-string', severity: a.severity === 'critical' ? 'critical' : 'high', category: 'obfuscation', line: ln, excerpt: clipLine(line, 220), message: hidesName ? `Hides the name "${text.trim()}" behind escape codes.` : `An escaped string spells out text that ${a.reasons.slice(0, 3).join(', ')}.`, data: { decoded: text, chain: ['escapes'], reasons: a.reasons } });
    }
  }
}
