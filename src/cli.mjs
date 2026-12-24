import { promises as fs, existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import { TokenFactory, DEFAULT_MODELS, TOKEN_FACTORY_BASE_URL } from './agent/nebius.mjs';
import { runScan, EXIT_CODES } from './pipeline.mjs';
import { loadImages } from './agent/vision.mjs';
import { makeTavilySearch } from './agent/identity.mjs';
import { renderTerminal } from './report/terminal.mjs';
import { renderMarkdown } from './report/markdown.mjs';
import { renderHtml } from './report/html.mjs';
import { runBench, renderBench } from './bench/run.mjs';
import { CORPUS, corpusCase } from './bench/corpus.mjs';
import { buildTar } from './source/tar.mjs';
import { sanitizeForTerminal as safe } from './util/text.mjs';

const HELP = `glovebox: inspect a take-home repository without running it

Usage
  glovebox scan <folder | archive.tar.gz | repository URL> [options]
  glovebox doctor [--probe]
  glovebox bench [--models id,id] [--case id] [--json file]
  glovebox sample [list | <case-id> [--out file.tar.gz]]

Scan options
  --chat <image>        screenshot of what the sender wrote (repeatable; read by the vision model)
  --chat-text <file>    the sender's messages as pasted text
  --identity            check the claimed employer on the web (needs TAVILY_API_KEY)
  --no-llm              static rules only (also the behaviour when NEBIUS_API_KEY is not set)
  --model <id>          investigating model (default ${DEFAULT_MODELS.investigator})
  --triage-model <id>   fast model for the first pass (default ${DEFAULT_MODELS.triage})
  --vision-model <id>   model that reads screenshots (default ${DEFAULT_MODELS.vision})
  --triage <mode>       auto | always | never (default auto)
  --max-steps <n>       tool rounds for the investigation (default 14)
  --offline             no registry, host or web lookups; only Token Factory is contacted
  --out <dir>           write report.md, report.html and report.json there
  --json                print the result as JSON instead of the report
  --no-color, --quiet

Environment
  NEBIUS_API_KEY        Nebius Token Factory key
  TAVILY_API_KEY        optional, for --identity
  GLOVEBOX_MODEL, GLOVEBOX_TRIAGE_MODEL, GLOVEBOX_VISION_MODEL
  A .env file next to Glovebox is read; a .env in the scanned folder never is.

Exit codes: 0 no red flags or caution · 2 suspicious · 3 malicious · 1 error
`;

// Settings are read from a .env file next to Glovebox itself (or the file named
// in GLOVEBOX_ENV_FILE), never from the current folder: the current folder may be
// the very repository under inspection, and a planted .env there could redirect
// the API key to someone else's server.
const PACKAGE_ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

export function loadDotEnv(file = process.env.GLOVEBOX_ENV_FILE || path.join(PACKAGE_ROOT, '.env')) {
  if (!existsSync(file)) return;
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/.exec(line);
    if (!m || line.trim().startsWith('#')) continue;
    let v = m[2].trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    if (v && process.env[m[1]] === undefined) process.env[m[1]] = v;
  }
}

/** The key is only sent to Nebius unless the user explicitly allows another endpoint. */
function endpointProblem(client) {
  if (!client.apiKey || client.isTokenFactory || process.env.GLOVEBOX_ALLOW_CUSTOM_ENDPOINT === '1') return null;
  return `refusing to send NEBIUS_API_KEY to ${safe(client.baseUrl)}, which is not Nebius Token Factory. Unset GLOVEBOX_BASE_URL, or set GLOVEBOX_ALLOW_CUSTOM_ENDPOINT=1 if you really mean it.`;
}

function parseArgs(argv) {
  const flags = {};
  const positional = [];
  const multi = new Set(['chat']);
  const boolean = new Set(['no-llm', 'identity', 'offline', 'json', 'no-color', 'quiet', 'probe', 'help', 'version']);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { positional.push(a); continue; }
    const eq = a.indexOf('=');
    const name = eq > 0 ? a.slice(2, eq) : a.slice(2);
    if (boolean.has(name)) { flags[name] = true; continue; }
    const value = eq > 0 ? a.slice(eq + 1) : argv[++i];
    if (value === undefined) throw new Error(`--${name} needs a value`);
    if (multi.has(name)) (flags[name] ??= []).push(value); else flags[name] = value;
  }
  return { flags, positional };
}

function modelsFrom(flags) {
  return {
    investigator: flags.model ?? process.env.GLOVEBOX_MODEL ?? DEFAULT_MODELS.investigator,
    triage: flags['triage-model'] ?? process.env.GLOVEBOX_TRIAGE_MODEL ?? DEFAULT_MODELS.triage,
    vision: flags['vision-model'] ?? process.env.GLOVEBOX_VISION_MODEL ?? DEFAULT_MODELS.vision,
  };
}

export async function main(argv, io = { out: (s) => process.stdout.write(s), err: (s) => process.stderr.write(s) }) {
  loadDotEnv();
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === 'help' || command === '-h') { io.out(HELP); return 0; }
  if (command === '--version' || command === '-v') { io.out('glovebox 0.1.0\n'); return 0; }
  const { flags, positional } = parseArgs(rest);
  if (flags.help) { io.out(HELP); return 0; }
  const color = !flags['no-color'] && !process.env.NO_COLOR && Boolean(process.stdout.isTTY);

  if (command === 'scan') return scanCommand(positional, flags, io, color);
  if (command === 'doctor') return doctorCommand(flags, io);
  if (command === 'bench') return benchCommand(flags, io);
  if (command === 'sample') return sampleCommand(positional, flags, io);
  io.err(`unknown command: ${safe(command)}\n\n${HELP}`);
  return 1;
}

async function scanCommand(positional, flags, io, color) {
  const spec = positional[0];
  if (!spec) { io.err('scan needs a folder, an archive or a repository URL\n'); return 1; }
  const client = new TokenFactory();
  if (!flags['no-llm'] && endpointProblem(client)) { io.err(`${endpointProblem(client)}\n`); return 1; }
  const useLlm = !flags['no-llm'] && Boolean(client.apiKey);
  const quiet = flags.quiet || flags.json;
  const note = (s) => { if (!quiet) io.err(`${s}\n`); };

  if (!useLlm && !flags['no-llm']) note('NEBIUS_API_KEY is not set: running the static rules only.');
  if (useLlm && !client.isTokenFactory) note(`Note: model calls go to ${safe(client.baseUrl)}, not to Nebius Token Factory.`);

  let images = [];
  let chatText = '';
  if (flags.chat?.length) images = await loadImages(flags.chat);
  if (flags['chat-text']) chatText = await fs.readFile(flags['chat-text'], 'utf8');
  if ((images.length || chatText) && !useLlm) note('The sender\'s messages are only read when a model is available; they were ignored.');

  let identitySearch = null;
  let webSearch = null;
  if (flags.identity) {
    identitySearch = makeTavilySearch();
    if (!identitySearch) note('--identity needs TAVILY_API_KEY; the employer check was skipped.');
    else if (!flags.offline) webSearch = identitySearch;
  }

  const stageNames = { load: 'reading the repository into memory', static: 'static pass', messages: 'reading the sender\'s messages', identity: 'employer check', triage: 'first pass with the fast model', investigate: 'investigation' };
  const onEvent = (e) => {
    if (quiet) return;
    if (e.type === 'stage') io.err(`• ${stageNames[e.name] ?? e.name}\n`);
    else if (e.type === 'tool') io.err(`    ${e.name === 'submit_verdict' ? '→' : '·'} ${e.name} ${safe(e.args)}\n`);
    else if (e.type === 'note') io.err(`    ${safe(e.text)}\n`);
  };

  const result = await runScan({
    spec, client, llm: useLlm, models: modelsFrom(flags), images, chatText, identitySearch, webSearch,
    offline: Boolean(flags.offline), triageMode: flags.triage ?? 'auto', maxSteps: flags['max-steps'] ? Number(flags['max-steps']) : undefined, onEvent,
  });

  if (flags.out) {
    await fs.mkdir(flags.out, { recursive: true });
    await fs.writeFile(path.join(flags.out, 'report.md'), renderMarkdown(result));
    await fs.writeFile(path.join(flags.out, 'report.html'), renderHtml(result));
    await fs.writeFile(path.join(flags.out, 'report.json'), JSON.stringify(result, null, 2));
    note(`reports written to ${flags.out}`);
  }
  if (flags.json) io.out(`${JSON.stringify(result, null, 2)}\n`);
  else io.out(renderTerminal(result, { color }));
  return EXIT_CODES[result.final.level] ?? 1;
}

async function doctorCommand(flags, io) {
  const client = new TokenFactory();
  if (endpointProblem(client)) { io.out(`FAIL ${endpointProblem(client)}\n`); return 1; }
  const models = modelsFrom(flags);
  const ok = (b) => (b ? 'ok  ' : 'FAIL');
  let fine = true;
  const major = Number(process.versions.node.split('.')[0]);
  io.out(`${ok(major >= 20)} Node.js ${process.versions.node} (needs 20.10 or newer)\n`);
  if (major < 20) fine = false;
  io.out(`${ok(Boolean(client.apiKey))} NEBIUS_API_KEY ${client.apiKey ? 'is set' : 'is not set'}\n`);
  io.out(`${ok(client.isTokenFactory)} endpoint ${client.baseUrl}${client.isTokenFactory ? '' : ` (not Nebius Token Factory; the default is ${TOKEN_FACTORY_BASE_URL})`}\n`);
  io.out(`${process.env.TAVILY_API_KEY ? 'ok  ' : '--  '} TAVILY_API_KEY ${process.env.TAVILY_API_KEY ? 'is set' : 'is not set (only needed for --identity)'}\n`);
  if (!client.apiKey) { io.out('\nWithout a key only "scan --no-llm", "bench" (static part) and "sample" work.\n'); return 1; }
  let list;
  try { list = await client.listModels(); } catch (err) { io.out(`FAIL could not list models: ${err.message}${err.hint ? `\n     ${err.hint}` : ''}\n`); return 1; }
  io.out(`ok   ${list.length} models visible to this key\n`);
  const ids = new Set(list.map((m) => m.id));
  for (const [role, id] of Object.entries(models)) {
    const m = list.find((x) => x.id === id);
    const p = client.pricing.get(id);
    io.out(`${ok(ids.has(id))} ${role.padEnd(12)} ${id}${m ? `  context ${m.context_length ?? '?'}${m.architecture?.modality ? `, ${m.architecture.modality}` : ''}${p ? `, $${(p.prompt * 1e6).toFixed(2)} in / $${(p.completion * 1e6).toFixed(2)} out per 1M tokens` : ''}` : '  NOT in the model list'}\n`);
    if (!ids.has(id)) {
      fine = false;
      const family = id.split('/')[0];
      const near = list.filter((x) => x.id.startsWith(`${family}/`)).slice(0, 6).map((x) => x.id);
      if (near.length) io.out(`     available from ${family}: ${near.join(', ')}\n`);
    }
  }
  if (flags.probe && fine) {
    try {
      const { message } = await client.chat({ model: models.investigator, stage: 'probe', maxTokens: 200, messages: [{ role: 'user', content: 'Call the ping tool with value "ok".' }], tools: [{ type: 'function', function: { name: 'ping', description: 'connectivity check', parameters: { type: 'object', properties: { value: { type: 'string' } }, required: ['value'] } } }] });
      const called = Array.isArray(message.tool_calls) && message.tool_calls.some((c) => c.function?.name === 'ping');
      io.out(`${ok(called)} tool calling with ${models.investigator}${called ? '' : ' (the model answered in text; the investigation falls back to parsing text tool calls)'}\n`);
    } catch (err) { io.out(`FAIL tool-calling probe: ${err.message}\n`); fine = false; }
  }
  return fine ? 0 : 1;
}

async function benchCommand(flags, io) {
  const client = new TokenFactory();
  const want = flags.models ? String(flags.models).split(',').map((s) => s.trim()).filter(Boolean) : [];
  if (want.length && !client.apiKey) { io.err('--models needs NEBIUS_API_KEY\n'); return 1; }
  if (want.length && endpointProblem(client)) { io.err(`${endpointProblem(client)}\n`); return 1; }
  if (want.length) await client.listModels().catch(() => null);
  const b = await runBench({
    client, investigatorModels: want, models: modelsFrom(flags), cases: flags.case ? String(flags.case).split(',') : undefined,
    onProgress: (p) => { if (!flags.quiet) io.err(`  ${safe(p.model)} · ${p.case}\n`); },
  });
  if (flags.json) await fs.writeFile(flags.json, JSON.stringify(b, null, 2));
  io.out(renderBench(b));
  return 0;
}

async function sampleCommand(positional, flags, io) {
  const which = positional[0] ?? 'list';
  if (which === 'list') {
    io.out('Inert sample repositories (written as archives, so nothing lands on disk as runnable files):\n\n');
    for (const c of CORPUS) io.out(`  ${c.label.padEnd(9)} ${c.id.padEnd(30)} ${c.technique}\n`);
    io.out('\n  glovebox sample <case-id> --out sample.tar.gz && glovebox scan sample.tar.gz\n');
    return 0;
  }
  const c = corpusCase(which);
  if (!c) { io.err(`no sample named ${safe(which)}; try "glovebox sample list"\n`); return 1; }
  const out = flags.out ?? `${c.id}.tar.gz`;
  const tar = buildTar(Object.entries(c.files).map(([p, data]) => ({ path: `${c.id}/${p}`, data })));
  await fs.writeFile(out, zlib.gzipSync(tar));
  io.out(`wrote ${out} (${c.label} sample: ${c.technique})\n`);
  return 0;
}
