import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runBench, renderBench } from '../src/bench/run.mjs';
import { TokenFactory } from '../src/agent/nebius.mjs';
import { CORPUS } from '../src/bench/corpus.mjs';
import { startFakeTokenFactory, router, toolCall, text, briefing } from '../test-support/fake-token-factory.mjs';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

test('bench: static baseline over the whole corpus', async () => {
  const b = await runBench();
  assert.equal(b.static.metrics.cases, CORPUS.length);
  assert.deepEqual({ caught: b.static.metrics.caught, malicious: b.static.metrics.malicious, falseAlarms: b.static.metrics.falseAlarms, benign: b.static.metrics.benign }, { caught: 18, malicious: 20, falseAlarms: 3, benign: 17 });
  const out = renderBench(b);
  assert.match(out, /static rules only \(no model\) {13}18\/20 {4}3\/17/);
  assert.match(out, /written together with the static rules/);
  assert.match(out, /env-token-post \(malicious, got no-red-flags\)/);
});

test('bench: a model run is scored with the same rules, including quote checking and cost', async () => {
  // A stand-in "model" that always says suspicious and quotes one real and one invented line.
  const fake = await startFakeTokenFactory(router({
    triage: text('{"labels":[]}'),
    investigate: (body) => {
      const first = /^\s+T\d+ \[\w+\] .* — ([\w./-]+):(\d+) — /m.exec(briefing(body));
      return toolCall('submit_verdict', { verdict: 'suspicious', confidence: 0.5, headline: 'h', summary: 's', kill_chain: [], evidence: [{ path: 'README.md', start_line: 1, end_line: 1, quote: 'this sentence is in no file anywhere', why: 'x' }], cleared: [], unknowns: [], next_steps: [], _first: first?.[1] });
    },
  }));
  const client = new TokenFactory({ apiKey: fake.apiKey, baseUrl: fake.url });
  await client.listModels();
  const cases = ['plain-express', 'postinstall-encoded-loader', 'env-token-post'];
  const b = await runBench({ client, investigatorModels: ['nvidia/Nemotron-3.5-Super-VL'], cases });
  const m = b.models[0];
  assert.equal(m.rows.length, 3);
  assert.equal(m.quoteCheck.quotes, 3);
  assert.equal(m.quoteCheck.verified, 0);
  // unbacked "suspicious" is limited to one step above the static floor
  assert.deepEqual(Object.fromEntries(m.rows.map((r) => [r.id, r.level])), { 'plain-express': 'caution', 'postinstall-encoded-loader': 'malicious', 'env-token-post': 'caution' });
  assert.equal(m.metrics.caught, 1);
  assert.equal(m.metrics.falseAlarms, 0);
  assert.ok(m.costPerRepo > 0);
  assert.match(renderBench(b), /\+ nvidia\/Nemotron-3\.5-Super-VL/);
  await fake.close();
});

test('the tool itself has no way to run repository code', async () => {
  // 1. Nothing under src/ or bin/ may import a module that spawns processes or evaluates code.
  const files = [];
  const walk = async (dir) => { for (const d of await fs.readdir(dir, { withFileTypes: true })) { const p = path.join(dir, d.name); if (d.isDirectory()) await walk(p); else if (p.endsWith('.mjs')) files.push(p); } };
  await walk(path.join(ROOT, 'src'));
  await walk(path.join(ROOT, 'bin'));
  assert.ok(files.length > 20);
  for (const f of files) {
    const src = await fs.readFile(f, 'utf8');
    const imports = [...src.matchAll(/^\s*import\s[^;]*?from\s+['"]([^'"]+)['"]/gm)].map((m) => m[1]).concat([...src.matchAll(/\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g)].map((m) => m[1]));
    for (const mod of imports) assert.ok(!/^(?:node:)?(?:child_process|vm|worker_threads|cluster|module)$/.test(mod), `${path.relative(ROOT, f)} imports ${mod}`);
  }

  // 2. With eval and the Function constructor booby-trapped, scanning every corpus
  //    case and exercising every tool on it must still work.
  const realEval = globalThis.eval;
  const RealFunction = globalThis.Function;
  let tripped = 0;
  globalThis.eval = () => { tripped++; throw new Error('eval was called'); };
  globalThis.Function = function Trap() { tripped++; throw new Error('Function constructor was called'); };
  try {
    const { Repo } = await import('../src/source/repo.mjs');
    const { scanRepo } = await import('../src/static/scan.mjs');
    const { makeToolbox } = await import('../src/agent/tools.mjs');
    for (const c of CORPUS) {
      const repo = Repo.fromObject(c.files, c.id);
      const scan = scanRepo(repo);
      const box = makeToolbox({ repo, scan });
      for (const p of repo.paths()) await box.run('read_file', { path: p });
      await box.run('search', { query: 'eval' });
      for (const f of scan.findings) { await box.run('get_finding', { id: f.id }); await box.run('decode', { finding_id: f.id }); }
    }
  } finally {
    globalThis.eval = realEval;
    globalThis.Function = RealFunction;
  }
  assert.equal(tripped, 0);
});
