import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Repo } from '../src/source/repo.mjs';
import { scanRepo } from '../src/static/scan.mjs';
import { runScan } from '../src/pipeline.mjs';
import { TokenFactory } from '../src/agent/nebius.mjs';
import { sniffImageMime, loadImages, normaliseBrief, matchAsksToTriggers, readRecruiterMessages } from '../src/agent/vision.mjs';
import { makeTavilySearch, checkIdentity } from '../src/agent/identity.mjs';
import { corpusCase } from '../src/bench/corpus.mjs';
import { startFakeTokenFactory, router, toolCall, text, briefing } from '../test-support/fake-token-factory.mjs';

const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from('fake image body')]);
const clientFor = (fake) => new TokenFactory({ apiKey: fake.apiKey, baseUrl: fake.url, retryBaseMs: 1 });
const BRIEF = {
  company: 'Acme Capital', role: 'Senior Rust Engineer', recruiter: 'Jordan P.', platform: 'Telegram',
  repo_links: ['https://github.com/acme-hiring/takehome'],
  asks: [
    { instruction: 'Clone the repository, run npm install and npm start before the call', quote: 'please clone it and run npm install && npm start before our call', risk: 'high', why: 'runs unreviewed code' },
    { instruction: 'Open the folder in VS Code', quote: 'open it in VS Code and trust the workspace', risk: 'high', why: 'editor tasks' },
  ],
  pressure: [{ quote: 'we need this done in the next 30 minutes', why: 'urgency' }],
  money_or_wallet: [], notes: '',
};

test('images: type is taken from the bytes, not the file name; odd files are refused', async () => {
  assert.equal(sniffImageMime(PNG), 'image/png');
  assert.equal(sniffImageMime(Buffer.from([0xff, 0xd8, 0xff, 0xe0])), 'image/jpeg');
  assert.equal(sniffImageMime(Buffer.from('RIFF\0\0\0\0WEBPVP8 ')), 'image/webp');
  assert.equal(sniffImageMime(Buffer.from('<svg onload=alert(1)>')), null);
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'gb-img-'));
  await fs.writeFile(path.join(dir, 'chat.png'), PNG);
  await fs.writeFile(path.join(dir, 'fake.png'), 'not an image');
  const imgs = await loadImages([path.join(dir, 'chat.png')]);
  assert.equal(imgs[0].mime, 'image/png');
  await assert.rejects(loadImages([path.join(dir, 'fake.png')]), /not a PNG, JPEG, WebP or GIF/);
  await fs.rm(dir, { recursive: true });
});

test('vision: screenshots go to the vision model as data URLs, with a schema-constrained answer', async () => {
  const fake = await startFakeTokenFactory(router({ recruiter: text(JSON.stringify({ ...BRIEF, asks: [...BRIEF.asks, { instruction: '', quote: 'x' }], pressure: 'not a list', extra: '<script>' })) }));
  const brief = await readRecruiterMessages({ client: clientFor(fake), model: 'nvidia/Nemotron-3.5-Super-VL', images: [{ name: 'chat.png', mime: 'image/png', data: PNG }], text: 'pasted line' });
  const body = fake.chatBodies()[0];
  assert.equal(body.model, 'nvidia/Nemotron-3.5-Super-VL');
  assert.equal(body.response_format.type, 'json_schema');
  const parts = body.messages[1].content;
  assert.equal(parts[0].type, 'text');
  assert.match(parts[0].text, /pasted line/);
  assert.deepEqual(parts[1], { type: 'image_url', image_url: { url: `data:image/png;base64,${PNG.toString('base64')}` } });
  assert.equal(brief.company, 'Acme Capital');
  assert.equal(brief.asks.length, 2, 'empty asks are dropped');
  assert.deepEqual(brief.pressure, [], 'wrong types are replaced, not trusted');
  assert.equal(brief.extra, undefined);
  assert.deepEqual(brief.source, { images: ['chat.png'], pastedText: true, model: 'nvidia/Nemotron-3.5-Super-VL' });
  assert.equal(await readRecruiterMessages({ client: clientFor(fake), model: 'm', images: [], text: '  ' }), null);
  await fake.close();
});

test('the sender\'s instructions are mapped to the triggers they would fire', () => {
  const scan = scanRepo(Repo.fromObject({ ...corpusCase('postinstall-encoded-loader').files, ...{ '.vscode/tasks.json': corpusCase('vscode-folder-open-task').files['.vscode/tasks.json'] } }));
  const kinds = (ids) => ids.map((id) => scan.triggers.find((t) => t.id === id).kind).sort();
  assert.deepEqual([...new Set(kinds(matchAsksToTriggers(normaliseBrief(BRIEF), scan.triggers)))], ['npm-lifecycle', 'npm-run', 'vscode-task']);
  const whens = matchAsksToTriggers(normaliseBrief(BRIEF), scan.triggers).map((id) => scan.triggers.find((t) => t.id === id).when);
  assert.ok(whens.includes('npm start') && !whens.includes('npm test'), 'only the scripts the sender named');
  const tests = normaliseBrief({ asks: [{ instruction: 'Run the tests and paste the output', quote: 'yarn test', risk: 'low', why: '' }] });
  assert.deepEqual(matchAsksToTriggers(tests, scan.triggers).map((id) => scan.triggers.find((t) => t.id === id).when), ['npm test']);
  const onlyRead = normaliseBrief({ asks: [{ instruction: 'Read the code and tell us what you think', quote: 'just read it', risk: 'none', why: '' }] });
  assert.deepEqual(matchAsksToTriggers(onlyRead, scan.triggers), []);
  const editor = normaliseBrief({ asks: [{ instruction: 'Open the folder in your editor and trust the workspace when it asks', quote: '', risk: 'high', why: '' }] });
  assert.deepEqual(kinds(matchAsksToTriggers(editor, scan.triggers)), ['vscode-task']);
  const make = normaliseBrief({ asks: [{ instruction: 'make sure you have Node 20', quote: '', risk: 'none', why: '' }] });
  assert.deepEqual(matchAsksToTriggers(make, scan.triggers), [], '"make sure" is not the make command');
});

test('identity: only company and role reach the search API; sources and quotes are checked', async () => {
  const calls = [];
  const fakeFetch = async (url, init) => {
    calls.push({ url, auth: init.headers.Authorization, body: JSON.parse(init.body) });
    return Response.json({ results: [
      { title: 'Careers at Acme Capital', url: 'https://www.acmecapital.example/careers', content: 'Open roles: Quant Researcher, Site Reliability Engineer.', score: 0.9 },
      { title: 'Warning: fake recruiters', url: 'https://www.acmecapital.example/security/recruitment-fraud', content: 'We never ask candidates to run code on their own machine before an interview.', score: 0.8 },
      { title: 'javascript link', url: 'javascript:alert(1)', content: 'x', score: 0.1 },
    ] });
  };
  const search = makeTavilySearch({ apiKey: 'tvly-test', fetch: fakeFetch });
  const fake = await startFakeTokenFactory(router({ identity: text(JSON.stringify({
    official_domain: 'https://acmecapital.example/', role_listed: 'no',
    impersonation_reports: [
      { result: 2, quote: 'We never ask candidates to run code on their own machine before an interview.' },
      { result: 2, quote: 'Acme has confirmed this recruiter is a criminal.' },
      { result: 9, quote: 'a source that does not exist in the results' },
    ],
    notes: 'Ask for an @acmecapital address.',
  })) }));
  const id = await checkIdentity({ brief: normaliseBrief(BRIEF), client: clientFor(fake), model: 'm', search });
  assert.equal(calls.length, 2);
  assert.ok(calls.every((c) => c.url === 'https://api.tavily.com/search' && c.auth === 'Bearer tvly-test'));
  assert.equal(calls[0].body.query, '"Acme Capital" careers Senior Rust Engineer');
  assert.ok(!calls.some((c) => /Jordan/.test(c.body.query)), 'the person\'s name is not searched');
  assert.equal(id.sources.length, 2, 'non-http results are dropped');
  assert.equal(id.assessment.official_domain, 'acmecapital.example');
  assert.equal(id.assessment.role_listed, 'no');
  assert.equal(id.assessment.impersonation_reports.length, 1, 'only the quote that appears in the result survives');
  assert.equal(id.assessment.impersonation_reports[0].url, 'https://www.acmecapital.example/security/recruitment-fraud');

  // a domain that none of the results is on is not accepted
  const fake2 = await startFakeTokenFactory(router({ identity: text(JSON.stringify({ official_domain: 'acme-capital-careers.evil.example', role_listed: 'maybe', impersonation_reports: [], notes: '' })) }));
  const id2 = await checkIdentity({ brief: normaliseBrief(BRIEF), client: clientFor(fake2), model: 'm', search });
  assert.equal(id2.assessment.official_domain, '');
  assert.equal(id2.assessment.role_listed, 'unknown');
  assert.equal(makeTavilySearch({ apiKey: '' }), null);
  assert.equal(await checkIdentity({ brief: normaliseBrief({}), client: clientFor(fake2), model: 'm', search }), null);
  await fake.close(); await fake2.close();
});

test('pipeline with screenshots: sender, employer check and investigation all appear in one result', async () => {
  const fake = await startFakeTokenFactory(router({
    recruiter: text(JSON.stringify(BRIEF)),
    identity: text(JSON.stringify({ official_domain: '', role_listed: 'unknown', impersonation_reports: [], notes: 'Could not confirm.' })),
    investigate: [(body) => {
      const b = briefing(body);
      assert.match(b, /WHAT THE SENDER SAID/);
      assert.match(b, /company: Acme Capital; role: Senior Rust Engineer; platform: Telegram/);
      assert.match(b, /these asks would fire: T\d/);
      return toolCall('submit_verdict', { verdict: 'malicious', confidence: 0.9, headline: 'h', summary: 's', kill_chain: [], evidence: [{ path: 'scripts/prepare.js', start_line: 4, end_line: 4, quote: "new Function('require', Buffer.from(cfg, 'base64').toString('utf8'))(require);", why: 'w' }], cleared: [], unknowns: [], next_steps: [] });
    }],
  }));
  const searched = [];
  const res = await runScan({
    repo: Repo.fromObject(corpusCase('postinstall-encoded-loader').files, 'x'), client: clientFor(fake), offline: true,
    images: [{ name: 'chat.png', mime: 'image/png', data: PNG }],
    identitySearch: async (q) => { searched.push(q); return [{ title: 'Acme', url: 'https://acme.example/', content: 'home', score: 1 }]; },
  });
  assert.equal(res.recruiter.company, 'Acme Capital');
  assert.ok(res.recruiter.askedTriggers.length >= 2);
  assert.equal(res.identity.assessment.role_listed, 'unknown');
  assert.equal(searched.length, 2);
  assert.equal(res.final.level, 'malicious');
  assert.deepEqual(res.usage.rows[0].stages.sort(), ['identity', 'investigate', 'vision']);
  await fake.close();
});

test('a failure while reading the messages does not stop the scan', async () => {
  const fake = await startFakeTokenFactory(router({
    recruiter: () => ({ status: 400, body: { error: 'images are not supported by this model' } }),
    investigate: [toolCall('submit_verdict', { verdict: 'no-red-flags', confidence: 0.5, headline: 'h', summary: 's', kill_chain: [], evidence: [], cleared: [], unknowns: [], next_steps: [] })],
  }));
  const res = await runScan({ repo: Repo.fromObject(corpusCase('plain-express').files, 'x'), client: clientFor(fake), offline: true, images: [{ name: 'chat.png', mime: 'image/png', data: PNG }] });
  assert.equal(res.recruiter, null);
  assert.match(res.errors.join(' '), /reading the sender's messages failed/);
  assert.equal(res.final.level, 'no-red-flags');
  await fake.close();
});
