import test from 'node:test';
import assert from 'node:assert/strict';
import { TokenFactory, TokenFactoryError, TOKEN_FACTORY_BASE_URL, DEFAULT_MODELS, extractJson } from '../src/agent/nebius.mjs';
import { startFakeTokenFactory, text } from '../test-support/fake-token-factory.mjs';

test('defaults point straight at Nebius Token Factory', () => {
  const saved = process.env.GLOVEBOX_BASE_URL;
  delete process.env.GLOVEBOX_BASE_URL;
  const c = new TokenFactory({ apiKey: 'k' });
  assert.equal(TOKEN_FACTORY_BASE_URL, 'https://api.tokenfactory.nebius.com/v1');
  assert.equal(c.baseUrl, TOKEN_FACTORY_BASE_URL);
  assert.equal(c.isTokenFactory, true);
  assert.equal(new TokenFactory({ apiKey: 'k', baseUrl: 'https://api.tokenfactory.us-central1.nebius.com/v1/' }).isTokenFactory, true);
  assert.equal(new TokenFactory({ apiKey: 'k', baseUrl: 'https://openrouter.example/v1' }).isTokenFactory, false);
  assert.equal(new TokenFactory({ apiKey: 'k', baseUrl: 'https://nebius.com.evil.example/v1' }).isTokenFactory, false);
  assert.equal(DEFAULT_MODELS.vision, 'nvidia/Nemotron-3.5-Super-VL');
  if (saved !== undefined) process.env.GLOVEBOX_BASE_URL = saved;
});

test('chat: request shape, bearer key, usage ledger and cost from published prices', async () => {
  const fake = await startFakeTokenFactory(() => ({ ...text('hello'), usage: { prompt_tokens: 2000, completion_tokens: 500 } }));
  const c = new TokenFactory({ apiKey: fake.apiKey, baseUrl: fake.url });
  await c.listModels();
  const { message, usage } = await c.chat({ model: 'nvidia/Nemotron-3.5-Super-VL', messages: [{ role: 'user', content: 'hi' }], tools: [{ type: 'function', function: { name: 't', parameters: { type: 'object' } } }], stage: 'investigate' });
  assert.equal(message.content, 'hello');
  assert.deepEqual(usage, { prompt_tokens: 2000, completion_tokens: 500 });
  const body = fake.chatBodies()[0];
  assert.equal(body.model, 'nvidia/Nemotron-3.5-Super-VL');
  assert.equal(body.tool_choice, 'auto');
  assert.equal(body.messages[0].content, 'hi');
  const u = c.usage();
  assert.equal(u.calls, 1);
  assert.equal(u.rows[0].stages[0], 'investigate');
  assert.ok(Math.abs(u.totalCost - (2000 * 0.0000003 + 500 * 0.0000012)) < 1e-12);
  // a model without a published price makes the total unknown rather than wrong
  await c.chat({ model: 'some/unpriced-model', messages: [{ role: 'user', content: 'hi' }] });
  assert.equal(c.usage().totalCost, null);
  await fake.close();
});

test('errors: missing key, rejected key and unknown model come with a hint', async () => {
  await assert.rejects(new TokenFactory({ apiKey: '' }).chat({ model: 'm', messages: [] }), (e) => e instanceof TokenFactoryError && /NEBIUS_API_KEY is not set/.test(e.message));
  const fake = await startFakeTokenFactory(() => ({ status: 404, body: { error: 'model not found' } }));
  const bad = new TokenFactory({ apiKey: 'wrong', baseUrl: fake.url, maxRetries: 0 });
  await assert.rejects(bad.chat({ model: 'm', messages: [] }), (e) => e.status === 401 && /key was rejected/.test(e.hint));
  const c = new TokenFactory({ apiKey: fake.apiKey, baseUrl: fake.url, maxRetries: 0 });
  await assert.rejects(c.chat({ model: 'gone/model', messages: [] }), (e) => e.status === 404 && /glovebox doctor/.test(e.hint));
  await fake.close();
});

test('retries: 429 and 5xx are retried, 4xx is not', async () => {
  let n = 0;
  const fake = await startFakeTokenFactory(() => { n++; if (n === 1) return { status: 429, body: { error: 'slow down' }, headers: { 'retry-after': '0' } }; if (n === 2) return { status: 503, body: {} }; return text('ok'); });
  const c = new TokenFactory({ apiKey: fake.apiKey, baseUrl: fake.url, retryBaseMs: 1 });
  const { message } = await c.chat({ model: 'm', messages: [] });
  assert.equal(message.content, 'ok');
  assert.equal(n, 3);
  n = 0;
  const fake2 = await startFakeTokenFactory(() => { n++; return { status: 400, body: { error: 'bad request' } }; });
  const c2 = new TokenFactory({ apiKey: fake2.apiKey, baseUrl: fake2.url, retryBaseMs: 1 });
  await assert.rejects(c2.chat({ model: 'm', messages: [] }), /HTTP 400/);
  assert.equal(n, 1);
  await fake.close(); await fake2.close();
});

test('chatJson: falls back from json_schema to json_object to plain text', async () => {
  const seen = [];
  const fake = await startFakeTokenFactory((body) => {
    seen.push(body.response_format?.type ?? 'none');
    if (body.response_format?.type === 'json_schema') return { status: 400, body: { error: 'json_schema is not supported by this model' } };
    if (body.response_format?.type === 'json_object') return text('Sure! Here it is, I think.');
    return text('<think>hmm</think>\n```json\n{"labels": [{"id": "F1"}]}\n```');
  });
  const c = new TokenFactory({ apiKey: fake.apiKey, baseUrl: fake.url, retryBaseMs: 1 });
  const j = await c.chatJson({ model: 'm', messages: [{ role: 'user', content: 'x' }], schema: { type: 'object' } });
  assert.deepEqual(j, { labels: [{ id: 'F1' }] });
  assert.deepEqual(seen, ['json_schema', 'json_object', 'none']);
  const first = fake.chatBodies()[0].response_format;
  assert.deepEqual(first, { type: 'json_schema', json_schema: { name: 'result', schema: { type: 'object' }, strict: true } });
  await fake.close();

  // an auth failure is not a "shape not supported" problem: no fallback, the error surfaces
  const fake2 = await startFakeTokenFactory(() => text('{}'));
  const c2 = new TokenFactory({ apiKey: 'wrong', baseUrl: fake2.url, maxRetries: 0 });
  await assert.rejects(c2.chatJson({ model: 'm', messages: [], schema: {} }), (e) => e.status === 401);
  await fake2.close();
});

test('extractJson copes with fences, reasoning blocks, prose and content parts', () => {
  assert.deepEqual(extractJson('{"a":1}'), { a: 1 });
  assert.deepEqual(extractJson('Here: {"a":{"b":"}"}} trailing'), { a: { b: '}' } });
  assert.deepEqual(extractJson([{ type: 'text', text: '{"a":2}' }]), { a: 2 });
  assert.equal(extractJson('no json here'), null);
  assert.equal(extractJson('{"a": '), null);
  assert.equal(extractJson(null), null);
});

test('prices: per-token and per-million figures both end up per token', async () => {
  const fake = await startFakeTokenFactory(() => text('x'), { models: [
    { id: 'a/per-token', pricing: { prompt: '0.0000003', completion: '0.0000012' } },
    { id: 'b/per-million', pricing: { prompt: '0.30', completion: '1.20' } },
    { id: 'c/no-price' },
    { id: 'd/garbage', pricing: { prompt: 'free', completion: '-1' } },
  ] });
  const c = new TokenFactory({ apiKey: fake.apiKey, baseUrl: fake.url });
  await c.listModels();
  assert.deepEqual(c.pricing.get('a/per-token'), { prompt: 0.0000003, completion: 0.0000012 });
  assert.ok(Math.abs(c.pricing.get('b/per-million').prompt - 0.0000003) < 1e-15);
  assert.equal(c.pricing.has('c/no-price'), false);
  assert.equal(c.pricing.has('d/garbage'), false);
  await fake.close();
});
