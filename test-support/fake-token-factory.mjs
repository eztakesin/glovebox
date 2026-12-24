// A stand-in for the Token Factory HTTP API, for offline tests. It speaks the
// same OpenAI-compatible shapes: GET /v1/models?verbose=true and
// POST /v1/chat/completions.
import http from 'node:http';

export const FAKE_MODELS = [
  { id: 'nvidia/Nemotron-3.5-Super-VL', object: 'model', context_length: 262144, architecture: { modality: 'text+image->text' }, pricing: { prompt: '0.0000003', completion: '0.0000012' } },
  { id: 'nvidia/Nemotron-3_5-Lightning', object: 'model', context_length: 131072, architecture: { modality: 'text->text' }, pricing: { prompt: '0.00000005', completion: '0.0000002' } },
];

export async function startFakeTokenFactory(handler, { models = FAKE_MODELS, apiKey = 'test-key' } = {}) {
  const requests = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', async () => {
      const send = (status, obj, headers = {}) => { res.writeHead(status, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(obj)); };
      if (req.headers.authorization !== `Bearer ${apiKey}`) return send(401, { error: 'invalid api key' });
      if (req.method === 'GET' && req.url.startsWith('/v1/models')) {
        requests.push({ method: 'GET', url: req.url });
        return send(200, { object: 'list', data: models });
      }
      if (req.method === 'POST' && req.url === '/v1/chat/completions') {
        const body = JSON.parse(raw);
        const entry = { method: 'POST', url: req.url, body };
        requests.push(entry);
        try {
          const r = await handler(body, { n: requests.filter((x) => x.method === 'POST').length, requests });
          if (r?.status) return send(r.status, r.body ?? { error: 'error' }, r.headers ?? {});
          return send(200, { id: 'cmpl-test', object: 'chat.completion', model: body.model, choices: [{ index: 0, finish_reason: r.message?.tool_calls ? 'tool_calls' : 'stop', message: r.message }], usage: r.usage ?? { prompt_tokens: 1000, completion_tokens: 100 } });
        } catch (err) {
          return send(500, { error: String(err?.message ?? err) });
        }
      }
      return send(404, { error: 'not found' });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  server.unref(); // a failed assertion must not leave the test process hanging
  const { port } = server.address();
  return { url: `http://127.0.0.1:${port}/v1`, apiKey, requests, chatBodies: () => requests.filter((r) => r.method === 'POST').map((r) => r.body), close: () => new Promise((r) => server.close(r)) };
}

let callSeq = 0;
export const toolCall = (name, args) => ({ message: { role: 'assistant', content: null, tool_calls: [{ id: `call_${++callSeq}`, type: 'function', function: { name, arguments: JSON.stringify(args) } }] } });
export const text = (content) => ({ message: { role: 'assistant', content } });

const stageOf = (body) => {
  const sys = String(body.messages?.[0]?.content ?? '');
  if (sys.startsWith('You are Glovebox')) return 'investigate';
  if (sys.startsWith('You label static-analysis signals')) return 'triage';
  if (sys.startsWith('You read messages that a recruiter')) return 'recruiter';
  if (sys.startsWith('You compare what a recruiter claimed')) return 'identity';
  return 'other';
};

/**
 * Route requests by stage. `investigate` may be an array of steps (each a
 * response or a function of the request body) played in order.
 */
export function router(stages) {
  const counters = {};
  return (body, ctx) => {
    const stage = stageOf(body);
    const h = stages[stage];
    if (!h) throw new Error(`no fake handler for stage ${stage}`);
    const i = (counters[stage] = (counters[stage] ?? 0) + 1) - 1;
    if (Array.isArray(h)) {
      const step = h[Math.min(i, h.length - 1)];
      return typeof step === 'function' ? step(body, ctx) : step;
    }
    return typeof h === 'function' ? h(body, ctx, i) : h;
  };
}

export const lastToolResult = (body) => [...body.messages].reverse().find((m) => m.role === 'tool')?.content ?? '';
export const briefing = (body) => String(body.messages?.[1]?.content ?? '');
