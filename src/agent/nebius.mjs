// Client for Nebius Token Factory. Every model call in Glovebox goes through
// this file, straight to the Token Factory API (OpenAI-compatible), with no
// router or SDK in between.

export const TOKEN_FACTORY_BASE_URL = 'https://api.tokenfactory.nebius.com/v1';
export const DEFAULT_MODELS = {
  investigator: 'nvidia/Nemotron-3.5-Super-VL',
  triage: 'nvidia/Nemotron-3_5-Lightning',
  vision: 'nvidia/Nemotron-3.5-Super-VL',
};

export class TokenFactoryError extends Error {
  constructor(message, { status, body, hint } = {}) {
    super(message);
    this.name = 'TokenFactoryError';
    this.status = status;
    this.body = body;
    this.hint = hint;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class TokenFactory {
  /**
   * @param {{apiKey?: string, baseUrl?: string, fetch?: typeof fetch, timeoutMs?: number, maxRetries?: number, retryBaseMs?: number}} [o]
   */
  constructor(o = {}) {
    this.apiKey = o.apiKey ?? process.env.NEBIUS_API_KEY ?? '';
    this.baseUrl = (o.baseUrl ?? process.env.GLOVEBOX_BASE_URL ?? TOKEN_FACTORY_BASE_URL).replace(/\/+$/, '');
    this.fetch = o.fetch ?? globalThis.fetch;
    this.timeoutMs = o.timeoutMs ?? 180000;
    this.maxRetries = o.maxRetries ?? 3;
    this.retryBaseMs = o.retryBaseMs ?? 1500;
    this.ledger = [];
    this.pricing = new Map();
    this.models = null;
  }

  /** True when requests go to Nebius itself (the hackathon rule: no third-party router). */
  get isTokenFactory() {
    try { return /(^|\.)tokenfactory\.(?:[a-z0-9-]+\.)?nebius\.com$/i.test(new URL(this.baseUrl).hostname); } catch { return false; }
  }

  async request(method, path, body) {
    if (!this.apiKey) throw new TokenFactoryError('NEBIUS_API_KEY is not set', { hint: 'Create a key in the Token Factory console and put it in .env or the environment.' });
    let lastErr;
    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      let res;
      try {
        res = await this.fetch(`${this.baseUrl}${path}`, {
          method,
          headers: { Authorization: `Bearer ${this.apiKey}`, 'Content-Type': 'application/json', Accept: 'application/json' },
          body: body === undefined ? undefined : JSON.stringify(body),
          signal: AbortSignal.timeout(this.timeoutMs),
        });
      } catch (err) {
        lastErr = new TokenFactoryError(`request failed: ${err.name === 'TimeoutError' ? 'timed out' : err.message}`);
        if (attempt < this.maxRetries) { await sleep(this.retryBaseMs * 2 ** attempt); continue; }
        throw lastErr;
      }
      if (res.ok) return res.json();
      const text = await res.text().catch(() => '');
      if ((res.status === 429 || res.status >= 500) && attempt < this.maxRetries) {
        const ra = Number(res.headers.get('retry-after'));
        await sleep(Number.isFinite(ra) && ra > 0 ? Math.min(ra * 1000, 30000) : this.retryBaseMs * 2 ** attempt);
        lastErr = new TokenFactoryError(`HTTP ${res.status}`, { status: res.status, body: text });
        continue;
      }
      const hint = res.status === 401 || res.status === 403 ? 'The API key was rejected. Check NEBIUS_API_KEY.'
        : res.status === 404 ? 'The model id may be wrong or retired. Run "glovebox doctor" to list the models your key can use.'
        : res.status === 402 ? 'The account has no credit left.'
        : undefined;
      throw new TokenFactoryError(`Token Factory answered HTTP ${res.status}: ${text.slice(0, 300)}`, { status: res.status, body: text, hint });
    }
    throw lastErr;
  }

  /** GET /models?verbose=true: ids, context length and per-token prices. */
  async listModels() {
    if (this.models) return this.models;
    const j = await this.request('GET', '/models?verbose=true');
    const data = Array.isArray(j?.data) ? j.data : Array.isArray(j) ? j : [];
    this.models = data;
    for (const m of data) {
      // Prices are published per token. If a value is implausibly large for a
      // single token it is a per-million figure, so it is scaled down.
      const perToken = (v) => { const n = Number(v); return !Number.isFinite(n) || n < 0 ? NaN : n > 0.001 ? n / 1e6 : n; };
      const prompt = perToken(m?.pricing?.prompt);
      const completion = perToken(m?.pricing?.completion);
      if (Number.isFinite(prompt) && Number.isFinite(completion)) this.pricing.set(m.id, { prompt, completion });
    }
    return data;
  }

  /**
   * One chat completion.
   * @returns {Promise<{message: any, finishReason: string, usage: {prompt_tokens:number, completion_tokens:number}}>}
   */
  async chat({ model, messages, tools, toolChoice, responseFormat, temperature = 0.1, maxTokens = 4096, stage = 'chat' }) {
    const body = { model, messages, temperature, max_tokens: maxTokens };
    if (tools?.length) { body.tools = tools; body.tool_choice = toolChoice ?? 'auto'; }
    if (responseFormat) body.response_format = responseFormat;
    const t0 = Date.now();
    const j = await this.request('POST', '/chat/completions', body);
    const choice = j?.choices?.[0];
    if (!choice?.message) throw new TokenFactoryError('Token Factory returned no message', { body: JSON.stringify(j).slice(0, 300) });
    const usage = { prompt_tokens: Number(j.usage?.prompt_tokens) || 0, completion_tokens: Number(j.usage?.completion_tokens) || 0 };
    this.ledger.push({ stage, model, ...usage, ms: Date.now() - t0 });
    return { message: choice.message, finishReason: choice.finish_reason ?? '', usage };
  }

  /**
   * Ask for JSON that follows a schema. Falls back from json_schema to
   * json_object, and from there to pulling the first JSON object out of text,
   * because open models differ in what they support.
   */
  async chatJson({ model, messages, schema, schemaName = 'result', stage = 'json', maxTokens = 3000 }) {
    const attempts = [
      { type: 'json_schema', json_schema: { name: schemaName, schema, strict: true } },
      { type: 'json_object' },
      null,
    ];
    let lastErr;
    for (const responseFormat of attempts) {
      try {
        const { message } = await this.chat({ model, messages, responseFormat: responseFormat ?? undefined, stage, maxTokens, temperature: 0 });
        const parsed = extractJson(message.content);
        if (parsed !== null) return parsed;
        lastErr = new TokenFactoryError('the model did not return JSON');
      } catch (err) {
        // Only "this request shape is not supported" errors are worth another try.
        const unsupported = err instanceof TokenFactoryError && [400, 415, 422, 501].includes(err.status);
        if (!unsupported) throw err;
        lastErr = err;
      }
    }
    throw lastErr;
  }

  /** Token totals per model, with cost when Token Factory published prices for the model. */
  usage() {
    const byModel = new Map();
    for (const e of this.ledger) {
      const m = byModel.get(e.model) ?? { model: e.model, calls: 0, prompt_tokens: 0, completion_tokens: 0, ms: 0, stages: new Set() };
      m.calls++; m.prompt_tokens += e.prompt_tokens; m.completion_tokens += e.completion_tokens; m.ms += e.ms; m.stages.add(e.stage);
      byModel.set(e.model, m);
    }
    let total = 0;
    let known = byModel.size > 0;
    const rows = [...byModel.values()].map((m) => {
      const price = this.pricing.get(m.model);
      const cost = price ? m.prompt_tokens * price.prompt + m.completion_tokens * price.completion : null;
      if (cost === null) known = false; else total += cost;
      return { ...m, stages: [...m.stages], cost };
    });
    return { rows, totalCost: known ? total : null, calls: this.ledger.length, prompt_tokens: rows.reduce((a, r) => a + r.prompt_tokens, 0), completion_tokens: rows.reduce((a, r) => a + r.completion_tokens, 0) };
  }
}

/** Pull a JSON value out of model text (handles code fences and reasoning blocks). */
export function extractJson(content) {
  if (content === null || content === undefined) return null;
  if (typeof content === 'object') {
    if (Array.isArray(content)) content = content.map((p) => (typeof p === 'string' ? p : p?.text ?? '')).join('');
    else return content;
  }
  let s = String(content).replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
  const fence = /```(?:json)?\s*([\s\S]*?)```/i.exec(s);
  if (fence) s = fence[1].trim();
  try { return JSON.parse(s); } catch { /* try to find an object */ }
  const start = s.search(/[{[]/);
  if (start < 0) return null;
  const open = s[start];
  const close = open === '{' ? '}' : ']';
  let depth = 0;
  let inStr = false;
  for (let i = start; i < s.length; i++) {
    const c = s[i];
    if (inStr) { if (c === '\\') i++; else if (c === '"') inStr = false; continue; }
    if (c === '"') inStr = true;
    else if (c === open) depth++;
    else if (c === close && --depth === 0) {
      try { return JSON.parse(s.slice(start, i + 1)); } catch { return null; }
    }
  }
  return null;
}
