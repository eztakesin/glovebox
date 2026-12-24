// The investigation loop: a Token Factory model with read-only tools reads the
// repository, then submits a verdict whose quotes are verified afterwards.
import { INVESTIGATOR_SYSTEM, buildBriefing } from './prompts.mjs';
import { toolDefinitions, makeToolbox } from './tools.mjs';
import { extractJson } from './nebius.mjs';
import { clip } from '../util/text.mjs';

function parseArgs(raw) {
  if (raw && typeof raw === 'object') return { ok: true, value: raw };
  const s = String(raw ?? '').trim();
  if (!s) return { ok: true, value: {} };
  try { return { ok: true, value: JSON.parse(s) }; } catch { /* try harder */ }
  const j = extractJson(s);
  return j && typeof j === 'object' ? { ok: true, value: j } : { ok: false };
}

/** Some open models write tool calls as text instead of using the tool_calls field. */
function toolCallsFromText(content, known) {
  if (!content) return [];
  const calls = [];
  const re = /<tool_call>\s*([\s\S]*?)\s*<\/tool_call>|```(?:json|tool_call)?\s*(\{[\s\S]*?"name"[\s\S]*?\})\s*```/g;
  let m;
  while ((m = re.exec(String(content)))) {
    const j = extractJson(m[1] ?? m[2]);
    const name = j?.name ?? j?.function?.name;
    if (name && known(name)) calls.push({ id: `text_${calls.length + 1}`, type: 'function', function: { name, arguments: JSON.stringify(j.arguments ?? j.parameters ?? j.function?.arguments ?? {}) } });
  }
  return calls;
}

/**
 * @param {{repo:any, scan:any, client:any, model:string, maxSteps?:number, recruiter?:any, triage?:Map<string,any>, registryLookup?:Function, webSearch?:Function, onEvent?:(e:any)=>void}} o
 */
export async function investigate(o) {
  const { repo, scan, client, model } = o;
  const maxSteps = o.maxSteps ?? 14;
  const onEvent = o.onEvent ?? (() => {});
  const toolbox = makeToolbox({ repo, scan, registryLookup: o.registryLookup, webSearch: o.webSearch });
  const tools = toolDefinitions({ registry: Boolean(o.registryLookup), webSearch: Boolean(o.webSearch) });
  const known = (name) => name === 'submit_verdict' || toolbox.has(name);

  const messages = [
    { role: 'system', content: INVESTIGATOR_SYSTEM },
    { role: 'user', content: buildBriefing({ repo, scan, recruiter: o.recruiter, triage: o.triage, maxSteps }) },
  ];
  const trace = [];
  let verdict = null;
  let stopReason = 'max-steps';
  let nudges = 0;

  for (let step = 1; step <= maxSteps + 2 && !verdict; step++) {
    const last = step > maxSteps;
    const request = (toolChoice) => client.chat({ model, messages, tools, toolChoice, stage: 'investigate', maxTokens: 4096 });
    let reply;
    try {
      reply = await request(last ? { type: 'function', function: { name: 'submit_verdict' } } : 'auto');
    } catch (err) {
      // Not every model accepts a forced tool; the reminder message is already in place.
      if (last && [400, 422].includes(err.status)) reply = await request('auto'); else throw err;
    }
    const { message, usage } = reply;
    let calls = Array.isArray(message.tool_calls) ? message.tool_calls.filter((c) => c?.function?.name) : [];
    if (!calls.length) calls = toolCallsFromText(message.content, known);
    onEvent({ type: 'model', step, tokens: usage, calls: calls.length });

    // Keep only the fields the API accepts back.
    const assistant = { role: 'assistant', content: typeof message.content === 'string' ? message.content : '' };
    if (calls.length) assistant.tool_calls = calls.map((c, i) => ({ id: c.id || `call_${step}_${i}`, type: 'function', function: { name: c.function.name, arguments: typeof c.function.arguments === 'string' ? c.function.arguments : JSON.stringify(c.function.arguments ?? {}) } }));
    messages.push(assistant);

    if (!calls.length) {
      // Plain text instead of a tool call: maybe the verdict was written as JSON.
      const j = extractJson(message.content);
      if (j && typeof j === 'object' && j.verdict && Array.isArray(j.evidence)) { verdict = j; stopReason = 'verdict-as-text'; break; }
      if (++nudges > 2) { stopReason = 'model-stopped-without-verdict'; break; }
      messages.push({ role: 'user', content: 'Continue the investigation with the tools, or call submit_verdict now. Do not answer in plain text.' });
      continue;
    }

    for (const call of assistant.tool_calls) {
      const name = call.function.name;
      const parsed = parseArgs(call.function.arguments);
      let result;
      if (!parsed.ok) result = 'The arguments were not valid JSON. Send the call again with valid JSON arguments.';
      else if (name === 'submit_verdict') {
        const v = parsed.value;
        if (!v || typeof v !== 'object' || !v.verdict) result = 'submit_verdict needs at least verdict, headline, summary and evidence.';
        else { verdict = v; stopReason = 'verdict'; result = 'received'; }
      } else if (!known(name)) result = `unknown tool: ${name}`;
      else result = await toolbox.run(name, parsed.value);
      trace.push({ step, tool: name, args: parsed.ok ? summariseArgs(parsed.value) : '(invalid JSON)', resultChars: String(result).length });
      onEvent({ type: 'tool', step, name, args: parsed.ok ? summariseArgs(parsed.value) : '(invalid JSON)', resultChars: String(result).length });
      messages.push({ role: 'tool', tool_call_id: call.id, name, content: String(result) });
    }
    if (!verdict && step === maxSteps) {
      messages.push({ role: 'user', content: 'You have used your tool rounds. Call submit_verdict now with what you have verified. List what you could not check under "unknowns".' });
    }
  }

  return { verdict, trace, stopReason, decodedTexts: toolbox.decodedTexts, steps: trace.length ? Math.max(...trace.map((t) => t.step)) : 0 };
}

function summariseArgs(a) {
  if (!a || typeof a !== 'object') return '';
  if (a.verdict) return `verdict=${a.verdict}`;
  return clip(Object.entries(a).map(([k, v]) => `${k}=${typeof v === 'string' ? clip(v, 60) : JSON.stringify(v)}`).join(' '), 140);
}
