// First, cheap pass with a small fast model: label lower-severity signals so
// that the stronger model spends its tokens on the ones that matter.
import { TRIAGE_SYSTEM, TRIAGE_SCHEMA } from './prompts.mjs';
import { clipLine, clip } from '../util/text.mjs';
import { SEVERITY_RANK } from '../static/scan.mjs';

const NEVER_TRIAGE = new Set(['ai-reviewer-injection', 'hidden-unicode', 'agent-instructions']);

export function triageCandidates(scan) {
  return scan.findings.filter((f) => SEVERITY_RANK[f.severity] <= SEVERITY_RANK.medium && f.severity !== 'info' && !NEVER_TRIAGE.has(f.rule) && !f.path.startsWith('('));
}

/**
 * @returns {Promise<Map<string,{label:string,reason:string}>>}
 */
export async function triage({ repo, scan, client, model, batchSize = 12, onEvent = () => {} }) {
  const out = new Map();
  const candidates = triageCandidates(scan).slice(0, 96);
  for (let i = 0; i < candidates.length; i += batchSize) {
    const batch = candidates.slice(i, i + batchSize);
    const body = batch.map((f) => {
      const lines = repo.lines(f.path);
      const ctx = lines ? lines.slice(Math.max(0, f.line - 3), f.line + 3).map((l) => `    ${clipLine(l, 220)}`).join('\n') : `    ${clip(f.excerpt, 220)}`;
      return `${f.id} · ${f.rule} · ${f.path}:${f.line}${f.autoReach?.length ? ' · runs automatically' : ''}\n  ${f.message}\n${ctx}`;
    }).join('\n\n');
    let parsed;
    try {
      parsed = await client.chatJson({
        model, schema: TRIAGE_SCHEMA, schemaName: 'triage', stage: 'triage', maxTokens: 1500,
        messages: [{ role: 'system', content: TRIAGE_SYSTEM }, { role: 'user', content: `Signals:\n\n${body}` }],
      });
    } catch (err) {
      onEvent({ type: 'note', text: `triage skipped for ${batch.length} signals: ${err.message}` });
      continue;
    }
    const ids = new Set(batch.map((f) => f.id));
    for (const l of Array.isArray(parsed?.labels) ? parsed.labels : []) {
      if (!ids.has(String(l?.id))) continue; // the model may only label what it was shown
      const label = ['benign', 'suspicious', 'needs-context'].includes(l.label) ? l.label : 'needs-context';
      out.set(String(l.id), { label, reason: clip(String(l.reason ?? ''), 200) });
    }
    onEvent({ type: 'triage', labelled: out.size, of: candidates.length });
  }
  return out;
}
