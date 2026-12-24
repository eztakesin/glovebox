// Benchmark: run the labelled corpus through the static pass and, when a key
// is available, through the full pipeline with one or more Token Factory
// models. The same corpus and the same scoring apply to every model.
import { CORPUS } from './corpus.mjs';
import { Repo } from '../source/repo.mjs';
import { runScan } from '../pipeline.mjs';
import { isVerified } from '../agent/verify.mjs';

const flagged = (level) => level === 'malicious' || level === 'suspicious';

function score(rows) {
  const mal = rows.filter((r) => r.label === 'malicious');
  const ben = rows.filter((r) => r.label === 'benign');
  const tp = mal.filter((r) => r.flagged).length;
  const fp = ben.filter((r) => r.flagged).length;
  return {
    cases: rows.length,
    malicious: mal.length, benign: ben.length,
    caught: tp, missed: mal.length - tp, falseAlarms: fp,
    recall: mal.length ? tp / mal.length : null,
    falseAlarmRate: ben.length ? fp / ben.length : null,
    accuracy: rows.length ? (tp + ben.length - fp) / rows.length : null,
  };
}

/**
 * @param {{client?: any, investigatorModels?: string[], models?: any, cases?: string[], maxSteps?: number, onProgress?: Function, clientFactory?: Function}} o
 */
export async function runBench(o = {}) {
  const cases = o.cases?.length ? CORPUS.filter((c) => o.cases.includes(c.id)) : CORPUS;
  const onProgress = o.onProgress ?? (() => {});

  const staticRows = [];
  for (const c of cases) {
    const res = await runScan({ repo: Repo.fromObject(c.files, c.id), llm: false, offline: true });
    staticRows.push({ id: c.id, label: c.label, blindSpot: Boolean(c.staticBlindSpot), level: res.final.level, flagged: flagged(res.final.level), signals: res.scan.findings.filter((f) => f.severity !== 'info').length });
  }
  const out = { corpus: { cases: cases.length, note: 'The corpus was written together with the static rules, so the static score shows coverage of these techniques, not accuracy in the wild. Cases marked as blind spots were added on purpose: the rules are expected to get them wrong.' }, static: { rows: staticRows, metrics: score(staticRows) }, models: [] };

  for (const model of o.investigatorModels ?? []) {
    const client = o.clientFactory ? o.clientFactory() : o.client;
    const before = client.ledger.length;
    const rows = [];
    let quotes = 0;
    let verified = 0;
    let steps = 0;
    for (const c of cases) {
      onProgress({ model, case: c.id });
      let res;
      try {
        res = await runScan({ repo: Repo.fromObject(c.files, c.id), client, models: { ...(o.models ?? {}), investigator: model }, maxSteps: o.maxSteps ?? 12, offline: true, triageMode: o.triageMode ?? 'auto' });
      } catch (err) {
        rows.push({ id: c.id, label: c.label, blindSpot: Boolean(c.staticBlindSpot), level: 'error', flagged: false, error: err.message });
        continue;
      }
      const ev = res.investigation?.evidence ?? [];
      quotes += ev.length;
      verified += ev.filter(isVerified).length;
      steps += res.investigation?.steps ?? 0;
      rows.push({ id: c.id, label: c.label, blindSpot: Boolean(c.staticBlindSpot), level: res.final.level, modelLevel: res.final.modelLevel, staticLevel: res.scan.verdict.level, flagged: flagged(res.final.level), quotes: ev.length, verifiedQuotes: ev.filter(isVerified).length, errors: res.errors });
    }
    const ledger = client.ledger.slice(before);
    const tokensIn = ledger.reduce((a, e) => a + e.prompt_tokens, 0);
    const tokensOut = ledger.reduce((a, e) => a + e.completion_tokens, 0);
    let cost = 0;
    let costKnown = ledger.length > 0;
    for (const e of ledger) { const p = client.pricing.get(e.model); if (!p) { costKnown = false; break; } cost += e.prompt_tokens * p.prompt + e.completion_tokens * p.completion; }
    out.models.push({
      model, rows, metrics: score(rows.filter((r) => r.level !== 'error')), errors: rows.filter((r) => r.level === 'error').length,
      quoteCheck: { quotes, verified, rate: quotes ? verified / quotes : null },
      avgSteps: rows.length ? steps / rows.length : 0,
      tokens: { in: tokensIn, out: tokensOut }, cost: costKnown ? cost : null, costPerRepo: costKnown && rows.length ? cost / rows.length : null,
    });
  }
  return out;
}

export function renderBench(b) {
  const pct = (x) => (x === null ? 'n/a' : `${(x * 100).toFixed(0)}%`);
  const lines = [];
  lines.push('');
  lines.push(`Glovebox benchmark: ${b.corpus.cases} labelled repositories (${b.static.metrics.malicious} malicious-pattern, ${b.static.metrics.benign} benign)`);
  lines.push('');
  lines.push('  setup                                    caught   false alarms   quotes verified   tokens in/out      cost/repo');
  const row = (name, m, extra = {}) => lines.push(`  ${name.padEnd(40)} ${`${m.caught}/${m.malicious}`.padEnd(8)} ${`${m.falseAlarms}/${m.benign}`.padEnd(14)} ${(extra.quotes ?? 'n/a').padEnd(17)} ${(extra.tokens ?? 'n/a').padEnd(18)} ${extra.cost ?? 'n/a'}`);
  row('static rules only (no model)', b.static.metrics);
  for (const m of b.models) {
    row(`+ ${m.model}`.slice(0, 40), m.metrics, {
      quotes: m.quoteCheck.rate === null ? 'n/a' : `${m.quoteCheck.verified}/${m.quoteCheck.quotes} (${pct(m.quoteCheck.rate)})`,
      tokens: `${m.tokens.in}/${m.tokens.out}`,
      cost: m.costPerRepo === null ? 'price unknown' : `$${m.costPerRepo.toFixed(4)}`,
    });
  }
  lines.push('');
  const wrong = (rows) => rows.filter((r) => (r.label === 'malicious') !== r.flagged || r.level === 'error');
  lines.push('  Where each setup is wrong:');
  lines.push(`    static rules only: ${wrong(b.static.rows).map((r) => `${r.id} (${r.label}, got ${r.level})`).join('; ') || 'nothing'}`);
  for (const m of b.models) lines.push(`    + ${m.model}: ${wrong(m.rows).map((r) => `${r.id} (${r.label}, got ${r.level}${r.error ? `: ${r.error}` : ''})`).join('; ') || 'nothing'}`);
  lines.push('');
  lines.push(`  Note: ${b.corpus.note}`);
  lines.push('');
  return lines.join('\n');
}
