// One scan from start to finish.
import { loadRepo } from './source/load.mjs';
import { parseRepoUrl, fetchHostMeta } from './source/remote.mjs';
import { scanRepo, SEVERITY_RANK } from './static/scan.mjs';
import { DEFAULT_MODELS } from './agent/nebius.mjs';
import { investigate } from './agent/investigate.mjs';
import { triage, triageCandidates } from './agent/triage.mjs';
import { verifyEvidence } from './agent/verify.mjs';
import { combineVerdict } from './agent/verdict.mjs';
import { readRecruiterMessages, matchAsksToTriggers } from './agent/vision.mjs';
import { checkIdentity } from './agent/identity.mjs';
import { makeRegistryLookup } from './agent/tools.mjs';
import { clip } from './util/text.mjs';

const str = (v, n) => clip(typeof v === 'string' ? v : v === undefined || v === null ? '' : String(v), n);
const arr = (v) => (Array.isArray(v) ? v : []);

/** Bound and type-check what the model sent before it goes into a report. */
export function normaliseModelVerdict(v) {
  if (!v || typeof v !== 'object') return null;
  return {
    verdict: str(v.verdict, 20),
    confidence: Number(v.confidence),
    headline: str(v.headline, 300),
    summary: str(v.summary, 1500),
    kill_chain: arr(v.kill_chain).slice(0, 8).map((k) => ({ trigger: str(k?.trigger, 160), steps: arr(k?.steps).slice(0, 10).map((s) => str(s, 400)), evidence: arr(k?.evidence).map(Number).filter(Number.isInteger).slice(0, 12) })),
    evidence: arr(v.evidence).slice(0, 30).map((e) => ({ path: str(e?.path, 300), start_line: Number(e?.start_line) || 0, end_line: Number(e?.end_line) || 0, quote: str(e?.quote, 1200), decoded_from: e?.decoded_from ? str(e.decoded_from, 20) : undefined, why: str(e?.why, 500) })),
    cleared: arr(v.cleared).slice(0, 100).map((c) => ({ finding_id: str(c?.finding_id, 12), reason: str(c?.reason, 400) })),
    unknowns: arr(v.unknowns).slice(0, 12).map((s) => str(s, 400)),
    next_steps: arr(v.next_steps).slice(0, 10).map((s) => str(s, 400)),
  };
}

/**
 * @param {{
 *   spec?: string, repo?: any, client?: any, models?: Partial<typeof DEFAULT_MODELS>,
 *   llm?: boolean, maxSteps?: number, images?: any[], chatText?: string, identitySearch?: Function|null,
 *   webSearch?: Function|null, offline?: boolean, triageMode?: 'auto'|'always'|'never', fetch?: typeof fetch,
 *   onEvent?: (e:any)=>void, now?: number
 * }} o
 */
export async function runScan(o) {
  const t0 = Date.now();
  const onEvent = o.onEvent ?? (() => {});
  const models = { ...DEFAULT_MODELS, ...(o.models ?? {}) };

  onEvent({ type: 'stage', name: 'load' });
  const repo = o.repo ?? await loadRepo(o.spec, { fetch: o.fetch });
  if (!o.offline && repo.kind === 'remote' && !repo.meta.host) {
    const ref = parseRepoUrl(repo.origin);
    if (ref) { const hm = await fetchHostMeta(ref, { fetch: o.fetch, now: o.now }); if (hm) repo.meta.host = hm; }
  }

  onEvent({ type: 'stage', name: 'static' });
  const scan = scanRepo(repo);
  const result = {
    tool: 'glovebox', version: '0.1.0', generatedAt: new Date(o.now ?? Date.now()).toISOString(),
    origin: repo.origin, kind: repo.kind, mode: 'static',
    repo: { stats: scan.stats, notes: repo.notes, host: repo.meta.host ?? null },
    scan: { verdict: scan.verdict, counts: scan.counts, triggers: scan.triggers, chains: scan.chains, findings: scan.findings },
    recruiter: null, identity: null, triage: null, investigation: null, final: null,
    models: null, provider: null, usage: null, errors: [], durationMs: 0,
  };

  const useLlm = o.llm !== false && o.client && o.client.apiKey;
  if (!useLlm) {
    result.final = combineVerdict({ scan });
    result.durationMs = Date.now() - t0;
    return result;
  }
  const client = o.client;
  result.mode = 'full';
  result.models = models;
  result.provider = { baseUrl: client.baseUrl, isTokenFactory: client.isTokenFactory };
  await client.listModels().catch(() => null); // prices for the cost line; not essential

  // 1. What did the sender say? (vision model for screenshots)
  let recruiter = null;
  if ((o.images?.length || (o.chatText ?? '').trim())) {
    onEvent({ type: 'stage', name: 'messages' });
    try {
      recruiter = await readRecruiterMessages({ client, model: models.vision, images: o.images ?? [], text: o.chatText ?? '' });
      if (recruiter) {
        recruiter.askedTriggers = matchAsksToTriggers(recruiter, scan.triggers);
        const ref = repo.kind === 'remote' ? parseRepoUrl(repo.origin) : null;
        if (ref && recruiter.repo_links.length) {
          const same = recruiter.repo_links.some((l) => { const r = parseRepoUrl(l); return r && r.host === ref.host && r.owner.toLowerCase() === ref.owner.toLowerCase() && r.repo.toLowerCase() === ref.repo.toLowerCase(); });
          recruiter.repoLinkMatches = same;
        }
      }
      result.recruiter = recruiter;
    } catch (err) { result.errors.push(`reading the sender's messages failed: ${err.message}`); }
  }

  // 2. Optional employer check.
  if (recruiter?.company && o.identitySearch) {
    onEvent({ type: 'stage', name: 'identity' });
    try { result.identity = await checkIdentity({ brief: recruiter, client, model: models.investigator, search: o.identitySearch }); }
    catch (err) { result.errors.push(`employer check failed: ${err.message}`); }
  }

  // 3. Cheap triage of the lower-severity signals when there are many.
  let labels = null;
  const candidates = triageCandidates(scan);
  const mode = o.triageMode ?? 'auto';
  if (mode === 'always' || (mode === 'auto' && candidates.length > 10)) {
    onEvent({ type: 'stage', name: 'triage' });
    try {
      labels = await triage({ repo, scan, client, model: models.triage, onEvent });
      result.triage = { model: models.triage, labelled: labels.size, benign: [...labels.values()].filter((l) => l.label === 'benign').length, labels: Object.fromEntries(labels) };
    } catch (err) { result.errors.push(`triage failed: ${err.message}`); }
  }

  // 4. The investigation.
  onEvent({ type: 'stage', name: 'investigate' });
  try {
    const inv = await investigate({
      repo, scan, client, model: models.investigator, maxSteps: o.maxSteps ?? 14, recruiter, triage: labels,
      registryLookup: o.offline ? null : (o.registryLookup ?? makeRegistryLookup(o.fetch)),
      webSearch: o.offline ? null : (o.webSearch ?? null), onEvent,
    });
    const model = normaliseModelVerdict(inv.verdict);
    const evidence = model ? verifyEvidence(repo, model.evidence, { decodedTexts: inv.decodedTexts }) : [];
    result.investigation = { model: models.investigator, stopReason: inv.stopReason, steps: inv.steps, toolCalls: inv.trace.length, trace: inv.trace, verdict: model, evidence };
    result.final = combineVerdict({ scan, model, evidence });
    if (!model) result.errors.push(`the model did not return a verdict (${inv.stopReason}); the result below is the static verdict`);
  } catch (err) {
    result.errors.push(`investigation failed: ${err.message}${err.hint ? ` (${err.hint})` : ''}`);
    result.final = combineVerdict({ scan });
  }

  result.usage = client.usage();
  result.durationMs = Date.now() - t0;
  return result;
}

export const EXIT_CODES = { 'no-red-flags': 0, caution: 0, suspicious: 2, malicious: 3 };

/** Static signals that are still standing after the model's review. */
export function openFindings(result, minSeverity = 'medium') {
  const cleared = new Set((result.final?.cleared ?? []).map((c) => c.id));
  return result.scan.findings.filter((f) => !cleared.has(f.id) && SEVERITY_RANK[f.severity] >= SEVERITY_RANK[minSeverity]);
}
