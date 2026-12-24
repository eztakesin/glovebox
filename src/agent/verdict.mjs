// Combine the deterministic floor from the static pass with the model's
// verdict. The model can raise the level, and can clear static signals it has
// read, but it cannot argue the result below what unexplained signals support.
import { staticVerdict, VERDICT_RANK, SEVERITY_RANK } from '../static/scan.mjs';
import { isVerified } from './verify.mjs';

const LEVELS = ['no-red-flags', 'caution', 'suspicious', 'malicious'];
// Signals that exist to manipulate a reviewer cannot be waved away by one.
export const NEVER_CLEAR = new Set(['ai-reviewer-injection', 'hidden-unicode', 'agent-instructions']);

const maxLevel = (a, b) => (VERDICT_RANK[a] >= VERDICT_RANK[b] ? a : b);

/**
 * @param {{scan:any, model?:any, evidence?:any[]}} o
 */
export function combineVerdict({ scan, model, evidence = [] }) {
  const adjustments = [];
  if (!model) {
    return { level: scan.verdict.level, source: 'static', confidence: null, floor: scan.verdict.level, floorReason: scan.verdict.reason, modelLevel: null, cleared: [], adjustments };
  }

  const byId = new Map(scan.findings.map((f) => [f.id, f]));
  const cleared = [];
  const clearedIds = new Set();
  for (const c of Array.isArray(model.cleared) ? model.cleared : []) {
    const f = byId.get(String(c?.finding_id));
    if (!f) continue;
    if (NEVER_CLEAR.has(f.rule)) { adjustments.push(`The model tried to clear ${f.id} (${f.rule}); signals of this kind stay in the result.`); continue; }
    if (!String(c.reason ?? '').trim()) { adjustments.push(`${f.id} was cleared without a reason, so it stays.`); continue; }
    clearedIds.add(f.id);
    cleared.push({ id: f.id, rule: f.rule, severity: f.severity, path: f.path, line: f.line, reason: String(c.reason) });
  }

  let floor = staticVerdict(scan.findings, scan.chains, clearedIds).level;
  let floorReason = staticVerdict(scan.findings, scan.chains, clearedIds).reason;
  if (cleared.some((c) => SEVERITY_RANK[c.severity] >= SEVERITY_RANK.critical) && VERDICT_RANK[floor] < VERDICT_RANK.caution) {
    floor = 'caution';
    floorReason = 'a critical static signal was cleared by the model; review that explanation yourself';
  }
  if (scan.findings.some((f) => NEVER_CLEAR.has(f.rule) && SEVERITY_RANK[f.severity] >= SEVERITY_RANK.high) && VERDICT_RANK[floor] < VERDICT_RANK.suspicious) {
    floor = 'suspicious';
    floorReason = 'the repository contains text or characters meant to mislead a reviewer';
  }

  let modelLevel = LEVELS.includes(model.verdict) ? model.verdict : 'suspicious';
  if (!LEVELS.includes(model.verdict)) adjustments.push(`The model returned an unknown verdict "${String(model.verdict)}"; treated as suspicious.`);
  const verified = evidence.filter(isVerified).length;
  const unverified = evidence.length - verified;
  let adjusted = modelLevel;
  if (verified === 0 && VERDICT_RANK[modelLevel] > VERDICT_RANK[floor] + 1) {
    adjusted = LEVELS[VERDICT_RANK[floor] + 1];
    adjustments.push(`The model said "${modelLevel}" but none of its quotes could be matched to the files, so its level was limited to "${adjusted}".`);
  } else if (modelLevel === 'malicious' && verified === 0 && floor !== 'malicious') {
    adjusted = 'suspicious';
    adjustments.push('The model said "malicious" without any verifiable quote; limited to "suspicious".');
  }
  if (unverified > 0) adjustments.push(`${unverified} of the model's ${evidence.length} quotes did not match the files and were left out of the evidence.`);

  const level = maxLevel(floor, adjusted);
  if (VERDICT_RANK[level] > VERDICT_RANK[modelLevel]) adjustments.push(`The static floor ("${floor}": ${floorReason}) is higher than the model's verdict ("${modelLevel}"), so the floor stands.`);

  let confidence = Number(model.confidence);
  if (!Number.isFinite(confidence)) confidence = 0.5;
  confidence = Math.max(0, Math.min(1, confidence));
  if (level !== modelLevel || unverified > verified) confidence = Math.min(confidence, 0.6);

  return { level, source: 'static+model', confidence, floor, floorReason, modelLevel, cleared, adjustments, verifiedQuotes: verified, unverifiedQuotes: unverified };
}
