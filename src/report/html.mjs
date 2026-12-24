import { clip, humanBytes } from '../util/text.mjs';
import { isVerified } from '../agent/verify.mjs';
import { openFindings } from '../pipeline.mjs';
import { defaultNextSteps, askedWhen } from './terminal.mjs';

const LABEL = { malicious: 'Malicious', suspicious: 'Suspicious', caution: 'Caution', 'no-red-flags': 'No red flags found' };

// Everything in the report that came from the repository, the sender or the
// model is escaped. The page has no scripts and loads nothing from the network.
export const esc = (s) => String(s ?? '').replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

export function renderHtml(result) {
  const f = result.final;
  const inv = result.investigation;
  const mv = inv?.verdict;
  const ev = inv?.evidence ?? [];
  const good = ev.filter(isVerified);
  const label = new Map(good.map((e, i) => [e.index, `E${i + 1}`]));
  const h = [];
  h.push(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Glovebox report</title><style>
:root{color-scheme:light dark;--bg:#fbfaf7;--fg:#1c1b19;--muted:#6b6a66;--line:#dedbd3;--card:#fff;--code:#f1efe9;--mal:#b3261e;--sus:#b26a00;--cau:#00629b;--ok:#2e6b3a}
@media(prefers-color-scheme:dark){:root{--bg:#161614;--fg:#ecebe6;--muted:#a09e97;--line:#34332f;--card:#1e1e1b;--code:#262622;--mal:#ff8a80;--sus:#ffb74d;--cau:#6fc3ff;--ok:#8bd49a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:920px;margin:0 auto;padding:32px 20px 64px}h1{font-size:15px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin:0 0 8px;font-weight:600}
h2{font-size:18px;margin:36px 0 12px}.origin{font:14px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);overflow-wrap:anywhere}
.verdict{margin:20px 0 8px;padding:20px 22px;border-radius:12px;border:1px solid var(--line);background:var(--card);border-left:8px solid var(--c)}
.verdict .lvl{font-size:30px;font-weight:700;color:var(--c);line-height:1.15}.verdict .meta{color:var(--muted);font-size:14px;margin-top:4px}.verdict p{margin:12px 0 0}
.malicious{--c:var(--mal)}.suspicious{--c:var(--sus)}.caution{--c:var(--cau)}.no-red-flags{--c:var(--ok)}
ol.chain{padding-left:22px}ol.chain>li{margin:0 0 14px}ol.chain ul{margin:6px 0 0;padding-left:18px;color:var(--fg)}
.ev{border:1px solid var(--line);border-radius:10px;background:var(--card);margin:0 0 14px;overflow:hidden}.ev header{display:flex;gap:10px;align-items:baseline;padding:10px 14px;border-bottom:1px solid var(--line);font:13px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}
.ev header b{font:600 13px ui-sans-serif,system-ui,sans-serif}.ok{color:var(--ok)}pre{margin:0;padding:12px 14px;background:var(--code);font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.ev p{margin:0;padding:10px 14px}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:600}
td.where{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}.sev{font-weight:600}.sev.critical,.sev.high{color:var(--mal)}.sev.medium{color:var(--sus)}.sev.low,.sev.info{color:var(--muted)}
ul{padding-left:20px}li{margin:4px 0}footer{margin-top:40px;color:var(--muted);font-size:13px;border-top:1px solid var(--line);padding-top:14px}.tag{display:inline-block;font-size:12px;border:1px solid var(--line);border-radius:999px;padding:1px 8px;color:var(--muted);margin-left:6px}
</style></head><body><main>`);
  h.push(`<h1>Glovebox report</h1><div class="origin">${esc(result.origin)}</div>`);
  h.push(`<section class="verdict ${esc(f.level)}"><div class="lvl">${LABEL[f.level]}</div><div class="meta">${f.confidence !== null ? `confidence ${f.confidence.toFixed(2)} · ` : ''}${f.source === 'static' ? 'static rules only, no model was used' : `static floor: ${esc(f.floor)} · model: ${esc(f.modelLevel)}`} · ${result.repo.stats.files} files, ${humanBytes(result.repo.stats.bytes)}, read into memory, nothing executed</div>`);
  if (mv?.headline) h.push(`<p><strong>${esc(mv.headline)}</strong></p>`);
  if (mv?.summary) h.push(`<p>${esc(mv.summary)}</p>`);
  if (!mv) h.push(`<p>Static pass: ${esc(result.scan.verdict.reason)}.</p>`);
  h.push('</section>');

  if (mv?.kill_chain?.length) {
    h.push('<h2>What would run</h2><ol class="chain">');
    for (const k of mv.kill_chain) {
      const refs = k.evidence.map((n) => label.get(n)).filter(Boolean);
      h.push(`<li><strong>${esc(k.trigger)}</strong><ul>${k.steps.map((s) => `<li>${esc(s)}</li>`).join('')}${refs.length ? `<li>evidence: ${refs.join(', ')}</li>` : ''}</ul></li>`);
    }
    h.push('</ol>');
  } else if (result.scan.chains.length) {
    h.push('<h2>What would run (static pass)</h2><ol class="chain">');
    for (const ch of result.scan.chains) h.push(`<li><strong>${esc(ch.when)}</strong>${ch.auto ? '<span class="tag">automatic</span>' : ''}<ul><li>${esc(clip(ch.command, 240))}</li><li>leads to ${ch.findings.map(esc).join(', ')}</li></ul></li>`);
    h.push('</ol>');
  }
  if (good.length) {
    h.push('<h2>Evidence</h2><p>Each quote was matched against the file it comes from.</p>');
    for (const e of good) {
      h.push(`<article class="ev"><header><b>${label.get(e.index)}</b><span>${esc(e.path)}:${e.start_line}${e.end_line > e.start_line ? `-${e.end_line}` : ''}</span><span class="ok">verified${e.status === 'relocated' ? ', line numbers corrected' : ''}${e.status === 'verified-decoded' ? `, decoded text ${esc(e.decoded_from)}` : ''}</span></header><pre>${esc(clip(e.quote, 1200))}</pre>${e.why ? `<p>${esc(e.why)}</p>` : ''}</article>`);
    }
  }
  const r = result.recruiter;
  if (r) {
    h.push('<h2>What the sender wrote</h2><ul>');
    h.push(`<li>${esc(r.company || 'company not stated')} · ${esc(r.role || 'role not stated')}${r.platform ? ` · via ${esc(r.platform)}` : ''}</li>`);
    for (const a of r.asks) h.push(`<li>Asks <span class="tag">${esc(a.risk)} risk</span>: ${esc(a.instruction)}</li>`);
    for (const p of r.pressure) h.push(`<li>Pressure: “${esc(p.quote)}”</li>`);
    for (const p of r.money_or_wallet) h.push(`<li>Money or wallet: “${esc(p.quote)}”</li>`);
    if (r.repoLinkMatches === false) h.push('<li>The repository link in the messages is not the repository that was scanned.</li>');
    const started = askedWhen(result);
    if (started.length) h.push(`<li>Following these instructions would start: ${started.map(esc).join('; ')}</li>`);
    h.push('</ul>');
  }
  const id = result.identity;
  if (id?.assessment) {
    h.push('<h2>Employer check</h2><ul>');
    h.push(`<li>Official site: ${esc(id.assessment.official_domain || 'not clear from the results')}</li><li>Role listed there: ${esc(id.assessment.role_listed)}</li>`);
    for (const rep of id.assessment.impersonation_reports) h.push(`<li>Impersonation warning: “${esc(rep.quote)}” <span class="origin">${esc(rep.url)}</span></li>`);
    if (id.assessment.notes) h.push(`<li>${esc(id.assessment.notes)}</li>`);
    h.push('</ul>');
  }
  if (f.cleared?.length) {
    h.push('<h2>Cleared by the model</h2><ul>');
    for (const c of f.cleared) h.push(`<li><span class="origin">${esc(c.id)} ${esc(c.rule)} ${esc(c.path)}:${c.line}</span>: ${esc(c.reason)}</li>`);
    h.push('</ul>');
  }
  const open = openFindings(result, result.mode === 'static' ? 'low' : 'medium');
  if (open.length) {
    h.push(`<h2>${result.mode === 'static' ? 'Static signals' : 'Static signals still standing'}</h2><table><thead><tr><th>Severity</th><th>Where</th><th>What</th></tr></thead><tbody>`);
    for (const s of open.slice(0, 80)) h.push(`<tr><td class="sev ${esc(s.severity)}">${esc(s.severity)}</td><td class="where">${esc(s.id)} ${esc(s.path)}:${s.line}<br>${esc(s.rule)}</td><td>${esc(s.message)}<pre>${esc(clip(s.excerpt, 320))}</pre></td></tr>`);
    h.push('</tbody></table>');
  }
  if (f.adjustments?.length) { h.push('<h2>Checks on the model</h2><ul>'); for (const a of f.adjustments) h.push(`<li>${esc(a)}</li>`); h.push('</ul>'); }
  const unknowns = [...(mv?.unknowns ?? []), ...result.repo.notes, ...result.errors];
  if (unknowns.length) { h.push('<h2>Not checked / limits</h2><ul>'); for (const u of unknowns) h.push(`<li>${esc(u)}</li>`); h.push('</ul>'); }
  h.push('<h2>Next steps</h2><ul>');
  for (const s of (mv?.next_steps?.length ? mv.next_steps : defaultNextSteps(f.level))) h.push(`<li>${esc(s)}</li>`);
  h.push('</ul>');
  h.push('<footer>');
  if (result.usage) {
    const u = result.usage;
    h.push(`Inference: ${result.provider.isTokenFactory ? 'Nebius Token Factory' : `custom endpoint ${esc(result.provider.baseUrl)}`} · ${u.calls} model calls${inv ? ` · ${inv.toolCalls} tool calls` : ''} · ${u.prompt_tokens} in / ${u.completion_tokens} out tokens${u.totalCost !== null ? ` · $${u.totalCost.toFixed(4)}` : ''} · ${(result.durationMs / 1000).toFixed(1)} s<br>`);
    h.push(u.rows.map((row) => `${esc(row.model)}: ${esc(row.stages.join(' + '))}`).join(' · '));
  } else h.push('Static pass only.');
  h.push(`<br>Generated ${esc(result.generatedAt)} by Glovebox ${esc(result.version)}. A report is an aid to judgement, not a guarantee.</footer></main></body></html>`);
  return h.join('\n');
}
