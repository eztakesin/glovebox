import { clip, humanBytes } from '../util/text.mjs';
import { isVerified } from '../agent/verify.mjs';
import { openFindings } from '../pipeline.mjs';
import { defaultNextSteps, askedWhen } from './terminal.mjs';

const LABEL = { malicious: 'MALICIOUS', suspicious: 'SUSPICIOUS', caution: 'CAUTION', 'no-red-flags': 'NO RED FLAGS FOUND' };

// Repository text is untrusted: keep it from forming links, HTML or headings.
const md = (s) => String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '').replace(/([\\`*_{}\[\]<>#|!])/g, '\\$1').replace(/\r?\n/g, ' ');
function fence(text) {
  const body = String(text).replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '');
  const longest = Math.max(2, ...(body.match(/`+/g) || []).map((r) => r.length));
  const ticks = '`'.repeat(longest + 1);
  return `${ticks}text\n${body}\n${ticks}`;
}

export function renderMarkdown(result) {
  const f = result.final;
  const inv = result.investigation;
  const mv = inv?.verdict;
  const o = [];
  o.push(`# Glovebox report: ${LABEL[f.level]}`);
  o.push('');
  o.push(`- Repository: ${md(result.origin)}`);
  o.push(`- Scanned: ${result.generatedAt} · ${result.repo.stats.files} files · ${humanBytes(result.repo.stats.bytes)} · read into memory, nothing executed`);
  o.push(`- Verdict: **${LABEL[f.level]}**${f.confidence !== null ? ` (confidence ${f.confidence.toFixed(2)})` : ''} · ${f.source === 'static' ? 'static rules only' : `static floor "${f.floor}", model "${f.modelLevel}"`}`);
  o.push('');
  if (mv?.headline) o.push(`**${md(mv.headline)}**`, '');
  if (mv?.summary) o.push(md(mv.summary), '');
  if (!mv) o.push(`Static pass: ${md(result.scan.verdict.reason)}.`, '');

  const ev = inv?.evidence ?? [];
  const good = ev.filter(isVerified);
  const label = new Map(good.map((e, i) => [e.index, `E${i + 1}`]));

  if (mv?.kill_chain?.length) {
    o.push('## What would run', '');
    mv.kill_chain.forEach((k, i) => {
      o.push(`${i + 1}. **${md(k.trigger)}**`);
      for (const s of k.steps) o.push(`   - ${md(s)}`);
      const refs = k.evidence.map((n) => label.get(n)).filter(Boolean);
      if (refs.length) o.push(`   - evidence: ${refs.join(', ')}`);
    });
    o.push('');
  } else if (result.scan.chains.length) {
    o.push('## What would run (static pass)', '');
    result.scan.chains.forEach((ch, i) => o.push(`${i + 1}. **${md(ch.when)}**${ch.auto ? ' (automatic)' : ''}: ${md(clip(ch.command, 200))} → ${ch.findings.join(', ')}`));
    o.push('');
  }
  if (good.length) {
    o.push('## Evidence', '', 'Each quote below was matched against the file it comes from.', '');
    for (const e of good) {
      o.push(`### ${label.get(e.index)} · ${md(e.path)}:${e.start_line}${e.end_line > e.start_line ? `-${e.end_line}` : ''}${e.status === 'verified-decoded' ? ` (decoded text ${md(e.decoded_from)})` : ''}`, '');
      o.push(fence(clip(e.quote, 1000)), '');
      if (e.why) o.push(md(e.why), '');
    }
  }
  const r = result.recruiter;
  if (r) {
    o.push('## What the sender wrote', '');
    o.push(`- Company: ${md(r.company || 'not stated')} · Role: ${md(r.role || 'not stated')}${r.platform ? ` · Platform: ${md(r.platform)}` : ''}`);
    for (const a of r.asks) o.push(`- Asks (${a.risk} risk): ${md(a.instruction)}`);
    for (const p of r.pressure) o.push(`- Pressure: "${md(p.quote)}"`);
    for (const p of r.money_or_wallet) o.push(`- Money or wallet: "${md(p.quote)}"`);
    if (r.repoLinkMatches === false) o.push('- The repository link in the messages is not the repository that was scanned.');
    const started = askedWhen(result);
    if (started.length) o.push(`- Following these instructions would start: ${started.map(md).join('; ')}`);
    o.push('');
  }
  const id = result.identity;
  if (id?.assessment) {
    o.push('## Employer check', '');
    o.push(`- Official site: ${md(id.assessment.official_domain || 'not clear from the results')}`);
    o.push(`- Role listed there: ${id.assessment.role_listed}`);
    for (const rep of id.assessment.impersonation_reports) o.push(`- Impersonation warning: "${md(rep.quote)}" (${md(rep.url)})`);
    if (id.assessment.notes) o.push(`- ${md(id.assessment.notes)}`);
    o.push('');
  }
  if (f.cleared?.length) {
    o.push('## Cleared by the model', '');
    for (const c of f.cleared) o.push(`- ${c.id} \`${c.rule}\` ${md(c.path)}:${c.line}: ${md(c.reason)}`);
    o.push('');
  }
  const open = openFindings(result, result.mode === 'static' ? 'low' : 'medium');
  if (open.length) {
    o.push(result.mode === 'static' ? '## Static signals' : '## Static signals still standing', '');
    o.push('| Severity | Id | Where | Rule | What |', '| --- | --- | --- | --- | --- |');
    for (const s of open.slice(0, 60)) o.push(`| ${s.severity} | ${s.id} | ${md(s.path)}:${s.line} | ${s.rule} | ${md(s.message)} |`);
    o.push('');
  }
  if (f.adjustments?.length) { o.push('## Checks on the model', ''); for (const a of f.adjustments) o.push(`- ${md(a)}`); o.push(''); }
  const unknowns = [...(mv?.unknowns ?? []), ...result.repo.notes, ...result.errors];
  if (unknowns.length) { o.push('## Not checked / limits', ''); for (const u of unknowns) o.push(`- ${md(u)}`); o.push(''); }
  o.push('## Next steps', '');
  for (const s of (mv?.next_steps?.length ? mv.next_steps : defaultNextSteps(f.level))) o.push(`- ${md(s)}`);
  o.push('');
  if (result.usage) {
    const u = result.usage;
    o.push('## Run', '');
    o.push(`- Inference: ${result.provider.isTokenFactory ? 'Nebius Token Factory' : `custom endpoint ${md(result.provider.baseUrl)}`}`);
    for (const row of u.rows) o.push(`- ${md(row.model)}: ${row.stages.join(' + ')} · ${row.calls} calls · ${row.prompt_tokens} in / ${row.completion_tokens} out${row.cost !== null ? ` · $${row.cost.toFixed(4)}` : ''}`);
    o.push(`- Total: ${u.calls} model calls${inv ? `, ${inv.toolCalls} tool calls` : ''}${u.totalCost !== null ? `, $${u.totalCost.toFixed(4)}` : ''}, ${(result.durationMs / 1000).toFixed(1)} s`);
    o.push('');
  }
  return o.join('\n');
}
