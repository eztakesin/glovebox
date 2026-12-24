import { sanitizeForTerminal as safe, clip, humanBytes } from '../util/text.mjs';
import { isVerified } from '../agent/verify.mjs';
import { openFindings } from '../pipeline.mjs';

const LABEL = { malicious: 'MALICIOUS', suspicious: 'SUSPICIOUS', caution: 'CAUTION', 'no-red-flags': 'NO RED FLAGS FOUND' };

export function renderTerminal(result, { color = true, width = 100 } = {}) {
  const c = (code, s) => (color ? `\u001b[${code}m${s}\u001b[0m` : s);
  const bold = (s) => c('1', s);
  const dim = (s) => c('2', s);
  const tone = { malicious: '1;97;41', suspicious: '1;30;43', caution: '1;30;46', 'no-red-flags': '1;30;42' };
  const sev = { critical: '1;31', high: '31', medium: '33', low: '2', info: '2' };
  const out = [];
  const wrap = (text, indent) => {
    const words = safe(text).split(/\s+/);
    const lines = [];
    let cur = '';
    for (const w of words) {
      if ((cur + ' ' + w).trim().length > width - indent.length) { lines.push(cur); cur = w; } else cur = (cur + ' ' + w).trim();
    }
    if (cur) lines.push(cur);
    return lines.map((l) => indent + l).join('\n');
  };

  const f = result.final;
  const inv = result.investigation;
  const mv = inv?.verdict;
  out.push('');
  out.push(`${bold('GLOVEBOX')}  ${safe(result.origin)}`);
  out.push(dim(`  ${result.repo.stats.files} files · ${humanBytes(result.repo.stats.bytes)} · read into memory, nothing was executed`));
  out.push('');
  out.push(`  ${c(tone[f.level], ` ${LABEL[f.level]} `)}  ${f.confidence !== null ? `confidence ${f.confidence.toFixed(2)} · ` : ''}${dim(f.source === 'static' ? 'static rules only (no model was used)' : `static floor: ${f.floor} · model: ${f.modelLevel}`)}`);
  if (mv?.headline) out.push(wrap(mv.headline, '  '));
  else out.push(wrap(`Static pass: ${result.scan.verdict.reason}.`, '  '));
  if (mv?.summary) { out.push(''); out.push(wrap(mv.summary, '  ')); }

  const ev = inv?.evidence ?? [];
  const good = ev.filter(isVerified);
  const evLabel = new Map(good.map((e, i) => [e.index, `E${i + 1}`]));

  if (mv?.kill_chain?.length) {
    out.push('', bold('  What would run'));
    mv.kill_chain.forEach((k, i) => {
      out.push(`   ${i + 1}. ${bold(safe(k.trigger))}`);
      for (const s of k.steps) out.push(wrap(`→ ${s}`, '      '));
      const refs = k.evidence.map((n) => evLabel.get(n)).filter(Boolean);
      if (refs.length) out.push(dim(`      evidence: ${refs.join(', ')}`));
    });
  } else if (result.scan.chains.length) {
    out.push('', bold('  What would run (from the static pass)'));
    result.scan.chains.forEach((ch, i) => {
      out.push(`   ${i + 1}. ${bold(safe(ch.when))}${ch.auto ? dim('  runs automatically') : ''}`);
      out.push(wrap(`→ ${ch.command}`, '      '));
      out.push(dim(`      leads to: ${ch.findings.join(', ')}`));
    });
  }

  if (good.length) {
    out.push('', bold('  Evidence') + dim('  (each quote was matched against the file)'));
    for (const e of good) {
      out.push(`   ${bold(evLabel.get(e.index))} ${safe(e.path)}:${e.start_line}${e.end_line > e.start_line ? `-${e.end_line}` : ''} ${c('32', '✓')}${e.status === 'relocated' ? dim(' (line numbers corrected)') : ''}${e.status === 'verified-decoded' ? dim(` (from decoded text ${e.decoded_from})`) : ''}`);
      for (const l of safe(clip(e.quote, 420)).split('\n').slice(0, 6)) out.push(c('36', `      │ ${l}`));
      if (e.why) out.push(wrap(e.why, '      '));
    }
  }

  const r = result.recruiter;
  if (r) {
    out.push('', bold('  What the sender wrote') + dim(r.source?.images?.length ? `  (read from ${r.source.images.length} screenshot(s) by ${safe(r.source.model)})` : ''));
    out.push(`   ${safe(r.company || 'company not stated')} · ${safe(r.role || 'role not stated')}${r.platform ? ` · via ${safe(r.platform)}` : ''}`);
    for (const a of r.asks) out.push(wrap(`${a.risk === 'high' ? c('31', '!') : '·'} asks: ${a.instruction}`, '   '));
    for (const p of r.pressure) out.push(wrap(`${c('33', '!')} pressure: "${p.quote}"`, '   '));
    for (const p of r.money_or_wallet) out.push(wrap(`${c('31', '!')} money/wallet: "${p.quote}"`, '   '));
    if (r.repoLinkMatches === false) out.push(wrap(`${c('33', '!')} the repository link in the messages is not the repository that was scanned`, '   '));
    const started = askedWhen(result);
    if (started.length) out.push(wrap(`following these instructions would start: ${started.join('; ')}`, '   '));
  }
  const id = result.identity;
  if (id) {
    out.push('', bold('  Employer check') + dim('  (web search via Tavily)'));
    if (id.assessment) {
      out.push(`   official site: ${safe(id.assessment.official_domain || 'not clear from the results')} · role listed there: ${id.assessment.role_listed}`);
      for (const rep of id.assessment.impersonation_reports) out.push(wrap(`${c('31', '!')} impersonation warning: "${rep.quote}" — ${rep.url}`, '   '));
      if (id.assessment.notes) out.push(wrap(id.assessment.notes, '   '));
    } else out.push('   no assessment (search returned nothing usable)');
  }

  if (f.cleared?.length) {
    out.push('', bold('  Cleared by the model') + dim('  (its explanation, for you to judge)'));
    for (const cl of f.cleared.slice(0, 12)) out.push(wrap(`${cl.id} ${cl.rule} ${cl.path}:${cl.line} — ${cl.reason}`, '   '));
    if (f.cleared.length > 12) out.push(dim(`   … and ${f.cleared.length - 12} more`));
  }

  const open = openFindings(result, result.mode === 'static' ? 'low' : 'medium');
  if (open.length) {
    out.push('', bold(result.mode === 'static' ? '  Static signals' : '  Static signals still standing'));
    for (const s of open.slice(0, 18)) {
      out.push(`   ${c(sev[s.severity], s.severity.padEnd(8))} ${s.id.padEnd(4)} ${safe(s.path)}:${s.line}  ${dim(s.rule)}`);
      out.push(wrap(s.message, '            '));
      if (result.mode === 'static') out.push(c('36', `            │ ${safe(clip(s.excerpt, width - 16))}`));
    }
    if (open.length > 18) out.push(dim(`   … and ${open.length - 18} more (see the JSON or HTML report)`));
  }

  const dropped = ev.filter((e) => !isVerified(e));
  if (f.adjustments?.length || dropped.length) {
    out.push('', bold('  Checks on the model'));
    for (const a of f.adjustments ?? []) out.push(wrap(`· ${a}`, '   '));
  }
  const unknowns = [...(mv?.unknowns ?? []), ...result.repo.notes, ...result.errors];
  if (unknowns.length) {
    out.push('', bold('  Not checked / limits'));
    for (const u of unknowns) out.push(wrap(`· ${u}`, '   '));
  }
  const steps = mv?.next_steps?.length ? mv.next_steps : defaultNextSteps(f.level);
  out.push('', bold('  Next steps'));
  for (const s of steps) out.push(wrap(`· ${s}`, '   '));

  out.push('');
  if (result.usage) {
    const u = result.usage;
    out.push(dim(`  ${result.provider.isTokenFactory ? 'Nebius Token Factory' : `custom endpoint ${safe(result.provider.baseUrl)}`} · ${u.calls} model calls · ${u.prompt_tokens} in / ${u.completion_tokens} out tokens${u.totalCost !== null ? ` · $${u.totalCost.toFixed(4)}` : ''} · ${inv ? `${inv.toolCalls} tool calls · ` : ''}${(result.durationMs / 1000).toFixed(1)}s`));
    for (const row of u.rows) out.push(dim(`    ${safe(row.model)}: ${row.stages.join('+')} · ${row.calls} calls · ${row.prompt_tokens}/${row.completion_tokens} tokens${row.cost !== null ? ` · $${row.cost.toFixed(4)}` : ''}`));
  } else {
    out.push(dim(`  static pass only · ${(result.durationMs / 1000).toFixed(1)}s · set NEBIUS_API_KEY to have a model read the code and explain it`));
  }
  out.push('');
  return out.join('\n');
}

/** The sender's asks, expressed as the things in this repository they would start. */
export function askedWhen(result) {
  const ids = result.recruiter?.askedTriggers ?? [];
  return [...new Set(ids.map((id) => result.scan.triggers.find((t) => t.id === id)).filter(Boolean).map((t) => `${t.when}${t.auto ? ' (automatic)' : ''}`))];
}

export function defaultNextSteps(level) {
  if (level === 'malicious' || level === 'suspicious') {
    return [
      'Do not install or run this repository on a machine that holds keys, wallets, browser profiles or work credentials.',
      'If you still want to look at it, use a disposable virtual machine with no shared folders and no logged-in accounts.',
      'Ask the sender to explain the lines quoted above. A real employer will have an answer.',
      'If you already ran it: disconnect the machine, rotate credentials from a different device, and move wallet funds to new keys.',
    ];
  }
  if (level === 'caution') {
    return [
      'Read the signals listed above before running anything.',
      'Prefer a disposable virtual machine or container for any take-home task from someone you have not verified.',
    ];
  }
  return [
    'Nothing was flagged, which is not proof of safety: dependencies are not downloaded or inspected, and a payload can be added later.',
    'A disposable virtual machine is still the right place for a stranger\'s code.',
  ];
}
