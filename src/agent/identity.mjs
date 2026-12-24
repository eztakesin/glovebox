// Optional employer check: search the public web (Tavily) for the company the
// sender claims to represent, then let the model compare the claim with the
// results. Only the company name and role are sent to the search API, never
// the name of the person who wrote to the developer.
import { IDENTITY_SYSTEM, IDENTITY_SCHEMA } from './prompts.mjs';
import { clip, normalizeForMatch } from '../util/text.mjs';

export function makeTavilySearch({ apiKey = process.env.TAVILY_API_KEY, fetch: fetchImpl = globalThis.fetch } = {}) {
  if (!apiKey) return null;
  return async (query, { maxResults = 5 } = {}) => {
    const res = await fetchImpl('https://api.tavily.com/search', {
      method: 'POST',
      headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: clip(query, 380), max_results: maxResults, search_depth: 'basic' }),
      signal: AbortSignal.timeout(30000),
    });
    if (!res.ok) throw new Error(`Tavily answered HTTP ${res.status}`);
    const j = await res.json();
    return (Array.isArray(j?.results) ? j.results : []).map((r) => ({ title: String(r.title ?? ''), url: String(r.url ?? ''), content: String(r.content ?? ''), score: Number(r.score) || 0 })).filter((r) => /^https?:\/\//.test(r.url));
  };
}

/**
 * @param {{brief:any, client:any, model:string, search:Function}} o
 */
export async function checkIdentity({ brief, client, model, search }) {
  if (!brief?.company || !search) return null;
  const company = brief.company.replace(/["\n]/g, ' ').trim();
  const role = (brief.role || '').replace(/["\n]/g, ' ').trim();
  const queries = [
    `"${company}" careers ${role}`.trim(),
    `"${company}" fake recruiter job scam impersonation warning`,
  ];
  const results = [];
  const seen = new Set();
  const errors = [];
  for (const q of queries) {
    try {
      for (const r of await search(q, { maxResults: 5 })) {
        if (seen.has(r.url)) continue;
        seen.add(r.url);
        results.push({ ...r, query: q });
      }
    } catch (err) { errors.push(`${q}: ${err.message}`); }
  }
  if (!results.length) return { company, role, queries, sources: [], assessment: null, errors };

  const listing = results.map((r, i) => `[${i + 1}] ${clip(r.title, 140)}\n${r.url}\n${clip(r.content, 700)}`).join('\n\n');
  let assessment = null;
  try {
    const j = await client.chatJson({
      model, schema: IDENTITY_SCHEMA, schemaName: 'identity_check', stage: 'identity', maxTokens: 1200,
      messages: [
        { role: 'system', content: IDENTITY_SYSTEM },
        { role: 'user', content: `Claim: the sender says they recruit for "${company}"${role ? ` for the role "${role}"` : ''}${brief.platform ? `, writing on ${brief.platform}` : ''}.\n\nSearch results:\n\n${listing}\n\nJSON schema:\n${JSON.stringify(IDENTITY_SCHEMA)}` },
      ],
    });
    const reports = [];
    for (const rep of Array.isArray(j?.impersonation_reports) ? j.impersonation_reports : []) {
      const r = results[Number(rep?.result) - 1];
      if (!r) continue; // a source that is not in the results is dropped
      const quote = String(rep.quote ?? '');
      const ok = quote.length >= 12 && normalizeForMatch(`${r.title} ${r.content}`).includes(normalizeForMatch(quote));
      reports.push({ url: r.url, title: clip(r.title, 140), quote: clip(quote, 400), quoteVerified: ok });
    }
    let domain = String(j?.official_domain ?? '').toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    // Accept the domain only if one of the results is actually on it.
    if (domain && !results.some((r) => { try { const h = new URL(r.url).hostname.toLowerCase(); return h === domain || h.endsWith(`.${domain}`); } catch { return false; } })) domain = '';
    assessment = { official_domain: domain, role_listed: ['yes', 'no', 'unknown'].includes(j?.role_listed) ? j.role_listed : 'unknown', impersonation_reports: reports.filter((r) => r.quoteVerified), notes: clip(String(j?.notes ?? ''), 500) };
  } catch (err) { errors.push(`assessment: ${err.message}`); }

  return { company, role, queries, sources: results.map((r) => ({ title: clip(r.title, 140), url: r.url })), assessment, errors };
}
