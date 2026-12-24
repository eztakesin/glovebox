// Turn a repository URL into an archive download. The archive is read into
// memory; `git clone` is never used, so no checkout, hooks or submodules exist
// on the developer's machine at any point.

const UA = 'glovebox-audit';

/**
 * @returns {{host:'github'|'gitlab'|'bitbucket', owner:string, repo:string, ref:string|null}|null}
 */
export function parseRepoUrl(url) {
  let u;
  try { u = new URL(url); } catch { return null; }
  const host = u.hostname.toLowerCase().replace(/^www\./, '');
  const parts = u.pathname.replace(/\.git$/, '').split('/').filter(Boolean);
  if (host === 'github.com' && parts.length >= 2) {
    let ref = null;
    if ((parts[2] === 'tree' || parts[2] === 'commit' || parts[2] === 'blob') && parts[3]) ref = decodeURIComponent(parts[3]);
    return { host: 'github', owner: parts[0], repo: parts[1], ref };
  }
  if (host === 'gitlab.com' && parts.length >= 2) {
    const dash = parts.indexOf('-');
    const projectParts = dash > 0 ? parts.slice(0, dash) : parts;
    let ref = null;
    if (dash > 0 && parts[dash + 1] === 'tree' && parts[dash + 2]) ref = decodeURIComponent(parts[dash + 2]);
    return { host: 'gitlab', owner: projectParts.slice(0, -1).join('/'), repo: projectParts[projectParts.length - 1], ref };
  }
  if (host === 'bitbucket.org' && parts.length >= 2) {
    let ref = null;
    if (parts[2] === 'src' && parts[3]) ref = decodeURIComponent(parts[3]);
    return { host: 'bitbucket', owner: parts[0], repo: parts[1], ref };
  }
  return null;
}

export function archiveUrlFor(ref) {
  const safe = (s) => encodeURIComponent(s);
  if (ref.host === 'github') {
    return `https://api.github.com/repos/${safe(ref.owner)}/${safe(ref.repo)}/tarball${ref.ref ? `/${safe(ref.ref)}` : ''}`;
  }
  if (ref.host === 'gitlab') {
    const project = safe(`${ref.owner}/${ref.repo}`);
    return `https://gitlab.com/api/v4/projects/${project}/repository/archive.tar.gz${ref.ref ? `?sha=${safe(ref.ref)}` : ''}`;
  }
  if (ref.host === 'bitbucket') {
    return `https://bitbucket.org/${safe(ref.owner)}/${safe(ref.repo)}/get/${safe(ref.ref || 'HEAD')}.tar.gz`;
  }
  throw new Error(`unsupported host: ${ref.host}`);
}

export async function fetchRemoteArchive(ref, opts = {}) {
  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const maxBytes = opts.maxArchiveBytes ?? 200 * 1024 * 1024;
  const archiveUrl = archiveUrlFor(ref);
  // Only GitHub's API wants its own media type; the other hosts get a neutral header.
  const headers = { 'User-Agent': UA, Accept: ref.host === 'github' ? 'application/vnd.github+json' : '*/*' };
  if (ref.host === 'github' && process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  // Hosts build archives on demand and sometimes answer 429/5xx while one is being prepared.
  const retryDelayMs = opts.retryDelayMs ?? 1500;
  let res;
  for (let attempt = 0; ; attempt++) {
    res = await fetchImpl(archiveUrl, { headers, redirect: 'follow', signal: AbortSignal.timeout(opts.timeoutMs ?? 120000) });
    if (res.ok || attempt >= 2 || ![429, 500, 502, 503, 504].includes(res.status)) break;
    try { await res.body?.cancel(); } catch { /* nothing to release */ }
    await new Promise((resolve) => setTimeout(resolve, retryDelayMs * (attempt + 1)));
  }
  if (!res.ok) {
    // Seen live: gitlab.com answers 406 once a project's archive has been requested a few times within a minute.
    if (ref.host === 'gitlab' && res.status === 406) {
      throw new Error('GitLab refused the archive download (HTTP 406). It allows only a few archive downloads per minute for each project: wait a minute and try again, or download the archive yourself and pass the .tar.gz file.');
    }
    throw new Error(`could not download the repository archive (HTTP ${res.status}). Private repositories need a token; you can also download the archive yourself and pass the .tar.gz file.`);
  }
  const declared = Number(res.headers.get('content-length') || 0);
  if (declared > maxBytes) throw new Error('repository archive is larger than the size limit');
  const chunks = [];
  let total = 0;
  for await (const chunk of res.body) {
    total += chunk.length;
    if (total > maxBytes) throw new Error('repository archive is larger than the size limit');
    chunks.push(Buffer.from(chunk));
  }
  return { buffer: Buffer.concat(chunks), archiveUrl };
}

/**
 * Public facts about a GitHub repository and its owner. New repositories and
 * new accounts are a common trait of lure repositories.
 */
export async function fetchHostMeta(ref, opts = {}) {
  if (ref.host !== 'github') return null;
  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const headers = { 'User-Agent': UA, Accept: 'application/vnd.github+json' };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const get = async (url) => {
    const res = await fetchImpl(url, { headers, signal: AbortSignal.timeout(opts.timeoutMs ?? 20000) });
    if (!res.ok) return null;
    return res.json();
  };
  const now = opts.now ?? Date.now();
  const days = (iso) => (iso ? Math.floor((now - Date.parse(iso)) / 86400000) : null);
  try {
    const repo = await get(`https://api.github.com/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}`);
    if (!repo) return null;
    const owner = await get(`https://api.github.com/users/${encodeURIComponent(ref.owner)}`);
    return {
      repoAgeDays: days(repo.created_at),
      lastPushDays: days(repo.pushed_at),
      stars: repo.stargazers_count ?? null,
      forks: repo.forks_count ?? null,
      isFork: Boolean(repo.fork),
      ownerType: repo.owner?.type ?? null,
      ownerAgeDays: owner ? days(owner.created_at) : null,
      ownerPublicRepos: owner?.public_repos ?? null,
      ownerFollowers: owner?.followers ?? null,
    };
  } catch {
    return null;
  }
}
