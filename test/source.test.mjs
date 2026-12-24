import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { buildTar, parseTar } from '../src/source/tar.mjs';
import { loadArchiveBuffer, loadDirectory, loadRepo } from '../src/source/load.mjs';
import { parseRepoUrl, archiveUrlFor, fetchRemoteArchive, fetchHostMeta } from '../src/source/remote.mjs';
import { normalizePath, Repo } from '../src/source/repo.mjs';

test('tar: round trip, long names and truncation', () => {
  const long = `${'deep/'.repeat(30)}file.js`;
  const tar = buildTar([{ path: 'a.txt', data: 'hello' }, { path: long, data: 'x'.repeat(2000) }, { path: 'link', type: 'symlink', linkname: '../outside' }]);
  const { entries } = parseTar(tar, { maxFileBytes: 1000 });
  assert.deepEqual(entries.map((e) => e.path), ['a.txt', long, 'link']);
  assert.equal(entries[0].data.toString(), 'hello');
  assert.equal(entries[1].size, 2000);
  assert.equal(entries[1].data.length, 1000);
  assert.equal(entries[1].truncated, true);
  assert.equal(entries[2].type, 'symlink');
  assert.equal(entries[2].linkname, '../outside');
});

test('tar: pax path records override the header name', () => {
  const record = (k, v) => { const body = ` ${k}=${v}\n`; let len = body.length + 1; while (String(len).length + body.length !== len) len = String(len).length + body.length; return `${len}${body}`; };
  const pax = Buffer.from(record('path', 'very/long/pax/name.js'));
  const base = buildTar([{ path: 'PaxHeader', data: pax }, { path: 'short.js', data: 'code' }]);
  base[156] = 'x'.charCodeAt(0); // mark the first entry as a pax extended header
  const { entries } = parseTar(base);
  assert.deepEqual(entries.map((e) => e.path), ['very/long/pax/name.js']);
});

test('tar: a cut-off archive is reported, not thrown', () => {
  const tar = buildTar([{ path: 'a.txt', data: 'x'.repeat(5000) }]);
  const { entries, notes } = parseTar(tar.subarray(0, 1024));
  assert.equal(entries.length, 0);
  assert.match(notes[0], /ended in the middle/);
});

test('archive: host-style wrapper folder is stripped, .git objects are skipped, hooks are kept', async () => {
  const tar = buildTar([
    { path: 'repo-abc123/package.json', data: '{}' },
    { path: 'repo-abc123/.git/config', data: '[core]\n' },
    { path: 'repo-abc123/.git/hooks/post-checkout', data: '#!/bin/sh\n' },
    { path: 'repo-abc123/.git/objects/ab/cdef', data: 'blob' },
    { path: 'repo-abc123/src/index.js', data: 'x' },
  ]);
  const repo = await loadArchiveBuffer(zlib.gzipSync(tar), { origin: 't' });
  assert.deepEqual(repo.paths(), ['.git/config', '.git/hooks/post-checkout', 'package.json', 'src/index.js']);
});

test('archive: entries that try to leave the root are ignored and counted', async () => {
  const tar = buildTar([{ path: 'ok/readme.md', data: 'x' }, { path: 'ok/../../etc/passwd', data: 'x' }, { path: '/abs/file', data: 'x' }]);
  const repo = await loadArchiveBuffer(tar, { origin: 't', stripComponents: 0 });
  assert.deepEqual(repo.paths(), ['ok/readme.md']);
  assert.equal(repo.meta.unsafePaths, 2);
  assert.equal(normalizePath('a/./b//c'), 'a/b/c');
  assert.equal(normalizePath('C:\\Users\\x'), null);
});

test('archive: a decompression bomb is refused', async () => {
  const bomb = zlib.gzipSync(Buffer.alloc(8 * 1024 * 1024, 0));
  assert.ok(bomb.length < 20000, 'a few kilobytes that inflate to megabytes');
  await assert.rejects(loadArchiveBuffer(bomb, { origin: 'bomb', maxInflatedBytes: 1024 * 1024 }), /expands beyond the size limit/);
});

test('directory: links are recorded but never followed; git internals are skipped', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'gb-dir-'));
  const secret = await fs.mkdtemp(path.join(os.tmpdir(), 'gb-secret-'));
  await fs.writeFile(path.join(secret, 'key'), 'TOP-SECRET');
  await fs.mkdir(path.join(dir, 'src'));
  await fs.mkdir(path.join(dir, '.git/objects/aa'), { recursive: true });
  await fs.mkdir(path.join(dir, '.git/hooks'), { recursive: true });
  await fs.writeFile(path.join(dir, 'src/a.js'), 'console.log(1)\n');
  await fs.writeFile(path.join(dir, '.git/objects/aa/bb'), 'object');
  await fs.writeFile(path.join(dir, '.git/config'), '[core]\n');
  await fs.writeFile(path.join(dir, '.git/hooks/pre-commit'), '#!/bin/sh\n');
  await fs.symlink(secret, path.join(dir, 'vendor'));
  await fs.symlink(path.join(secret, 'key'), path.join(dir, 'src/key'));
  const repo = await loadDirectory(dir);
  assert.deepEqual(repo.paths(), ['.git/config', '.git/hooks/pre-commit', 'src/a.js', 'src/key', 'vendor']);
  assert.equal(repo.get('vendor').type, 'symlink');
  assert.equal(repo.text('src/key'), null, 'the link target is not read');
  assert.ok(![...repo.files.values()].some((f) => f.data.toString().includes('TOP-SECRET')));
  await fs.rm(dir, { recursive: true });
  await fs.rm(secret, { recursive: true });
});

test('loadRepo: rejects inputs it cannot read without running them', async () => {
  await assert.rejects(loadRepo('/definitely/not/here'), /not found/);
  const f = path.join(os.tmpdir(), `gb-${Date.now()}.zip`);
  await fs.writeFile(f, 'PK');
  await assert.rejects(loadRepo(f), /unsupported input/);
  await fs.rm(f);
});

test('remote: repository URLs map to archive downloads', () => {
  assert.deepEqual(parseRepoUrl('https://github.com/acme/takehome'), { host: 'github', owner: 'acme', repo: 'takehome', ref: null });
  assert.deepEqual(parseRepoUrl('https://github.com/acme/takehome.git'), { host: 'github', owner: 'acme', repo: 'takehome', ref: null });
  assert.equal(parseRepoUrl('https://github.com/acme/takehome/tree/dev').ref, 'dev');
  assert.deepEqual(parseRepoUrl('https://gitlab.com/group/sub/proj/-/tree/main'), { host: 'gitlab', owner: 'group/sub', repo: 'proj', ref: 'main' });
  assert.equal(parseRepoUrl('https://bitbucket.org/ws/repo/src/feature').ref, 'feature');
  assert.equal(parseRepoUrl('https://example.com/x/y'), null);
  assert.equal(parseRepoUrl('not a url'), null);
  assert.equal(archiveUrlFor({ host: 'github', owner: 'acme', repo: 'takehome', ref: null }), 'https://api.github.com/repos/acme/takehome/tarball');
  assert.equal(archiveUrlFor({ host: 'github', owner: 'acme', repo: 'takehome', ref: 'dev' }), 'https://api.github.com/repos/acme/takehome/tarball/dev');
  assert.equal(archiveUrlFor({ host: 'gitlab', owner: 'group/sub', repo: 'proj', ref: 'main' }), 'https://gitlab.com/api/v4/projects/group%2Fsub%2Fproj/repository/archive.tar.gz?sha=main');
  assert.equal(archiveUrlFor({ host: 'bitbucket', owner: 'ws', repo: 'repo', ref: null }), 'https://bitbucket.org/ws/repo/get/HEAD.tar.gz');
});

test('remote: the archive is downloaded with a size cap and loaded in memory', async () => {
  const gz = zlib.gzipSync(buildTar([{ path: 'acme-takehome-1a2b3c/package.json', data: '{"name":"x"}' }]));
  const calls = [];
  const fakeFetch = async (url, init) => { calls.push({ url, init }); return new Response(gz, { status: 200, headers: { 'content-length': String(gz.length) } }); };
  const repo = await loadRepo('https://github.com/acme/takehome', { fetch: fakeFetch });
  assert.equal(calls[0].url, 'https://api.github.com/repos/acme/takehome/tarball');
  assert.equal(calls[0].init.headers['User-Agent'], 'glovebox-audit');
  assert.deepEqual(repo.paths(), ['package.json']);
  assert.equal(repo.kind, 'remote');
  await assert.rejects(fetchRemoteArchive({ host: 'github', owner: 'a', repo: 'b', ref: null }, { fetch: fakeFetch, maxArchiveBytes: 10 }), /larger than the size limit/);
  await assert.rejects(fetchRemoteArchive({ host: 'github', owner: 'a', repo: 'b', ref: null }, { fetch: async () => new Response('no', { status: 404 }) }), /HTTP 404/);
});

test('remote: a host that is still preparing the archive is asked again; a refusal is not, and GitLab\'s limit is explained', async () => {
  const gz = zlib.gzipSync(buildTar([{ path: 'proj-main/README.md', data: 'hi' }]));
  const seen = [];
  const flaky = async (url, init) => { seen.push(init.headers.Accept); return seen.length < 3 ? new Response('wait', { status: seen.length === 1 ? 429 : 503 }) : new Response(gz, { status: 200 }); };
  const got = await fetchRemoteArchive({ host: 'gitlab', owner: 'group', repo: 'proj', ref: null }, { fetch: flaky, retryDelayMs: 1 });
  assert.equal(got.buffer.length, gz.length);
  assert.deepEqual(seen, ['*/*', '*/*', '*/*'], 'GitLab and Bitbucket get a neutral Accept header');
  let tries = 0;
  await assert.rejects(fetchRemoteArchive({ host: 'bitbucket', owner: 'a', repo: 'b', ref: null }, { fetch: async () => { tries++; return new Response('no', { status: 503 }); }, retryDelayMs: 1 }), /HTTP 503/);
  assert.equal(tries, 3, 'gives up after three attempts');
  tries = 0;
  await assert.rejects(fetchRemoteArchive({ host: 'github', owner: 'a', repo: 'b', ref: null }, { fetch: async () => { tries++; return new Response('no', { status: 404 }); }, retryDelayMs: 1 }), /HTTP 404/);
  assert.equal(tries, 1, 'a missing or private repository is not retried');
  tries = 0;
  await assert.rejects(fetchRemoteArchive({ host: 'gitlab', owner: 'a', repo: 'b', ref: null }, { fetch: async () => { tries++; return new Response('{"message":"406 Not Acceptable"}', { status: 406 }); }, retryDelayMs: 1 }), /only a few archive downloads per minute/);
  assert.equal(tries, 1, 'asking again would only use up the limit');
});

test('remote: host facts are derived from the public API answers', async () => {
  const now = Date.parse('2026-12-24T00:00:00Z');
  const fakeFetch = async (url) => {
    if (url.endsWith('/repos/acme/takehome')) return Response.json({ created_at: '2026-12-10T00:00:00Z', pushed_at: '2026-12-20T00:00:00Z', stargazers_count: 0, forks_count: 0, fork: false, owner: { type: 'User' } });
    if (url.endsWith('/users/acme')) return Response.json({ created_at: '2026-11-30T00:00:00Z', public_repos: 1, followers: 0 });
    return new Response('', { status: 404 });
  };
  const hm = await fetchHostMeta({ host: 'github', owner: 'acme', repo: 'takehome' }, { fetch: fakeFetch, now });
  assert.deepEqual(hm, { repoAgeDays: 14, lastPushDays: 4, stars: 0, forks: 0, isFork: false, ownerType: 'User', ownerAgeDays: 24, ownerPublicRepos: 1, ownerFollowers: 0 });
  assert.equal(await fetchHostMeta({ host: 'gitlab', owner: 'a', repo: 'b' }, { fetch: fakeFetch }), null);
  assert.equal(await fetchHostMeta({ host: 'github', owner: 'x', repo: 'y' }, { fetch: fakeFetch }), null);
});

test('repo: binary files are detected and never returned as text', () => {
  const repo = Repo.fromObject({ 'a.bin': Buffer.from([0, 1, 2, 3, 0, 0]), 'b.txt': 'text' });
  assert.equal(repo.get('a.bin').binary, true);
  assert.equal(repo.text('a.bin'), null);
  assert.equal(repo.text('b.txt'), 'text');
});
