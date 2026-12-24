// Reads what the sender wrote to the developer. Screenshots go to a
// vision-language model on Token Factory (NVIDIA Nemotron 3.5 Super VL by
// default); pasted text goes to the same model as text.
import { promises as fs } from 'node:fs';
import { RECRUITER_SYSTEM, RECRUITER_SCHEMA } from './prompts.mjs';
import { clip } from '../util/text.mjs';

const MAX_IMAGES = 6;
const MAX_IMAGE_BYTES = 8 * 1024 * 1024;

export function sniffImageMime(buf, name = '') {
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'image/png';
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf.length >= 12 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
  if (buf.length >= 6 && /^GIF8[79]a$/.test(buf.toString('ascii', 0, 6))) return 'image/gif';
  return null;
}

export async function loadImages(paths) {
  const images = [];
  for (const p of paths.slice(0, MAX_IMAGES)) {
    const data = await fs.readFile(p);
    if (data.length > MAX_IMAGE_BYTES) throw new Error(`${p} is larger than 8 MB; crop or downscale the screenshot`);
    const mime = sniffImageMime(data, p);
    if (!mime) throw new Error(`${p} is not a PNG, JPEG, WebP or GIF image`);
    images.push({ name: p.slice(p.lastIndexOf('/') + 1), mime, data });
  }
  return images;
}

const str = (v) => (typeof v === 'string' ? v : '');
const list = (v) => (Array.isArray(v) ? v : []);

/** Make the model's answer safe to use: right types, bounded sizes. */
export function normaliseBrief(j) {
  const o = j && typeof j === 'object' ? j : {};
  return {
    company: clip(str(o.company), 120),
    role: clip(str(o.role), 160),
    recruiter: clip(str(o.recruiter), 120),
    platform: clip(str(o.platform), 80),
    repo_links: list(o.repo_links).map((x) => clip(str(x), 300)).filter(Boolean).slice(0, 10),
    asks: list(o.asks).map((a) => ({ instruction: clip(str(a?.instruction), 300), quote: clip(str(a?.quote), 400), risk: ['none', 'low', 'high'].includes(a?.risk) ? a.risk : 'low', why: clip(str(a?.why), 300) })).filter((a) => a.instruction).slice(0, 20),
    pressure: list(o.pressure).map((p) => ({ quote: clip(str(p?.quote), 400), why: clip(str(p?.why), 300) })).filter((p) => p.quote).slice(0, 12),
    money_or_wallet: list(o.money_or_wallet).map((p) => ({ quote: clip(str(p?.quote), 400), why: clip(str(p?.why), 300) })).filter((p) => p.quote).slice(0, 12),
    notes: clip(str(o.notes), 600),
  };
}

/** Which triggers the sender's instructions would fire. */
export function matchAsksToTriggers(brief, triggers) {
  const asked = new Set();
  const text = brief.asks.map((a) => `${a.instruction} ${a.quote}`).join('\n').toLowerCase();
  const want = {
    install: /\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|ci)\b|\binstall (?:the )?(?:dependencies|packages|modules)\b|\byarn\b(?!\s+(?:start|dev|test|run|build|serve))/.test(text),
    editor: /\b(?:vs ?code|visual studio code|cursor|open (?:it|the (?:project|folder|repo(?:sitory)?)) in (?:your |an? )?(?:editor|ide)|trust the (?:workspace|folder|authors?))\b/.test(text),
    git: /\bgit (?:clone|pull|checkout|status)\b|\bclone (?:the|this|our|it)\b|\bunpack\b|\bunzip\b/.test(text),
    docker: /\bdocker(?:-| )compose\b|\bdocker (?:run|build)\b|\bdev ?container\b/.test(text),
    python: /\bpip3? install\b|\bpython3? (?:setup\.py|-m pip)\b|\bpoetry install\b/.test(text),
    rust: /\bcargo (?:build|run|test|check)\b/.test(text),
    make: /\bmake\b(?!\s+sure)|\bjust\b\s+(?:run|build|test|dev|setup)\b/.test(text),
  };
  // Which npm scripts were named? "run the app" means start/dev/serve, "run the tests" means test.
  const scripts = new Set();
  for (const m of text.matchAll(/\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?([a-z][\w:.-]*)/g)) if (!['i', 'install', 'ci', 'run'].includes(m[1])) scripts.add(m[1]);
  if (/\bnode\s+(?:\.(?:\s|$)|[\w./-]+\.(?:[cm]?js|ts)\b)|\b(?:run|start|launch) (?:the |this |our )?(?:project|app|application|server|code|demo|repo(?:sitory)?)\b|\b(?:run|start|launch) it\b/.test(text)) for (const sName of ['start', 'dev', 'serve']) scripts.add(sName);
  if (/\brun (?:the |all )?(?:unit )?tests?\b/.test(text)) scripts.add('test');
  for (const t of triggers) {
    if ((want.install && (t.kind === 'npm-lifecycle' || t.kind === 'yarn-path')) ||
        (t.kind === 'npm-run' && scripts.has(t.script)) ||
        (want.editor && (t.kind === 'vscode-task' || t.kind === 'devcontainer' || t.kind === 'agent-instructions' || t.kind === 'rust-build')) ||
        (want.git && (t.kind === 'git-hook' || t.kind === 'git-config')) ||
        (want.docker && (t.kind === 'docker' || t.kind === 'devcontainer')) ||
        (want.python && t.kind === 'python-setup') ||
        (want.rust && t.kind === 'rust-build') ||
        (want.make && t.kind === 'make')) asked.add(t.id);
  }
  return [...asked];
}

/**
 * @param {{client:any, model:string, images?:Array<{name:string,mime:string,data:Buffer}>, text?:string}} o
 */
export async function readRecruiterMessages({ client, model, images = [], text = '' }) {
  if (!images.length && !text.trim()) return null;
  const content = [{ type: 'text', text: `Extract the sender's claims and asks from the ${images.length ? `${images.length} screenshot(s)` : 'messages'} below.${text.trim() ? `\n\nPasted messages:\n"""\n${clip(text, 12000)}\n"""` : ''}\n\nJSON schema:\n${JSON.stringify(RECRUITER_SCHEMA)}` }];
  for (const img of images) content.push({ type: 'image_url', image_url: { url: `data:${img.mime};base64,${img.data.toString('base64')}` } });
  const parsed = await client.chatJson({
    model, schema: RECRUITER_SCHEMA, schemaName: 'recruiter_messages', stage: images.length ? 'vision' : 'messages', maxTokens: 2500,
    messages: [{ role: 'system', content: RECRUITER_SYSTEM }, { role: 'user', content }],
  });
  const brief = normaliseBrief(parsed);
  brief.source = { images: images.map((i) => i.name), pastedText: Boolean(text.trim()), model };
  return brief;
}
