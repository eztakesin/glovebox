// A minimal tar reader. Glovebox never unpacks an archive to disk: it reads the
// entries into memory so that nothing from the repository can be executed,
// opened by an editor, or picked up by a file watcher.

const BLOCK = 512;

function readString(buf, start, len) {
  let end = start;
  const max = start + len;
  while (end < max && buf[end] !== 0) end++;
  return buf.toString('utf8', start, end);
}

function readOctal(buf, start, len) {
  // GNU base-256 encoding for large values: high bit set on the first byte.
  if (buf[start] & 0x80) {
    let n = 0n;
    for (let i = start + 1; i < start + len; i++) n = (n << 8n) | BigInt(buf[i]);
    return Number(n);
  }
  const s = readString(buf, start, len).trim();
  return s ? parseInt(s, 8) : 0;
}

function parsePax(data) {
  const out = {};
  let i = 0;
  while (i < data.length) {
    const sp = data.indexOf(0x20, i);
    if (sp < 0) break;
    const len = parseInt(data.toString('utf8', i, sp), 10);
    if (!Number.isFinite(len) || len <= 0) break;
    const record = data.toString('utf8', sp + 1, i + len - 1);
    const eq = record.indexOf('=');
    if (eq > 0) out[record.slice(0, eq)] = record.slice(eq + 1);
    i += len;
  }
  return out;
}

const TYPES = { '0': 'file', '\0': 'file', '': 'file', '7': 'file', '1': 'hardlink', '2': 'symlink', '5': 'dir' };

/**
 * @param {Buffer} buf  an uncompressed tar archive
 * @param {{maxEntries?: number, maxFileBytes?: number}} [opts]
 * @returns {{entries: Array<{path:string,type:string,size:number,mode:number,linkname:string,data:Buffer,truncated:boolean}>, notes:string[]}}
 */
export function parseTar(buf, opts = {}) {
  const maxEntries = opts.maxEntries ?? 30000;
  const maxFileBytes = opts.maxFileBytes ?? 1_500_000;
  const entries = [];
  const notes = [];
  let offset = 0;
  let longName = null;
  let longLink = null;
  let pax = null;

  while (offset + BLOCK <= buf.length) {
    const header = buf.subarray(offset, offset + BLOCK);
    if (header.every((b) => b === 0)) break; // end-of-archive marker
    const size = readOctal(header, 124, 12);
    const typeflag = String.fromCharCode(header[156]);
    const dataStart = offset + BLOCK;
    const dataEnd = dataStart + size;
    if (!Number.isFinite(size) || size < 0 || dataEnd > buf.length) {
      notes.push('archive ended in the middle of an entry; later files were not read');
      break;
    }
    const next = dataStart + Math.ceil(size / BLOCK) * BLOCK;

    if (typeflag === 'L') { longName = readString(buf, dataStart, size); offset = next; continue; }
    if (typeflag === 'K') { longLink = readString(buf, dataStart, size); offset = next; continue; }
    if (typeflag === 'x') { pax = parsePax(buf.subarray(dataStart, dataEnd)); offset = next; continue; }
    if (typeflag === 'g') { offset = next; continue; }

    let name = readString(header, 0, 100);
    const magic = readString(header, 257, 6);
    if (magic.startsWith('ustar')) {
      const prefix = readString(header, 345, 155);
      if (prefix) name = `${prefix}/${name}`;
    }
    let linkname = readString(header, 157, 100);
    if (longName) { name = longName; longName = null; }
    if (longLink) { linkname = longLink; longLink = null; }
    if (pax) {
      if (pax.path) name = pax.path;
      if (pax.linkpath) linkname = pax.linkpath;
      pax = null;
    }

    const type = TYPES[typeflag] ?? 'other';
    const keep = Math.min(size, maxFileBytes);
    entries.push({
      path: name,
      type,
      size,
      mode: readOctal(header, 100, 8),
      linkname,
      data: type === 'file' ? Buffer.from(buf.subarray(dataStart, dataStart + keep)) : Buffer.alloc(0),
      truncated: type === 'file' && size > keep,
    });
    if (entries.length >= maxEntries) {
      notes.push(`archive has more than ${maxEntries} entries; the rest were not read`);
      break;
    }
    offset = next;
  }
  return { entries, notes };
}

/** Build a tar archive in memory (used by tests and by the sample generator). */
export function buildTar(files) {
  const blocks = [];
  for (const f of files) {
    const data = f.data ? (Buffer.isBuffer(f.data) ? f.data : Buffer.from(f.data)) : Buffer.alloc(0);
    const header = Buffer.alloc(BLOCK, 0);
    const nameBuf = Buffer.from(f.path);
    if (nameBuf.length > 100) {
      // GNU long name record
      const ln = Buffer.alloc(BLOCK, 0);
      ln.write('././@LongLink', 0);
      ln.write('0000644\0', 100); ln.write('0000000\0', 108); ln.write('0000000\0', 116);
      ln.write((nameBuf.length + 1).toString(8).padStart(11, '0') + '\0', 124);
      ln.write('00000000000\0', 136);
      ln[156] = 'L'.charCodeAt(0);
      ln.write('ustar\0', 257); ln.write('00', 263);
      writeChecksum(ln);
      blocks.push(ln, pad(Buffer.concat([nameBuf, Buffer.from([0])])));
    }
    nameBuf.copy(header, 0, 0, Math.min(nameBuf.length, 100));
    header.write((f.mode ?? 0o644).toString(8).padStart(7, '0') + '\0', 100);
    header.write('0000000\0', 108); header.write('0000000\0', 116);
    const size = f.type && f.type !== 'file' ? 0 : data.length;
    header.write(size.toString(8).padStart(11, '0') + '\0', 124);
    header.write('00000000000\0', 136);
    const flag = f.type === 'dir' ? '5' : f.type === 'symlink' ? '2' : '0';
    header[156] = flag.charCodeAt(0);
    if (f.linkname) header.write(f.linkname, 157, 100);
    header.write('ustar\0', 257); header.write('00', 263);
    writeChecksum(header);
    blocks.push(header);
    if (size) blocks.push(pad(data));
  }
  blocks.push(Buffer.alloc(BLOCK * 2, 0));
  return Buffer.concat(blocks);
}

function pad(data) {
  const rem = data.length % BLOCK;
  return rem ? Buffer.concat([data, Buffer.alloc(BLOCK - rem, 0)]) : data;
}

function writeChecksum(header) {
  header.fill(0x20, 148, 156);
  let sum = 0;
  for (const b of header) sum += b;
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
}
