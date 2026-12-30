// Reads a ZIP in memory with what the browser already has. Returns the files, and whether it is GitHub's own download
// (GitHub writes the commit's id as the ZIP's comment): everything in one of those is committed.
export const LIMITS = { files: 60000, file: 16 * 1024 * 1024, total: 400 * 1024 * 1024 };
export async function readZip(buf, want = () => true) {
  const v = new DataView(buf.buffer, buf.byteOffset, buf.byteLength), bad = (m) => new Error(m);
  let end = -1;
  for (let i = buf.length - 22; i >= 0 && i > buf.length - 65558; i--) if (v.getUint32(i, true) === 0x06054b50) { end = i; break; }
  if (end < 0) throw bad("This isn't a ZIP file, or it is damaged.");
  const count = v.getUint16(end + 10, true), at0 = v.getUint32(end + 16, true);
  if (count === 0xffff || at0 === 0xffffffff) throw bad("This ZIP is too large to read here. Unpack it and drop the folder instead.");
  const comment = new TextDecoder().decode(buf.subarray(end + 22, end + 22 + v.getUint16(end + 20, true)));
  const files = [];
  let at = at0, total = 0;
  for (let i = 0; i < count; i++) {
    if (at + 46 > buf.length || v.getUint32(at, true) !== 0x02014b50) throw bad("This ZIP is damaged.");
    const flags = v.getUint16(at + 8, true), method = v.getUint16(at + 10, true), packed = v.getUint32(at + 20, true), size = v.getUint32(at + 24, true);
    const n = v.getUint16(at + 28, true), extra = v.getUint16(at + 30, true), c = v.getUint16(at + 32, true), mode = v.getUint32(at + 38, true) >>> 16, local = v.getUint32(at + 42, true);
    const path = new TextDecoder().decode(buf.subarray(at + 46, at + 46 + n)).replace(/\\/g, "/");
    at += 46 + n + extra + c;
    // Folders, and links (which could point anywhere).
    if (path.endsWith("/") || (mode & 0xf000) === 0xa000 || path.startsWith("/") || path.split("/").includes("..")) continue;
    if (!want(path)) continue;
    if (flags & 1) throw bad("This ZIP has a password. Unpack it and drop the folder instead.");
    if (files.length >= LIMITS.files) throw bad("This ZIP holds too many files to read here.");
    const f = { path, size, read: () => new Uint8Array() };
    files.push(f);
    if (size > LIMITS.file) { f.skipped = true; continue; }
    if (local + 30 > buf.length || v.getUint32(local, true) !== 0x04034b50) throw bad("This ZIP is damaged.");
    const from = local + 30 + v.getUint16(local + 26, true) + v.getUint16(local + 28, true), raw = buf.subarray(from, from + packed);
    if (from + packed > buf.length) throw bad("This ZIP is damaged.");
    if ((total += size) > LIMITS.total) throw bad("This ZIP unpacks to more than this page can hold. Take out large files such as videos, or use the command on your computer.");
    let bytes;
    if (method === 0) bytes = raw;
    else if (method === 8) bytes = await inflate(raw, size);
    else throw bad("This ZIP uses a kind of compression this page can't read. Unpack it and drop the folder instead.");
    if (bytes.length !== size) throw bad("This ZIP is damaged.");
    f.read = () => bytes;
  }
  return { files, github: /^[0-9a-f]{40}$/.test(comment) };
}
// Never holds more than the size the ZIP states: a ZIP made to unpack without end stops there.
async function inflate(raw, size) {
  const out = new Uint8Array(size), reader = new Blob([raw]).stream().pipeThrough(new DecompressionStream("deflate-raw")).getReader();
  let at = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (at + value.length > size) throw 0;
      out.set(value, at);
      at += value.length;
    }
  } catch {
    reader.cancel().catch(() => {});
    throw new Error("This ZIP is damaged.");
  }
  return out.subarray(0, at);
}
