// SHA-1 for the short ids in the report (not used for anything secret): the browser's own hashes are not synchronous.
export function sha1(text) {
  const m = typeof text === "string" ? new TextEncoder().encode(text) : text, n = ((m.length + 8) >> 6) + 1, w = new Uint32Array(n * 16);
  for (let i = 0; i < m.length; i++) w[i >> 2] |= m[i] << (24 - (i % 4) * 8);
  w[m.length >> 2] |= 0x80 << (24 - (m.length % 4) * 8);
  w[n * 16 - 1] = m.length * 8;
  const h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0], x = new Uint32Array(80), rol = (v, s) => (v << s) | (v >>> (32 - s));
  for (let b = 0; b < n; b++) {
    for (let i = 0; i < 80; i++) x[i] = i < 16 ? w[b * 16 + i] : rol(x[i - 3] ^ x[i - 8] ^ x[i - 14] ^ x[i - 16], 1);
    let [a, c, d, e, f] = h;
    for (let i = 0; i < 80; i++) {
      const [g, k] = i < 20 ? [(c & d) | (~c & e), 0x5a827999] : i < 40 ? [c ^ d ^ e, 0x6ed9eba1] : i < 60 ? [(c & d) | (c & e) | (d & e), 0x8f1bbcdc] : [c ^ d ^ e, 0xca62c1d6];
      const t = (rol(a, 5) + g + f + k + x[i]) | 0;
      f = e; e = d; d = rol(c, 30); c = a; a = t;
    }
    [a, c, d, e, f].forEach((v, i) => (h[i] = (h[i] + v) | 0));
  }
  return h.map((v) => (v >>> 0).toString(16).padStart(8, "0")).join("");
}
// SHA-256: Rolelock checks its Postgres parser against a pinned hash, and names each finding with one.
const K = [], H = [];
for (let n = 2; K.length < 64; n++) {
  let prime = true;
  for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break; }
  if (!prime) continue;
  const part = (x) => ((x - Math.floor(x)) * 2 ** 32) | 0;
  if (H.length < 8) H.push(part(Math.sqrt(n)));
  K.push(part(Math.cbrt(n)));
}
export function sha256(m) {
  const n = ((m.length + 8) >> 6) + 1, full = m.length >> 6, end = new Uint8Array((n - full) * 64), h = new Int32Array(H), x = new Int32Array(64);
  end.set(m.subarray(full * 64));
  end[m.length - full * 64] = 0x80;
  new DataView(end.buffer).setUint32(end.length - 8, Math.floor(m.length / 2 ** 29));
  new DataView(end.buffer).setUint32(end.length - 4, (m.length * 8) >>> 0);
  for (let b = 0; b < n; b++) {
    const src = b < full ? m : end, at = (b < full ? b : b - full) * 64;
    for (let i = 0; i < 16; i++) x[i] = (src[at + i * 4] << 24) | (src[at + i * 4 + 1] << 16) | (src[at + i * 4 + 2] << 8) | src[at + i * 4 + 3];
    for (let i = 16; i < 64; i++) {
      const p = x[i - 15], q = x[i - 2];
      x[i] = (x[i - 16] + x[i - 7] + (((p >>> 7) | (p << 25)) ^ ((p >>> 18) | (p << 14)) ^ (p >>> 3)) + (((q >>> 17) | (q << 15)) ^ ((q >>> 19) | (q << 13)) ^ (q >>> 10))) | 0;
    }
    let [a, c, d, e, f, g, j, k] = h;
    for (let i = 0; i < 64; i++) {
      const t = (k + (((f >>> 6) | (f << 26)) ^ ((f >>> 11) | (f << 21)) ^ ((f >>> 25) | (f << 7))) + ((f & g) ^ (~f & j)) + K[i] + x[i]) | 0;
      const u = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & c) ^ (a & d) ^ (c & d))) | 0;
      k = j; j = g; g = f; f = (e + t) | 0; e = d; d = c; c = a; a = (t + u) | 0;
    }
    [a, c, d, e, f, g, j, k].forEach((v, i) => (h[i] = (h[i] + v) | 0));
  }
  return [...h].map((v) => (v >>> 0).toString(16).padStart(8, "0")).join("");
}
export function createHash(kind) {
  if (kind !== "sha1" && kind !== "sha256") throw new Error(`no ${kind} here`);
  const parts = [], utf8 = new TextEncoder();
  const o = {
    update: (t) => (parts.push(typeof t === "string" ? utf8.encode(t) : t), o),
    digest() {
      const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
      let at = 0;
      for (const p of parts) { all.set(p, at); at += p.length; }
      return kind === "sha1" ? sha1(all) : sha256(all);
    },
  };
  return o;
}
export default { createHash };
