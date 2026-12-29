// SHA-1 for the short ids in the report (not used for anything secret): the browser's own is not synchronous.
export function sha1(text) {
  const m = new TextEncoder().encode(text), n = ((m.length + 8) >> 6) + 1, w = new Uint32Array(n * 16);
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
export default {
  createHash(kind) {
    if (kind !== "sha1") throw new Error(`no ${kind} here`);
    let s = "";
    const o = { update: (t) => ((s += t), o), digest: () => sha1(s) };
    return o;
  },
};
