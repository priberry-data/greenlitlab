// The parts of Node's Buffer the two checks use.
const utf8 = new TextEncoder();
class Bytes extends Uint8Array {
  toString(enc) {
    if (enc !== "latin1") return new TextDecoder("utf-8", { ignoreBOM: true }).decode(this);
    let s = "";
    for (let i = 0; i < this.length; i += 8192) s += String.fromCharCode(...Uint8Array.prototype.slice.call(this, i, i + 8192));
    return s;
  }
}
const base64 = (v) => Uint8Array.from(atob(v.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "")), (c) => c.charCodeAt(0));
export const Buffer = {
  alloc: (n) => new Bytes(n),
  byteLength: (s) => (typeof s === "string" ? utf8.encode(s).length : s.byteLength),
  isBuffer: (v) => v instanceof Bytes,
  compare(a, b) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
    return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
  },
  from(v, enc, len) {
    if (typeof v === "string") return new Bytes(enc === "base64url" || enc === "base64" ? base64(v) : utf8.encode(v));
    return v instanceof ArrayBuffer ? new Bytes(v, enc ?? 0, len ?? v.byteLength - (enc ?? 0)) : new Bytes(v);
  },
};
