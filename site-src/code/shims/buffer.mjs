// The three things the check asks of Node's Buffer.
const utf8 = new TextEncoder();
export const Buffer = {
  byteLength: (s) => (typeof s === "string" ? utf8.encode(s).length : s.byteLength),
  from(v, enc, len) {
    const bytes = typeof v !== "string" ? new Uint8Array(v.buffer ?? v, enc ?? 0, len ?? v.byteLength) : enc === "base64url" || enc === "base64" ? Uint8Array.from(atob(v.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "")), (c) => c.charCodeAt(0)) : utf8.encode(v);
    return { toString: () => new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes) };
  },
};
