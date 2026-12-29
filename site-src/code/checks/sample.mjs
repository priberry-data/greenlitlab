// A made-up project with known holes, and a small ZIP writer. Used by both test files here.
import zlib from "node:zlib";

export const app = {
  "package.json": '{"dependencies":{"react":"19.0.0","vite":"7.0.0"}}',
  "vite.config.ts": "export default {}",
  "src/ai.ts": "export const key = import.meta.env.VITE_OPENAI_API_KEY;",
  "supabase/migrations/20260101000000_init.sql": 'create table public.patients (id uuid, phone text);\ncreate table public."<img src=x>" (email text);',
  "supabase/migrations/20260102000000_profiles.sql": `create table public.profiles (id uuid primary key references auth.users, role text default 'user');
alter table public.profiles enable row level security;
grant select, update on public.profiles to authenticated;
create policy "read own" on public.profiles for select to authenticated using (auth.uid() = id);
create policy "change own" on public.profiles for update to authenticated using (auth.uid() = id);
create table public.payouts (id uuid primary key, total int);
alter table public.payouts enable row level security;
grant select on public.payouts to authenticated;
create policy "admins" on public.payouts for select to authenticated using (exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin'));
`,
  "supabase/functions/chat/index.ts": 'Deno.serve(async (r) => fetch("https://api.openai.com/v1/chat/completions", { method: "POST", headers: { Authorization: `Bearer ${Deno.env.get("OPENAI_API_KEY")}` }, body: await r.text() }));',
  "supabase/config.toml": "[functions.chat]\nverify_jwt = false\n",
  ".env": "DATABASE_PASSWORD=made-up-value-for-tests\n",
};
// A small ZIP writer: { name: text }, with the comment GitHub writes.
export function zip(files, { comment = "", store = false, lie = 0 } = {}) {
  const parts = [], dir = [];
  let at = 0;
  for (const [name, text] of Object.entries(files)) {
    const n = Buffer.from(name), raw = Buffer.from(text), data = store ? raw : zlib.deflateRawSync(raw), h = Buffer.alloc(30), c = Buffer.alloc(46);
    h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(store ? 0 : 8, 8); h.writeUInt32LE(data.length, 18); h.writeUInt32LE(raw.length, 22); h.writeUInt16LE(n.length, 26);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(store ? 0 : 8, 10); c.writeUInt32LE(data.length, 20); c.writeUInt32LE(raw.length + lie, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE(at, 42);
    parts.push(h, n, data); dir.push(c, n); at += 30 + n.length + data.length;
  }
  const d = Buffer.concat(dir), e = Buffer.alloc(22);
  e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(Object.keys(files).length, 8); e.writeUInt16LE(Object.keys(files).length, 10); e.writeUInt32LE(d.length, 12); e.writeUInt32LE(at, 16); e.writeUInt16LE(comment.length, 20);
  return new Uint8Array(Buffer.concat([...parts, d, e, Buffer.from(comment)]));
}
export const wrapped = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [`my-app-main/${k}`, v]));
