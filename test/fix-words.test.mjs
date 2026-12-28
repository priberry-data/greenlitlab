// 28 Dec 2026: every fix was followed word for word on made-up apps. These hold the sentences that were missing when one
// left the hole open or broke the app.
import test from "node:test";
import assert from "node:assert/strict";
import { scanFiles, SERVICE_ROLE_STEPS } from "../src/scan-files.mjs";
import { SERVICE_ROLE_STEPS as FROM_GRADE } from "../src/grade.mjs";

const scan = (files) => scanFiles(new Map(Object.entries(files))).findings;
const one = (files, id) => { const f = scan(files).find((x) => x.id.startsWith(id)); assert.ok(f, `${id} is found`); return f; };

test("a service_role key: the new keys go in before the old ones are switched off, which takes the anon key too", () => {
  assert.equal(FROM_GRADE, SERVICE_ROLE_STEPS);
  assert.match(SERVICE_ROLE_STEPS, /1\) create a new secret key and a publishable key; 2\).*publish; 3\).*4\) switch off the old key.*turns off the old anon key too.*5\) for an old-style key.*Rotate keys, wait 1 hour 15 minutes.*revoke the old secret.*works until these steps are done.*do steps 4 and 5 at once/);
});

test("an open profile table: every open policy goes, names are copied, and the trigger can write", () => {
  const f = one({ "supabase/migrations/1_a.sql": `create table public.profiles (id uuid primary key, email text, phone text, display_name text);\nalter table public.profiles enable row level security;\ncreate policy a on public.profiles for select using (true);\ncreate policy b on public.profiles for select to authenticated using (true);` }, "scan:open-profile");
  assert.match(f.prompt, /drops every policy that lets other people read the table.*a new one closes nothing.*If admins need every row.*filled now with the rows that already exist, kept in step by a trigger \(security definer/);
});

test("a role read from user_metadata: nothing may copy it from sign-up either", () => {
  const f = one({ "supabase/migrations/1_a.sql": "create table public.t (id int);\nalter table public.t enable row level security;\ncreate policy a on public.t for select using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');" }, "scan:policy-user-metadata");
  assert.match(f.prompt, /no trigger or function copies a role from the sign-up metadata \(raw_user_meta_data\)/);
});

test("a login secret: the variable is set everywhere before the app refuses to start without it", () => {
  const f = one({ "server/auth.ts": 'import jwt from "jsonwebtoken";\nexport const s = (u) => jwt.sign(u, process.env.JWT_SECRET || "supersecretkey");' }, "scan:auth-secret-fallback");
  assert.match(f.first, /Set the variable in production, previews and on your own computer before you publish/);
});

test("a function that skips the sign-in check: the setting alone is not the fix", () => {
  const f = one({ "supabase/config.toml": "[functions.pay]\nverify_jwt = false\n", "supabase/functions/pay/index.ts": 'import { createClient } from "npm:@supabase/supabase-js@2";\nDeno.serve(async (req) => { const { id } = await req.json(); const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!); await db.from("orders").delete().eq("id", id); return new Response("ok"); });' }, "scan:verify-jwt");
  assert.match(f.fix, /check the user inside the function too: the setting alone also lets in the app's public key/);
  assert.match(f.prompt, /update every caller to send it before the check goes live/);
});
