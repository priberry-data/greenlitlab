// The fix for a rule that lets everyone in depends on who the rule is for.
import test from "node:test";
import assert from "node:assert/strict";
import { scanFiles } from "../src/scan-files.mjs";

const find = (policy) => scanFiles(new Map([["supabase/migrations/1_a.sql", `create table public.credits (id uuid, user_id uuid, n int);\nalter table public.credits enable row level security;\n${policy}`]])).findings.find((f) => f.id.startsWith("scan:policy-true"));

test("a rule named for the server: drop it, don't give users their own rows", () => {
  for (const name of ["Service role can manage credits", "service_role_all", "System can update credits", "Edge functions can write", "telegram_state_service_all", "Service role can manage all policies"]) {
    const f = find(`create policy "${name}" on public.credits for all using (true);`);
    assert.equal(f.severity, "high", name);
    assert.match(f.fix, /^Search your app for this table first\. If only your server uses it, drop the rule/, name);
    assert.match(f.prompt, /Change nothing yet\. First list every place.*browser code.*drop this policy and put nothing in its place.*Don't let users change a row that holds their own role, plan, credits/s, name);
    assert.doesNotMatch(f.prompt, /their own rows \(auth\.uid/);
  }
});

test("any other rule: ask who it is for, and never the user's own balance", () => {
  const f = find(`create policy "Allow all" on public.credits for all using (true);`);
  assert.match(f.prompt, /who is meant to use this rule.*auth\.uid\(\) = the owner column.*Don't let users change a row/s);
  assert.match(f.prompt, /Write this as a new migration, don't edit old ones, and show me the SQL\.$/);
  for (const name of ["Customer services list", "Users can see systems", "observers", "Authenticated users can create system logs", "Allow all on service requests", "Only service role or authenticated can log events"]) assert.doesNotMatch(find(`create policy "${name}" on public.credits for all using (true);`).fix, /^Search your app/, name);
});

test("a rule that only adds rows: a contact form keeps working", () => {
  const f = find(`create policy "Anyone can send" on public.credits for insert with check (true);`);
  assert.equal(f.severity, "medium");
  assert.match(f.fix, /^If strangers are meant to add rows here \(a contact form, a waitlist\), keep it/);
});

test("a table without Row Level Security: owner rules, but never for the user's own role or balance", () => {
  const f = scanFiles(new Map([["supabase/migrations/1_a.sql", "create table public.roles (user_id uuid, role text);"]])).findings.find((x) => x.id === "scan:no-rls:roles");
  assert.match(f.prompt, /auth\.uid\(\) = the owner column.*Don't let users change a row that holds their own role/s);
  assert.match(f.fix, /enable row level security; plus a policy for the owner\. Drop any old policy that lets everyone in\.$/);
});

test("a view that skips Row Level Security: ask who reads it before changing it", () => {
  const f = scanFiles(new Map([["supabase/migrations/1_a.sql", "create view public.totals as select count(*) from public.orders;"]])).findings.find((x) => x.id === "scan:view-definer:totals");
  assert.equal(f.severity, "high");
  assert.match(f.fix, /may come back empty with no error/);
  assert.match(f.prompt, /^My view "totals".*First list its columns, where my app reads it.*security_invoker = on\).*Don't open the tables underneath/s);
});

test("file storage: look at the upload paths before writing an own-folder rule", () => {
  const f = (sql, id) => scanFiles(new Map([["supabase/migrations/1_a.sql", sql]])).findings.find((x) => x.id.startsWith(id));
  const want = /First look at the paths my app uploads to: .*hides every file stored under any other path/;
  assert.match(f("insert into storage.buckets (id, name, public) values ('invoices', 'invoices', true);", "scan:public-bucket").prompt, want);
  assert.match(f("create policy a on storage.objects for select using (true);", "scan:storage-open").prompt, want);
  assert.match(f("create policy a on storage.objects for delete using (true);", "scan:storage-open").prompt, want);
});

test("roles in user_metadata: list who has one before switching, and don't trust the old values", () => {
  const f = scanFiles(new Map([["supabase/migrations/1_a.sql", "create table public.w (id int);\nalter table public.w enable row level security;\ncreate policy a on public.w for select using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');"]])).findings.find((x) => x.id.startsWith("scan:policy-user-metadata"));
  assert.match(f.prompt, /list who has each role today and let me say who should: anyone could have given it to themselves/);
});

test("a function that skips the sign-in check: visitors and scheduled jobs aren't locked out", () => {
  const f = scanFiles(new Map([["supabase/config.toml", "[functions.reset-password]\nverify_jwt = false\n"], ["supabase/functions/reset-password/index.ts", "Deno.serve(() => new Response('ok'));"]])).findings.find((x) => x.id === "scan:verify-jwt:reset-password");
  assert.equal(f.severity, "high");
  assert.match(f.prompt, /First find everything that calls it.*scheduled job.*visitors who aren't signed in must reach it \(sign-up, password reset.*don't ask for a sign-in/s);
});

test("a rule named for the server: the pages that use the table are named", () => {
  const scan = (code, file = "src/pages/Pay.tsx", action = "all") =>
    scanFiles(new Map([
      ["package.json", '{"dependencies":{"vite":"5.0.0","react":"18.0.0"}}'],
      ["vite.config.ts", "export default {}"],
      ["supabase/migrations/1_a.sql", `create table public.credits (id uuid);\nalter table public.credits enable row level security;\ncreate policy "Service role manages credits" on public.credits for ${action} ${action === "insert" ? "with check" : "using"} (true);`],
      [file, `import { supabase } from "@/integrations/supabase/client";\n${code}\n`],
    ])).findings.find((f) => f.id.startsWith("scan:policy-true:credits"));
  const used = scan(`await supabase.from("credits").update({ n: 1 });`);
  assert.match(used.fix, /^Your own pages use this table too \(src\/pages\/Pay\.tsx:2\), so don't just drop the rule/);
  assert.match(used.prompt, /my own pages use this table too: src\/pages\/Pay\.tsx:2\. Change nothing yet/);
  const not = /^Search your app for this table first/;
  assert.match(scan(`await supabase.from("other").update({ n: 1 });`).fix, not, "another table");
  assert.match(scan(`await supabase.storage.from("credits").update("a.png", f);`).fix, not, "a file bucket");
  assert.match(scan(`// supabase.from("credits").update({ n: 1 });`).fix, not, "a comment");
  assert.match(scan(`await supabase.from("credits").update({ n: 1 });`, "supabase/functions/pay/index.ts").fix, not, "server code");
  assert.match(scan(`await supabase.from("credits").select("*");`, undefined, "insert").fix, not, "reads don't need an insert rule");
  assert.match(scan(`await supabase.from("credits").upsert({ n: 1 });`, undefined, "insert").fix, /^Your own pages use/);
});

test("a view that skips Row Level Security: the pages that read it are named", () => {
  const prompt = (code) => scanFiles(new Map([["vite.config.ts", "export default {}"], ["supabase/migrations/1_a.sql", "create view public.totals as select count(*) from public.orders;"], ["src/pages/Home.tsx", code]])).findings.find((x) => x.id === "scan:view-definer:totals").prompt;
  assert.match(prompt(`await supabase.from("totals").select("*");`), /where my app reads it \(at least src\/pages\/Home\.tsx:1\), and whether/);
  assert.match(prompt(`await supabase.from("orders").select("*");`), /where my app reads it, and whether/);
});

test("open Firebase rules: a new Firestore document is checked by the data being written, and storage gets no such advice", () => {
  // resource.data is the stored document, so a rule that checks only that refuses every new one.
  const f = (name, body) => scanFiles(new Map([[name, `rules_version = '2';\n${body}`]])).findings.find((x) => x.id.startsWith("scan:firebase-open"));
  const want = /For a new document, check request\.resource\.data .*don't let an update change the owner/;
  assert.match(f("firestore.rules", "service cloud.firestore {\n match /databases/{database}/documents {\n  match /chats/{id} { allow read, write: if true; }\n }\n}").prompt, want);
  assert.match(f("firestore.rules", "service cloud.firestore {\n match /databases/{database}/documents {\n  match /{document=**} { allow read, write: if request.auth != null; }\n }\n}").prompt, want);
  assert.doesNotMatch(f("storage.rules", "service firebase.storage {\n match /b/{bucket}/o {\n  match /{allPaths=**} { allow read, write: if true; }\n }\n}").prompt, want);
});

test("storage: the prompt says what a literal reader needs, so files close and uploads keep working", () => {
  const p = scanFiles(new Map([["supabase/migrations/20260101_a.sql", "insert into storage.buckets (id, name, public) values ('documents', 'documents', true);"]])).findings.find((f) => f.id === "scan:public-bucket:documents").prompt;
  assert.match(p, /public = false.*drop each storage\.objects policy.*serves other buckets, narrow it.*upload, replace and delete, only their own files.*First look at the paths/s);
});
