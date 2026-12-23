import test from "node:test";
import assert from "node:assert";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { codeScan, trackedEnvSecrets } from "../src/scan.mjs";
import { fromAdvisor } from "../src/advisor.mjs";
import { QUESTIONS, advise } from "../src/questions.mjs";
import { renderList } from "../src/plain.mjs";

const project = (files) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "greenlit-scan-"));
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
};

test("scan: the launch mistakes that live in the project's files are found, by name and line", () => {
  const dir = project({
    "package.json": '{"dependencies":{"react":"^19.0.0"}}',
    "supabase/migrations/001.sql": 'create table public.profiles (id uuid);\ncreate table orders (id bigint);\nalter table public.orders enable row level security;\ncreate policy "all" on public.orders for all using (true) with check (true);\ncreate policy "read" on products for select to authenticated using (true);\ncreate policy "own" on public.orders for select using (auth.uid() = user_id);\ndrop table old_stuff;\n',
    "supabase/config.toml": "[functions.ai-chat]\nverify_jwt = false\n[functions.ok]\nverify_jwt = true\n",
    "supabase/functions/stripe-webhook/index.ts": 'import Stripe from "stripe";\nexport default async (req) => grant(await req.json());\n',
    ".env": "VITE_SUPABASE_URL=x\nVITE_STRIPE_SECRET_KEY=sk_value_that_must_not_appear\n",
    ".mcp.json": '{"mcpServers":{"supabase":{"command":"npx","args":["@supabase/mcp-server-supabase"]}}}',
    "node_modules/x/bad.sql": 'create policy "p" on t for all using (true);',
  });
  const r = codeScan(dir);
  const ids = r.findings.map((f) => f.id);
  for (const id of ["scan:public-secret:VITE_STRIPE_SECRET_KEY", "scan:verify-jwt:ai-chat", "scan:policy-true:orders:all", "scan:public-read:signed-in", "scan:no-rls:profiles", "scan:agent-db:.mcp.json", "scan:no-lockfile"]) assert.ok(ids.includes(id), id);
  assert.ok(ids.some((id) => id.startsWith("scan:webhook:")) && ids.some((id) => id.startsWith("scan:destructive:")));
  assert.ok(!ids.includes("scan:no-rls:orders") && !ids.includes("scan:verify-jwt:ok") && !ids.includes("scan:policy-true:t:all"), "protected tables, checked functions and dependencies are left alone");
  assert.equal(r.findings.find((f) => f.id === "scan:public-read:signed-in").severity, "medium", "a public read is a question, not an alarm");
  assert.equal(r.findings[0].severity, "critical");
  assert.ok(!JSON.stringify(r).includes("sk_value_that_must_not_appear"), "values in .env files are never read out");
  assert.ok(r.findings.every((f) => f.prompt.length > 80));
  fs.rmSync(dir, { recursive: true });
});

test("scan: a careful project comes back clean, and a missing folder is a clear error", () => {
  const dir = project({ "package.json": "{}", "package-lock.json": "{}", "supabase/migrations/1.sql": "create table notes (id int);\nalter table notes enable row level security;\ncreate policy own on notes for all using (auth.uid() = user_id);\n", "supabase/functions/stripe-webhook/index.ts": 'const e = stripe.webhooks.constructEvent(body, req.headers.get("stripe-signature"), secret);', ".env": "VITE_SUPABASE_URL=x\nSTRIPE_SECRET_KEY=y\n" });
  assert.deepEqual(codeScan(dir).findings, []);
  assert.throws(() => codeScan(path.join(dir, "nope")), /isn't a folder/);
  fs.rmSync(dir, { recursive: true });
});

test("advisor: Supabase's lints become plain findings, worst first, in any wrapping", () => {
  const lints = [
    { name: "unindexed_foreign_keys", title: "Unindexed foreign keys", level: "INFO", categories: ["PERFORMANCE"], detail: "Table \\`public.orders\\` has a foreign key without a covering index.", metadata: { name: "orders" } },
    { name: "rls_policy_always_true", title: "RLS Policy Always True", level: "WARN", categories: ["SECURITY"], detail: "Table \\`public.orders\\` has a policy that allows unrestricted access.", metadata: { name: "orders" } },
    { name: "rls_disabled_in_public", title: "RLS Disabled in Public", level: "ERROR", categories: ["SECURITY"], detail: "Table \\`public.profiles\\` is public, but RLS has not been enabled.", remediation: "https://supabase.com/docs/guides/database/database-linter?lint=0013", metadata: { name: "profiles" } },
    { name: "brand_new_lint", title: "Something New", level: "ERROR", categories: ["SECURITY"], detail: "New thing." },
  ];
  for (const input of [lints, { lints }, { result: { lints } }, JSON.stringify(lints)]) {
    const r = fromAdvisor(input);
    assert.deepEqual(r.findings.map((f) => f.severity), ["critical", "high", "high", "low"]);
    assert.match(r.findings[0].title, /read and change "profiles"/);
    assert.ok(!/[`\\]/.test(r.findings[0].why + r.findings[0].prompt), "SQL escaping is cleaned out");
    assert.match(r.findings.find((f) => f.id.includes("brand_new_lint")).title, /Something New/);
  }
  assert.throws(() => fromAdvisor({ lints: "no" }), /doesn't look like Supabase advisor output/);
  assert.match(renderList("Advisor", fromAdvisor(lints).findings, { color: false }), /1\. CRITICAL/);
});

test("questions: seven, each gap has a fact and a prompt, and answers are only the owner's word", () => {
  assert.equal(QUESTIONS.length, 7);
  for (const q of QUESTIONS) {
    assert.ok(q.options.some((o) => o.ok) && q.options.some((o) => !o.ok), q.id);
    for (const o of q.options.filter((o) => !o.ok)) assert.ok(o.note.length > 40 && o.prompt.length > 60, `${q.id}/${o.key}`);
  }
  const told = advise({ backup: "no", spend: "yes", nonsense: "x" });
  assert.equal(told.find((a) => a.id === "backup").ok, false);
  assert.match(told.find((a) => a.id === "backup").note, /no automatic backups/);
  assert.equal(told.find((a) => a.id === "spend").ok, true);
  assert.equal(told.find((a) => a.id === "plan").ok, null, "an unanswered question is neither");
});

import { toReport, reportPage, badgeSvg, hasClaim, claimTag, claimToken, cleanHost, isFresh } from "../web/report.js";

test("report: only a tagged app can be published, and what is kept has no prompts or reasons", () => {
  const tag = claimTag("abc123");
  assert.ok(hasClaim(`<head>${tag}</head>`, "abc123") && hasClaim('<meta content="abc123" name="greenlit">', "abc123"));
  assert.ok(!hasClaim('<meta name="greenlit" content="other">', "abc123") && !hasClaim("", "abc123"));
  const r = toReport({ url: "https://shop.example", grade: "B", score: 80, verdict: "No open doors, a few loose ends.", builder: null, scripts: 4, findings: [{ id: "csp", severity: "low", title: "No <b>CSP</b>", why: "secret detail", prompt: "long prompt" }] }, "shop.example", "2026-11-10T00:00:00Z");
  assert.deepEqual(Object.keys(r.findings[0]), ["severity", "title"]);
  assert.equal(cleanHost("Shop.Example.svg"), "shop.example");
  assert.equal(cleanHost("../etc/passwd"), null);
  assert.equal(cleanHost("a b.com"), null);
});

test("report: the page and badge show the date, escape everything, and expire after 30 days", () => {
  const r = toReport({ url: "https://shop.example", grade: "A", score: 99, verdict: 'Fine <script>alert(1)</script>', builder: null, scripts: 4, findings: [{ severity: "low", title: "No <b>CSP</b>" }, { severity: "info", title: "Database wasn't checked" }] }, "shop.example", "2026-11-10T00:00:00Z");
  const now = Date.parse("2026-11-20T00:00:00Z");
  const page = reportPage(r, "shop.example", now);
  assert.match(page, /checked 10 Nov 2026/);
  assert.ok(!page.includes("<script>alert") && !page.includes("<b>CSP"), "nothing from a result is put on the page as HTML");
  assert.match(page, /not a security audit or a guarantee/);
  assert.match(page, /what this check could not see/);
  assert.match(page, /Anyone can refresh/);
  assert.match(badgeSvg(r, now), /A · 10 Nov 2026/);
  const later = Date.parse("2026-12-25T00:00:00Z");
  assert.equal(isFresh(r, later), false);
  assert.match(reportPage(r, "shop.example", later), /out of date/);
  assert.ok(!/class="grade g-A"/.test(reportPage(r, "shop.example", later)), "an old result shows no grade");
  assert.match(badgeSvg(r, later), /out of date/);
  assert.match(badgeSvg(null), /no report/);
  assert.match(reportPage(null, "x.example"), /No report has been published/);
});

test("report: the footer names all ten free tools, on a report and on a missing one", () => {
  const r = toReport({ url: "https://shop.example", grade: "A", score: 99, verdict: "Fine", builder: null, scripts: 1, findings: [] }, "shop.example", "2026-11-10T00:00:00Z");
  for (const page of [reportPage(r, "shop.example", Date.parse("2026-11-20T00:00:00Z")), reportPage(null, "x.example")]) {
    const foot = page.slice(page.indexOf("<footer"));
    assert.match(foot, /Check your own app<\/a> · free tools from <a href="https:\/\/priberry.com">Priberry<\/a>:/);
    for (const [name, href] of [["Launch Blockers", "/blockers/"], ["Rolelock", "https://priberry.com/rolelock/"], ["Meterlock", "https://priberry.com/meterlock/"], ["Data Map", "https://priberry.com/data-map/"], ["Package Guard", "https://priberry.com/package-guard/"], ["Greenlit", "/"], ["Snapshot", "https://priberry.com/snapshot/"], ["Crumple", "https://crumple.priberry.com"], ["Tare", "https://tare.priberry.com"], ["MarkOS", "https://markos.priberry.com"]])
      assert.ok(foot.includes(`<a href="${href}"`) && foot.includes(`>${name}</a>`), `footer links ${name}`);
  }
});

// --- review fixes (10 November 2026) ---
test("scan: Supabase's own SQL format, comments, private schemas and service-role policies are read correctly", () => {
  const safe = project({ "package.json": "{}", "package-lock.json": "{}", "supabase/migrations/1.sql": [
    'CREATE TABLE IF NOT EXISTS "public"."profiles" ("id" uuid);',
    'CREATE TABLE IF NOT EXISTS "public"."orders" ("id" uuid);',
    'ALTER TABLE "public"."profiles" ENABLE ROW LEVEL SECURITY;',
    'ALTER TABLE "public"."orders" ENABLE ROW LEVEL SECURITY;',
    'CREATE POLICY "own" ON "public"."profiles" USING (("auth"."uid"() = "id"));',
    'create policy "service role full access" on public.orders for all to service_role using (true);',
    "create table private.secrets (id int);",
    "-- create table old_idea (id int);",
    "/* create table also_old (id int); */",
  ].join("\n"), "src/config.ts": "const min = import.meta.env.VITE_PASSWORD_MIN_LENGTH; const on = process.env.NEXT_PUBLIC_ENABLE_PASSWORD_LOGIN; const hook = import.meta.env.VITE_STRIPE_WEBHOOK_URL;" });
  assert.deepEqual(codeScan(safe).findings, []);
  fs.rmSync(safe, { recursive: true });

  const open = project({ "package.json": "{}", "package-lock.json": "{}", "supabase/migrations/1.sql": [
    'CREATE TABLE IF NOT EXISTS "public"."profiles" ("id" uuid);',
    "create table authors (id int);",
    'CREATE TABLE "public"."orders" ("id" uuid);',
    'ALTER TABLE "public"."orders" ENABLE ROW LEVEL SECURITY;',
    'CREATE POLICY "Enable read access on all users" ON "public"."orders" FOR ALL USING (true);',
  ].join("\n"), ".env.example": "VITE_DB_PASSWORD=\nNEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=\n" });
  const ids = codeScan(open).findings.map((f) => f.id).sort();
  assert.deepEqual(ids, ["scan:no-rls:authors", "scan:no-rls:profiles", "scan:policy-true:orders:all", "scan:public-secret:NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", "scan:public-secret:VITE_DB_PASSWORD"]);
  fs.rmSync(open, { recursive: true });
});

test("advisor: an error message or an empty object is refused, never called clean", () => {
  for (const bad of [{ message: "Unauthorized" }, {}, null, { error: "project not found" }, "not json"]) assert.throws(() => fromAdvisor(bad), /advisor output|isn't JSON/);
  assert.match((() => { try { fromAdvisor({ message: "Unauthorized" }); } catch (e) { return e.message; } })(), /It says: Unauthorized/);
  const nameless = fromAdvisor([{ title: "RLS Disabled in Public", level: "ERROR", metadata: { name: "profiles" } }, 42]);
  assert.equal(nameless.findings.length, 1);
  assert.equal(nameless.findings[0].severity, "critical");
  assert.equal(nameless.skipped, 1);
  const two = fromAdvisor([
    { name: "rls_policy_always_true", level: "WARN", detail: "policy a", metadata: { name: "orders", schema: "public" } },
    { name: "rls_policy_always_true", level: "WARN", detail: "policy b", metadata: { name: "orders", schema: "public" } },
    { name: "rls_policy_always_true", level: "WARN", detail: "policy a", metadata: { name: "orders", schema: "app" } },
  ]);
  assert.equal(two.findings.length, 3, "separate policies and schemas stay separate");
  assert.equal(fromAdvisor([]).findings.length, 0, "a real, empty list is a real clean result");
});

test("report: the owner's tag counts only in the page's head", () => {
  const tag = claimTag("abc123");
  assert.ok(hasClaim(`<html><head><title>x</title>${tag}</head><body></body></html>`, "abc123"));
  for (const fake of [`<head></head><body><p>${tag}</p></body>`, `<head><!-- ${tag} --></head>`, `<head><script>var c={"comment":"<meta name='greenlit' content='abc123'>"}</script></head>`, `<head></head><body><textarea>${tag}</textarea></body>`]) assert.ok(!hasClaim(fake, "abc123"), fake.slice(0, 40));
  assert.equal(cleanHost("xn--e1afmkfd.xn--p1ai"), "xn--e1afmkfd.xn--p1ai");
});

// The report endpoint itself, with a pretend store and a pretend internet.
import { onRequestPost as report } from "../functions/api/report.js";
const fakeKv = () => {
  const data = new Map();
  const writes = [];
  return { data, writes, get: async (k) => data.get(k) ?? null, put: async (k, v, o) => (writes.push(k), data.set(k, v), o), delete: async (k) => (writes.push(`-${k}`), data.delete(k)) };
};
const ask = (env, body, ip = "1.1.1.1") => report({ request: new Request("http://localhost/api/report", { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": ip }, body: JSON.stringify(body) }), env }).then(async (r) => ({ status: r.status, body: await r.json() }));

test("report endpoint: nothing is stored for strangers, a tagged app publishes, and removing the tag removes the report", async () => {
  const env = { CHECK: fakeKv() };
  const real = globalThis.fetch;
  let head = "";
  globalThis.fetch = async (url) => {
    const u = new URL(url);
    if (u.hostname === "cloudflare-dns.com") return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=none"' }] }));
    if (u.protocol === "http:") return Response.redirect(String(url).replace("http://", "https://"), 301);
    return new Response(`<html><head><title>Shop</title>${head}</head><body><a href="/privacy">p</a></body></html>`, { headers: { "content-type": "text/html", "content-security-policy": "frame-ancestors 'none'" } });
  };
  try {
    for (const h of ["a.example-shop.com", "b.example-shop.com", "c.example-shop.com"]) assert.equal((await ask(env, { url: h, step: "start" })).status, 200);
    assert.deepEqual(env.CHECK.writes, ["secret:report-salt"], "handing out tags stores nothing per app");
    const { body: start } = await ask(env, { url: "shop.example-shop.com", step: "start" });
    assert.equal((await ask(env, { url: "shop.example-shop.com", step: "start" }, "2.2.2.2")).body.tag, start.tag, "the same app always gets the same tag");
    assert.notEqual((await ask(env, { url: "other.example-shop.com", step: "start" })).body.tag, start.tag);
    const no = await ask(env, { url: "shop.example-shop.com", step: "publish" });
    assert.equal(no.status, 409);
    assert.ok(!env.CHECK.data.has("report:shop.example-shop.com"));
    head = start.tag;
    const yes = await ask(env, { url: "shop.example-shop.com", step: "publish" });
    assert.equal(yes.status, 200);
    assert.equal(yes.body.report, "/r/shop.example-shop.com");
    const saved = JSON.parse(env.CHECK.data.get("report:shop.example-shop.com"));
    assert.equal(saved.host, "shop.example-shop.com");
    assert.ok(!JSON.stringify(saved).includes("<html>") && saved.findings.every((f) => Object.keys(f).join() === "severity,title"), "no page content, prompts or reasons are kept");
    assert.ok(!("page" in yes.body));
    head = "";
    const gone = await ask(env, { url: "shop.example-shop.com", step: "publish" });
    assert.equal(gone.body.removed, true);
    assert.ok(!env.CHECK.data.has("report:shop.example-shop.com"));
    assert.equal((await ask(env, { url: "127.0.0.1.nip.io", step: "start" })).status, 400);
    env.CHECK.put = async () => { throw new Error("quota"); };
    env.CHECK.data.delete("secret:report-salt");
    assert.equal((await ask(env, { url: "shop.example-shop.com", step: "start" })).status, 503, "a full store is an error message, not a crash");
  } finally {
    globalThis.fetch = real;
  }
});

// --- second review (10 November 2026) ---
import { allowKey } from "../web/guard.js";
import { onRequestPost as check } from "../functions/api/check.js";

// A pretend Cloudflare cache, so the limiters really count under test.
const fakeCaches = () => {
  const store = new Map();
  return { store, default: { match: async (req) => (store.has(req.url) ? new Response(store.get(req.url)) : undefined), put: async (req, res) => void store.set(req.url, await res.text()) } };
};

test("limits: a fixed window, and other people's checks never lock an owner out", async () => {
  globalThis.caches = fakeCaches();
  const realFetch = globalThis.fetch;
  const realNow = Date.now;
  let scans = 0;
  globalThis.fetch = async (url) => {
    const u = new URL(url);
    if (u.hostname === "cloudflare-dns.com") return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=none"' }] }));
    if (u.protocol === "http:") return Response.redirect(String(url).replace("http://", "https://"), 301);
    scans++;
    return new Response('<html><head><title>Shop</title></head><body><a href="/privacy">p</a></body></html>', { headers: { "content-type": "text/html", "content-security-policy": "frame-ancestors 'none'" } });
  };
  const env = { CHECK: fakeKv() };
  const run = (url, ip) => check({ request: new Request("http://localhost/api/check", { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": ip }, body: JSON.stringify({ url }) }), env, waitUntil: () => {} }).then(async (r) => ({ status: r.status, body: await r.json() }));
  try {
    for (let i = 0; i < 4; i++) assert.equal(await allowKey("t", 3, 600), i < 3, `use ${i + 1}`);
    Date.now = () => realNow() + 601e3;
    assert.equal(await allowKey("t", 3, 600), true, "the window ends ten minutes after its first use");
    Date.now = realNow;
    const first = await run("busy-shop.com", "7.7.7.7");
    assert.equal(first.status, 200);
    for (let i = 0; i < 9; i++) assert.equal((await run(`busy-shop.com/p${i}`, "9.9.9.9")).status, 200);
    const before = scans;
    // The two-minute copy has gone; only the ten-minute "last result for this address" is left.
    for (const k of [...globalThis.caches.store.keys()]) if (k.includes(encodeURIComponent("site:"))) globalThis.caches.store.delete(k);
    const owner = await run("busy-shop.com", "7.7.7.7");
    assert.equal(owner.status, 200, "the owner still gets a result");
    assert.equal(owner.body.cached, true);
    assert.ok(owner.body.checkedAt, "with the time it was checked");
    assert.equal(owner.body.url, "https://busy-shop.com", "and it is this address's own result");
    assert.equal(scans, before, "and the site was not fetched again");
    assert.equal((await run("busy-shop.com/never-checked", "7.7.7.7")).status, 429, "another address's result is never shown in its place");
    assert.ok(env.CHECK.writes.filter((w) => w.startsWith("count:fail:limit")).length <= 1, "refusals barely touch the store");
  } finally {
    globalThis.fetch = realFetch;
    Date.now = realNow;
    delete globalThis.caches;
  }
});

test("report: unquoted tags count, a tag quoted inside another tag does not", () => {
  assert.ok(!hasClaim(`<head><link rel="x" title="<meta name=greenlit content=abc123>"></head>`, "abc123"));
  assert.ok(hasClaim("<head><meta name=greenlit content=abc123></head>", "abc123"));
  assert.ok(hasClaim("<head><meta content='abc123' name='greenlit'/></head>", "abc123"));
  assert.ok(!hasClaim(`<head><meta name="description" content="<meta name='greenlit' content='abc123'>"></head>`, "abc123"));
  assert.ok(!hasClaim("<head><meta name=greenlit content=abc1234></head>", "abc123"));
});

test("advisor: a list with nothing usable in it is refused", () => {
  assert.throws(() => fromAdvisor([42, "x"]), /none of those items/);
});

test("scan: text in quotes is not SQL, and a paid service's key behind a public prefix is a leak", () => {
  const dir = project({ "package.json": "{}", "package-lock.json": "{}", "supabase/migrations/1.sql": [
    "create table notes (note text default '-- not a comment'); alter table notes enable row level security;",
    "create function f() returns void as $$ begin execute 'create table tmp_x (id int)'; end $$ language plpgsql;",
    "create unlogged table logs (id int);",
    'create policy "p" on notes for all using ((true));',
    'create policy "q" on private.audit for all using (true);',
    'create policy "r" on storage.objects for select using (true);',
  ].join("\n"), "src/ai.ts": "const k = import.meta.env.VITE_OPENAI_API_KEY; const m = import.meta.env.VITE_GOOGLE_MAPS_API_KEY;" });
  assert.deepEqual(codeScan(dir).findings.map((f) => f.id).sort(), ["scan:no-rls:logs", "scan:policy-true:notes:all", "scan:public-secret:VITE_OPENAI_API_KEY", "scan:storage-open:select"]);
  fs.rmSync(dir, { recursive: true });
  // An apostrophe in a policy's name must not swallow the statements after it.
  const apostrophe = project({ "package.json": "{}", "package-lock.json": "{}", "supabase/migrations/1.sql": `create table a(id int); create policy "Users can't see others" on a for select using (auth.uid() = id); alter table a enable row level security; comment on table a is 'ok'; create policy "It's open" on a for all using (true);` });
  assert.deepEqual(codeScan(apostrophe).findings.map((f) => f.id), ["scan:policy-true:a:all"]);
  fs.rmSync(apostrophe, { recursive: true });
});

// --- found by running the scan on real projects (10 November 2026) ---
test("scan: protection switched on in a loop is seen; test files, agents' copies and dependency-free packages are left alone", () => {
  const dir = project({
    "package.json": '{"name":"x"}',
    "supabase/migrations/1_payroll.sql": [
      "create table if not exists public.pay_components (id uuid);",
      "create table if not exists public.employee_salary (id uuid);",
      "do $$ declare t text; begin",
      "  foreach t in array array['pay_components', 'employee_salary'] loop",
      "    execute format('alter table public.%I enable row level security', t);",
      "  end loop; end $$;",
      'create policy "log_insert" on public.pay_components for insert to anon, authenticated with check (true);',
      'create policy "a" on public.courses for select using (true);',
      'create policy "b" on public.badges for select using (true);',
    ].join("\n"),
    "src/lib/__tests__/scanner.test.ts": "expect(find('VITE_OOPS_SECRET')).toBe(true);",
    "src/lib/scanner.spec.ts": "const x = 'VITE_OTHER_SECRET';",
    ".claude/worktrees/agent-1/supabase/migrations/1.sql": "create table public.copy_only (id int); drop table copy_only;",
  });
  const r = codeScan(dir);
  assert.deepEqual(r.findings.map((f) => `${f.id}:${f.severity}`).sort(), ["scan:policy-true:pay_components:insert:medium", "scan:public-read:everyone:medium"]);
  const read = r.findings.find((f) => f.id === "scan:public-read:everyone");
  assert.match(read.title, /2 tables can be read in full by everyone/);
  assert.match(read.why, /courses, badges/);
  fs.rmSync(dir, { recursive: true });
});

test("scan: when protection is switched on by a statement Greenlit can't follow, an unmatched table is a question, not an alarm", () => {
  const dir = project({ "package.json": "{}", "supabase/migrations/1.sql": "create table public.notes (id int);\ndo $$ declare t text := current_setting('app.tables'); begin execute 'alter table public.' || t || ' enable row level security'; end $$;" });
  const f = codeScan(dir).findings;
  assert.deepEqual(f.map((x) => `${x.id}:${x.severity}`), ["scan:no-rls:notes:medium"]);
  assert.match(f[0].title, /couldn't see/);
  fs.rmSync(dir, { recursive: true });
  // A loop over every table in pg_tables protects every table made before it.
  const loop = project({ "package.json": "{}", "supabase/migrations/1.sql": "create table public.notes (id int);\ndo $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$;" });
  assert.deepEqual(codeScan(loop).findings, []);
  fs.rmSync(loop, { recursive: true });
  // The same loop inside a function that is never called protects nothing.
  const fn = project({ "package.json": "{}", "supabase/migrations/1.sql": "create table public.notes (id int);\ncreate function lock_all() returns void as $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$ language plpgsql;" });
  assert.deepEqual(codeScan(fn).findings.map((x) => `${x.id}:${x.severity}`), ["scan:no-rls:notes:high"]);
  fs.rmSync(fn, { recursive: true });
});

test("scan: a rule or table that a later migration removed is not reported", () => {
  const dir = project({
    "package.json": "{}",
    "supabase/migrations/20260621_chat.sql": [
      "create table public.conversations (id uuid); alter table public.conversations enable row level security;",
      "create table public.old_feed (id uuid);",
      'create policy "conv_insert" on public.conversations for insert with check (true);',
      'create policy "part_insert" on public.conversations for all using (true);',
      'create policy "feed_read" on public.old_feed for select using (true);',
      'create policy "still_open" on public.conversations for delete using (true);',
    ].join("\n"),
    "supabase/migrations/20261102_fix.sql": [
      "drop policy if exists conv_insert on public.conversations;",
      'drop policy if exists "part_insert" on "public"."conversations";',
      "create policy part_insert on public.conversations for all using (auth.uid() = id);",
      "drop table if exists public.old_feed;",
    ].join("\n"),
  });
  assert.deepEqual(codeScan(dir).findings.map((f) => f.id).sort(), ["scan:destructive:supabase/migrations/20261102_fix.sql", "scan:policy-true:conversations:delete"]);
  fs.rmSync(dir, { recursive: true });
  // Dropped and made again open, in one file: the last word counts.
  const again = project({ "package.json": "{}", "supabase/migrations/1.sql": "create table public.t (id int); alter table t enable row level security;\ncreate policy p on t for all using (true);\ndrop policy p on t;\ncreate policy p on t for all using (true);" });
  assert.deepEqual(codeScan(again).findings.map((f) => f.id), ["scan:policy-true:t:all"]);
  fs.rmSync(again, { recursive: true });
});

test("scan: Firebase rules that let anyone in are found; locked-down rules and comments are left alone", () => {
  const dir = project({
    "package.json": "{}",
    "firestore.rules": "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    // allow read: if true;\n    match /chats/{id} { allow read, write: if true; }\n    match /users/{uid} { allow read: if request.auth != null && request.auth.uid == uid; }\n    match /drafts/{id} { allow read: if request.time < timestamp.date(2026, 12, 1); }\n  }\n}\n",
    "storage.rules": "service firebase.storage { match /b/{bucket}/o { match /{all=**} { allow read: if true; } } }\n",
    "database.rules.json": '{ "rules": { ".read": true, ".write": "auth != null" } }',
  });
  const f = codeScan(dir).findings;
  // Ids come from the rule itself, not its line, so an ignore entry survives edits above it.
  const at = (w) => f.find((x) => x.where === w && x.id.startsWith("scan:firebase-open:"));
  assert.ok(at("firestore.rules:5"), "if true on chats");
  assert.ok(at("firestore.rules:7"), "test-mode date rule");
  assert.ok(at("storage.rules:1") && at("database.rules.json:1"));
  assert.ok(!at("firestore.rules:4") && !at("firestore.rules:6"), "comments and real auth checks pass");
  assert.equal(at("firestore.rules:5").severity, "critical");
  assert.equal(at("storage.rules:1").severity, "high", "a public read of files may be intended (images), so high, not critical");
  assert.equal(f.filter((x) => x.id.startsWith("scan:firebase-open:database")).length, 1, '".write": "auth != null" is not open');
  fs.rmSync(dir, { recursive: true });
});

test("scan: anyone reading public listings in Firestore is fine; people's data, catch-alls and writes are not", () => {
  const dir = project({
    "package.json": "{}",
    "firestore.rules": "service cloud.firestore {\n  match /databases/{database}/documents {\n    match /leads/{id} { allow read: if request.auth.uid == id; }\n    match /properties/{id} { allow read: if true; }\n    match /videos/{v}/comments/{c} { allow read: if true; }\n    match /users/{uid} { allow read: if true; }\n    match /listings/{id} { allow write: if true; }\n    match /{document=**} { allow read: if true; }\n  }\n}\n",
    "storage.rules": "service firebase.storage { match /b/{bucket}/o { match /images/{f} { allow read: if true; } match /avatars/{u}/{p=**} { allow read: if true; } match /uploads/{uid}/{f} { allow read: if true; } } }\n",
  });
  const f = codeScan(dir).findings.filter((x) => x.id.startsWith("scan:firebase-open:"));
  const lines = f.map((x) => x.where).sort();
  assert.deepEqual(lines, ["firestore.rules:6", "firestore.rules:7", "firestore.rules:8", "storage.rules:1"], "a sibling path (leads) above properties does not make properties personal");
  assert.equal(f.filter((x) => x.where === "storage.rules:1").length, 1, "uploads/ is flagged; images/ and avatars/{p=**} are not");
  fs.rmSync(dir, { recursive: true });
});

test("scan: an AI SDK in the browser counts only when the key comes from the build or is written in, not the visitor's own", () => {
  const dir = project({
    "package.json": '{"dependencies":{"openai":"4"}}',
    "src/byok.ts": "export const c = (settings) => new OpenAI({ apiKey: settings.apiKey, dangerouslyAllowBrowser: true });",
    "src/env.ts": "export const c = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_KEY, dangerouslyAllowBrowser: true });",
    "src/proxy.ts": "export const c = new Anthropic({ apiKey: 'added-by-secretFetch', fetch: proxied, dangerouslyAllowBrowser: true });",
    "src/literal.ts": "export const c = new OpenAI({ apiKey: 'sk-proj-abcdefghijklmnop1234', dangerouslyAllowBrowser: true });",
  });
  const ids = codeScan(dir).findings.map((f) => f.id).filter((id) => id.startsWith("scan:ai-in-browser"));
  assert.deepEqual(ids.sort(), ["scan:ai-in-browser:src/env.ts", "scan:ai-in-browser:src/literal.ts"], "a placeholder with a proxy fetch is not a key");
  fs.rmSync(dir, { recursive: true });
});

test("scan: a tracked .env with a database address but no password is not a leak", () => {
  const dir = project({ ".env": "DATABASE_URL=sqlite+aiosqlite:///./app.db\nREDIS_URL=redis://localhost:6379\nPG_URL=postgres://localhost/app\nMONGODB_URI=mongodb+srv://app:hunter2long@cluster0.example.net/db\n" });
  assert.deepEqual(trackedEnvSecrets(path.join(dir, ".env")), ["MONGODB_URI"]);
  fs.rmSync(dir, { recursive: true });
});

test("scan: verify_jwt = false on a webhook that checks its signature is low, not high", () => {
  const dir = project({
    "package.json": "{}",
    "supabase/config.toml": "[functions.stripe-webhook]\nverify_jwt = false\n[functions.ai-chat]\nverify_jwt = false\n",
    "supabase/functions/stripe-webhook/index.ts": 'const e = await stripe.webhooks.constructEventAsync(body, req.headers.get("stripe-signature"), secret);',
    "supabase/functions/ai-chat/index.ts": "export default (req) => callModel(req);",
  });
  const f = codeScan(dir).findings;
  assert.equal(f.find((x) => x.id === "scan:verify-jwt:stripe-webhook").severity, "low");
  assert.equal(f.find((x) => x.id === "scan:verify-jwt:ai-chat").severity, "high");
  fs.rmSync(dir, { recursive: true });
});

test("scan: keys baked into the built app (dist/) are found, values never shown; a symlinked dist is not followed", () => {
  // Built at run time so no key-shaped string sits in this repo.
  const ai = "sk-proj-" + "FAKEtestKEY0".repeat(3);
  const jwt = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const sr = `eyJhbGciOiJIUzI1NiJ9.${jwt({ role: "service_role", iss: "supabase" })}.${"s1gnature".repeat(3)}`;
  const anon = `eyJhbGciOiJIUzI1NiJ9.${jwt({ role: "anon", iss: "supabase" })}.${"s1gnature".repeat(3)}`;
  const dir = project({
    "package.json": "{}", "package-lock.json": "{}",
    "src/App.tsx": "const key = import.meta.env.VITE_AI_KEY;\n",
    "dist/assets/index-abc123.js": `var a="${anon}";fetch("https://api.example.invalid",{headers:{Authorization:"Bearer ${ai}"}});`,
    "build/static/main.js": `const s="${sr}";`,
  });
  const r = codeScan(dir);
  const ids = r.findings.map((f) => f.id);
  assert.ok(ids.some((id) => id.startsWith("scan:key-in-bundle:dist:")), "AI key in dist/ is found");
  assert.ok(ids.includes("scan:service-role-in-bundle:build"), "service_role token in build/ is found");
  assert.ok(!ids.some((id) => id.includes("in-bundle") && id.includes("anon")), "the public anon key is not a finding");
  const f = r.findings.find((x) => x.id.startsWith("scan:key-in-bundle:dist:"));
  assert.equal(f.severity, "critical");
  assert.match(f.first, /^Rotate/);
  assert.ok(!JSON.stringify(r).includes(ai) && !JSON.stringify(r).includes(sr), "values are never read out");
  const outside = project({ "assets/x.js": `var k="${ai}";` });
  const linked = project({ "package.json": "{}", "package-lock.json": "{}" });
  try { fs.symlinkSync(outside, path.join(linked, "dist"), "dir"); } catch { /* no symlink rights (Windows): nothing to test */ }
  assert.ok(!codeScan(linked).findings.some((x) => x.id.includes("in-bundle")), "a dist symlinked out of the project is not read");
  for (const d of [dir, outside, linked]) fs.rmSync(d, { recursive: true });
});
