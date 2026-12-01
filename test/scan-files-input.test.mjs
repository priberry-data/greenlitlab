// scanFiles' input: what it accepts, how it cleans paths, when it stops, and how it reads quoted SQL names.
import test from "node:test";
import assert from "node:assert";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanFiles, HOSTED_LIMITS, READ_RULES } from "../src/scan-files.mjs";
import { readFolder, codeScan } from "../src/scan.mjs";

const OPEN = "create table notes (id int);\n";
// A Supabase app with its lockfile, so the only findings are the ones a test is about.
const SUPA = [["package.json", '{"dependencies":{"@supabase/supabase-js":"2"}}'], ["package-lock.json", null]];
const ids = (r) => r.findings.map((f) => f.id).sort();
const project = (files) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "greenlit-input-"));
  for (const [f, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), body);
  }
  return dir;
};

test("input: strings, Uint8Array, ArrayBuffer and other byte views give the same result; a plain object works like a Map", () => {
  const sql = "create table notes (id int);\n";
  const bytes = new TextEncoder().encode(sql);
  const base = scanFiles(new Map([...SUPA, ["supabase/migrations/1.sql", sql]]));
  assert.deepEqual(ids(base), ["scan:no-rls:notes"]);
  for (const v of [bytes, bytes.buffer.slice(0), new DataView(bytes.buffer.slice(0)), Buffer.from(sql)])
    assert.deepStrictEqual(scanFiles(new Map([...SUPA, ["supabase/migrations/1.sql", v]])), base);
  assert.deepStrictEqual(scanFiles({ "package.json": '{"dependencies":{"@supabase/supabase-js":"2"}}', "package-lock.json": null, "supabase/migrations/1.sql": sql }), base);
});

test("input: any other content is a TypeError naming the file, before anything is scanned", () => {
  for (const bad of [42, {}, [1, 2], true, () => "x", Symbol("x")]) {
    assert.throws(() => scanFiles(new Map([["a.ts", "x"], ["supabase/migrations/1.sql", bad]])), (e) => e instanceof TypeError && e.message.includes('"supabase/migrations/1.sql"'));
  }
  // The marker readFolder uses means nothing without readFolder's reader.
  assert.throws(() => scanFiles(new Map([["a.ts", READ_RULES.LAZY]])), (e) => e instanceof TypeError && e.message.includes('"a.ts"'));
  for (const bad of [null, "x", ["a.ts"], 5, new Uint8Array(2)]) assert.throws(() => scanFiles(bad), TypeError);
});

test("paths: \\ is read as /, before the folders to skip, and a leading ./ is dropped", () => {
  const r = scanFiles(new Map([["node_modules\\pkg\\x.ts", "const k = import.meta.env.VITE_OPENAI_API_KEY;\n"], [".\\src\\a.ts", "const k = import.meta.env.VITE_STRIPE_SECRET_KEY;\n"], ["./supabase/migrations/1.sql", OPEN], ["supabase\\config.toml", "[functions.pay]\nverify_jwt = false\n"]]));
  assert.deepEqual(ids(r), ["scan:no-rls:notes", "scan:public-secret:VITE_STRIPE_SECRET_KEY", "scan:verify-jwt:pay"]);
  assert.equal(r.files, 3, "the file under node_modules is skipped");
  assert.equal(r.findings.find((f) => f.id.startsWith("scan:public-secret")).where, "src/a.ts:1");
  assert.equal(r.findings.find((f) => f.id === "scan:no-rls:notes").where, "supabase/migrations/1.sql:1");
  assert.equal(r.skippedPaths, undefined, "nothing was dropped");
  // The same holds for the lists in opts.
  const env = scanFiles(new Map([[".\\.env", "STRIPE_SECRET_KEY=sk_test_value\n"]]), { tracked: [".\\.env"] });
  assert.ok(env.findings.some((f) => f.id === "scan:env-tracked"));
  assert.deepEqual(scanFiles(new Map([["vendor2\\x\\a.sql", OPEN]]), { nested: ["vendor2\\x\\"] }).files, 0);
});

test("paths: a path that leaves the project is dropped with the reason; NUL is refused, other control characters are removed", () => {
  const r = scanFiles(new Map([
    ["/etc/passwd.json", "{}"],
    ["C:\\Users\\me\\a.sql", OPEN],
    ["src/../../outside.sql", OPEN],
    ["supabase/../x.sql", OPEN],
    ["supabase/migrations/1\0.sql", OPEN],
    ["supabase/migrations/2\n.sql", OPEN],
    ["src/a.ts", "x"],
  ]));
  const reasons = Object.fromEntries(r.skippedPaths.map((s) => [s.path, s.reason]));
  assert.match(reasons["/etc/passwd.json"], /absolute/);
  assert.match(reasons["C:\\Users\\me\\a.sql"], /absolute/);
  assert.match(reasons["src/../../outside.sql"], /\.\./);
  assert.match(reasons["supabase/../x.sql"], /\.\./);
  assert.match(reasons["supabase/migrations/1?.sql"], /NUL/);
  assert.equal(r.skippedPaths.length, 5);
  // A refused migration is never passed over as clean; the one with a newline in its name is read as 2.sql.
  assert.deepEqual(r.unread, ["supabase/migrations/1?.sql"]);
  assert.equal(r.files, 2);
  assert.ok(r.findings.some((f) => f.where === "supabase/migrations/2.sql:1"));
  assert.ok(r.skippedPaths.every((s) => !/[\u0000-\u001f]/.test(s.path)), "no control characters in the report");
  // Two names that clean up to the same path: the first is read, the second is listed, and a migration counts as unread.
  const dup = scanFiles(new Map([["supabase/migrations/1.sql", "alter table notes enable row level security;"], ["supabase\\migrations\\1.sql", OPEN]]));
  assert.deepEqual(dup.skippedPaths, [{ path: "supabase/migrations/1.sql", reason: "the same path as another file" }]);
  assert.deepEqual(dup.unread, ["supabase/migrations/1.sql"]);
  // "../.env" stays: that is how a tracked .env above the project folder is sent.
  const up = scanFiles(new Map([["../.env", "STRIPE_SECRET_KEY=sk_test_value\n"]]), { tracked: [".env", "app/a.ts"], prefix: "app" });
  assert.ok(up.findings.some((f) => f.id === "scan:env-tracked" && f.where === "../.env"));
  assert.equal(up.skippedPaths, undefined);
});

test("limits: a scan that reaches maxFindings, maxBytes or its deadline stops, says so, and is never clean", () => {
  const many = Array.from({ length: 50 }, (_, i) => `const a${i} = import.meta.env.VITE_SVC${i}_SECRET;`).join("\n");
  const r = scanFiles(new Map([["src/a.ts", many]]), { maxFindings: 10 });
  assert.equal(r.findings.length, 10);
  assert.deepEqual(r.stopped, { reason: "findings", limit: 10 });
  assert.equal(r.truncated, true);
  // Stopped between two migrations: the table switched on in the second is not reported open.
  const sql = new Map([...SUPA, ["supabase/migrations/1.sql", OPEN], ["supabase/migrations/2.sql", "alter table notes enable row level security;\n"]]);
  assert.deepEqual(ids(scanFiles(sql)), []);
  const cut = scanFiles(sql, { maxBytes: 10 });
  assert.deepEqual(cut.stopped, { reason: "bytes", limit: 10 });
  assert.equal(cut.truncated, true);
  assert.deepEqual(ids(cut), [], "no table reported open from half the migrations");
  let t = 0;
  const late = scanFiles(sql, { deadlineMs: 5, now: () => (t += 10) });
  assert.equal(late.stopped.reason, "time");
  assert.equal(late.truncated, true);
  // Without limits, everything is read.
  assert.equal(scanFiles(new Map([["src/a.ts", many]]), { maxFindings: Infinity }).findings.length, 50);
  assert.equal(HOSTED_LIMITS.maxFindings > 0 && HOSTED_LIMITS.maxBytes > 0, true);
  assert.equal(scanFiles(sql).stopped, undefined);
});

test("limits: the command line sets none, so a big project is read in full", () => {
  const many = Array.from({ length: HOSTED_LIMITS.maxFindings + 20 }, (_, i) => `const a${i} = import.meta.env.VITE_SVC${i}_SECRET;`).join("\n");
  const dir = project({ "src/a.ts": many });
  const r = codeScan(dir);
  assert.equal(r.findings.length, HOSTED_LIMITS.maxFindings + 20);
  assert.equal(r.stopped, undefined);
  assert.equal(scanFiles(new Map([["src/a.ts", many]])).stopped.reason, "findings", "a hosted call stops at the default");
  fs.rmSync(dir, { recursive: true });
});

test("readFolder: code is read when the scan reaches it; .env files are read now; an unreadable file is counted and, if it matters, unread", () => {
  const dir = project({ "supabase/migrations/1.sql": OPEN, "supabase/migrations/2.sql": OPEN, "src/a.ts": "x", ".env": "A=1\n", "package.json": "{}" });
  const { files } = readFolder(dir);
  assert.equal(files.get("src/a.ts"), READ_RULES.LAZY);
  assert.equal(files.get("supabase/migrations/1.sql"), READ_RULES.LAZY);
  assert.ok(Buffer.isBuffer(files.get(".env")));
  const before = codeScan(dir);
  assert.deepEqual(before.unread, []);
  const locked = path.join(dir, "supabase/migrations/2.sql");
  fs.chmodSync(locked, 0);
  let unreadable = false;
  try {
    fs.readFileSync(locked);
  } catch {
    unreadable = true;
  }
  if (unreadable) {
    const r = codeScan(dir);
    assert.deepEqual(r.unread, ["supabase/migrations/2.sql"]);
    assert.equal(r.files, before.files, "still counted");
  }
  fs.chmodSync(locked, 0o644);
  fs.rmSync(dir, { recursive: true });
});

test("SQL names: quoted names keep their case and may hold any character; unquoted ones fold to lower case", () => {
  const scan = (sql) => ids(scanFiles(new Map([...SUPA, ["supabase/migrations/1.sql", sql]])));
  // The report that started this: a hyphen in a quoted name.
  assert.deepEqual(scan('create table "my-table" (id int);\nalter table "my-table" enable row level security;\n'), []);
  assert.deepEqual(scan('create table public."my-table" (id int);\nalter table public."my-table" enable row level security;\n'), []);
  assert.deepEqual(scan('create table "public"."my-table" (id int);\nalter table only "public"."my-table" enable row level security;\n'), []);
  assert.deepEqual(scan('create table "my-table" (id int);\nalter table public."my-table" enable row level security;\n'), []);
  assert.deepEqual(scan('create table if not exists "user profiles" (id int);\nalter table if exists "user profiles" enable row level security;\n'), []);
  assert.deepEqual(scan('create table "a""b" (id int);\nalter table "a""b" enable row level security;\n'), []);
  // Case: unquoted names fold, quoted ones don't.
  assert.deepEqual(scan("create table Orders (id int);\nalter table ORDERS enable row level security;\n"), []);
  assert.deepEqual(scan('create table "orders" (id int);\nalter table Orders enable row level security;\n'), []);
  assert.deepEqual(scan('create table "Orders" (id int);\nalter table "Orders" enable row level security;\n'), []);
  assert.deepEqual(scan('create table "Orders" (id int);\nalter table orders enable row level security;\n'), ["scan:no-rls:Orders"]);
  // Still reported when it is really off, under its real name, with a fix that is valid SQL.
  const r = scanFiles(new Map([...SUPA, ["supabase/migrations/1.sql", 'create table public."my-table" (id int);\n']]));
  assert.deepEqual(ids(r), ["scan:no-rls:my-table"]);
  assert.match(r.findings[0].fix, /alter table public\."my-table" enable row level security;/);
  // Another schema is not the API's.
  assert.deepEqual(scan('create table "other"."my-table" (id int);\n'), []);
  // Renamed, disabled, dropped and created at run time.
  assert.deepEqual(scan('create table "a-b" (id int);\nalter table "a-b" enable row level security;\nalter table "a-b" rename to "c-d";\n'), []);
  assert.deepEqual(scan('create table "a-b" (id int);\nalter table "a-b" enable row level security;\nalter table "a-b" disable row level security;\n'), ["scan:no-rls:a-b"]);
  assert.deepEqual(scan('create table "a-b" (id int);\ndrop table "a-b";\n'), ["scan:destructive:supabase/migrations/1.sql"]);
  assert.deepEqual(scan(`create table "a-b" (id int);\ndo $$ begin execute 'alter table public."a-b" enable row level security'; end $$;\n`), []);
  assert.deepEqual(scan(`create table "Big-One" (id int);\ndo $$ declare t text; begin foreach t in array array['Big-One'] loop execute format('alter table %I enable row level security', t); end loop; end $$;\n`), []);
  // Policies and views on quoted names.
  assert.deepEqual(scan('create table "my-table" (id int);\nalter table "my-table" enable row level security;\ncreate policy "Anyone can delete" on public."my-table" for delete using (true);\n'), ["scan:policy-true:my-table:delete"]);
  assert.deepEqual(scan('create table "my-table" (id int);\nalter table "my-table" enable row level security;\ncreate policy "Anyone can delete" on public."my-table" for delete using (true);\ndrop policy "Anyone can delete" on "my-table";\n'), []);
  assert.deepEqual(scan('create view "my-view" as select 1;\n'), ["scan:view-definer:my-view"]);
  assert.deepEqual(scan('create view "my-view" as select 1;\nalter view "my-view" set (security_invoker = on);\n'), []);
});
