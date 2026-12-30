// npm test: the engine of the page against the command itself, on the same files. Kept out of the main test run,
// which has no installed packages.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import nodePath from "node:path";
import { app, wrapped, zip } from "./sample.mjs";
import { hash, SITE } from "../stamp.mjs";
import { changeLine, compare, projectName, sameProject } from "../../../site/code/compare.js";
import * as E from "./.engine.mjs";
import { execFileSync } from "node:child_process";
import { check } from "../node_modules/launch-blockers/src/check.mjs";

const enc = (t) => new TextEncoder().encode(t);
const list = (o, wrap = "my-app-main/") => Object.entries(o).map(([p, t]) => ({ path: wrap + p, size: enc(t).length, read: () => enc(t) }));
function onDisk(files) {
  const dir = fs.mkdtempSync(nodePath.join(os.tmpdir(), "code-check-"));
  try {
    for (const [p, t] of Object.entries(files)) {
      fs.mkdirSync(nodePath.dirname(nodePath.join(dir, p)), { recursive: true });
      fs.writeFileSync(nodePath.join(dir, p), t);
    }
    const { dir: _, ...r } = check(dir);
    return JSON.parse(JSON.stringify(r));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
test("the page says what the command says", () => {
  const { paths, ...page } = JSON.parse(JSON.stringify(E.run(list(app)))), command = onDisk(app);
  assert.equal(paths.length, page.files); // only the page needs the names, to compare two checks
  assert.equal(page.status, "BLOCKED");
  assert.ok(page.blocking.length >= 4);
  assert.match(page.notChecked.find((n) => /\.env/.test(n.what)).how, /Download ZIP/);
  for (const r of [page, command]) r.notChecked = r.notChecked.filter((n) => !/\.env/.test(n.what));
  assert.deepEqual(page, command);
});
// The released npm package, run as a visitor would run it.
function rolelockOnDisk(files) {
  const dir = fs.mkdtempSync(nodePath.join(os.tmpdir(), "code-check-"));
  try {
    for (const [p, t] of Object.entries(files)) {
      fs.mkdirSync(nodePath.dirname(nodePath.join(dir, p)), { recursive: true });
      fs.writeFileSync(nodePath.join(dir, p), t);
    }
    const bin = nodePath.resolve(import.meta.dirname, "../node_modules/rolelock/dist/rolelock.mjs");
    try {
      return JSON.parse(execFileSync(process.execPath, [bin, "--json", "."], { cwd: dir, stdio: ["ignore", "pipe", "ignore"] }));
    } catch (e) {
      return JSON.parse(e.stdout); // it leaves with 1 or 2 when it found something
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
test("the second check says what the released Rolelock says", async () => {
  const sql = "supabase/migrations/20260102000000_profiles.sql";
  for (const files of [app, { [sql]: "create table public.a (id int);" }, { [sql]: "this is not sql;" }, { "supabase/config.toml": "" }, { "Supabase/migrations/1_a.sql": "select 1;" }]) {
    const page = await E.roles(list(files)), command = rolelockOnDisk(files);
    assert.equal(page.verdict, command.verdict);
    assert.equal(page.version, command.version);
    assert.deepEqual(page.findings.map((f) => [f.title, f.where, f.prompt]), command.findings.map((f) => [f.title, f.where, f.prompt]));
    assert.equal(page.notChecked.length, command.notChecked.length);
    assert.equal(page.places.length, command.touchPoints.length);
  }
  const mine = await E.roles(list(app));
  assert.ok(mine.findings.some((f) => /raise their own role/.test(f.title)));
});
test("a table made in the dashboard is said to be missing from the files", async () => {
  const r = await E.roles(list({ "supabase/migrations/20260101000000_a.sql": "alter table public.somewhere add column role text;" }));
  assert.equal(r.verdict, "NOT CHECKED");
  assert.match(r.notChecked[0].how, /dashboard/);
});
test("which findings block is Rolelock's own rule", () => {
  const f = (severity, confidence) => ({ id: `${severity}${confidence}`, check: "b", title: "t", severity, confidence, where: "a.sql:1", why: "", prompt: "", gaps: ["a gap"], assumptions: ["an assumption"] });
  const r = E.forPage({ version: "0", verdict: "BLOCKED", findings: [f("high", "likely"), f("critical", "confirmed"), f("high", "possible"), f("medium", "likely")], notChecked: [], touchPoints: [], ignored: [], notVisible: ["Whether these migrations are applied: x", "Client-side code"] });
  assert.deepEqual(r.findings.map((x) => x.blocks), [true, true, false, false]);
  assert.deepEqual(r.findings[0].gaps, ["a gap", "an assumption"]);
  assert.equal(r.unseen.length, 1);
});
test("the second check never says all clear when it couldn't read something", async () => {
  assert.equal(await E.roles(list({ "src/a.ts": "" })), null, "no Supabase folder: nothing is said");
  assert.equal((await E.roles(list({ "supabase/readme.md": "notes" }))).empty, true);
  assert.equal((await E.roles(list(app), { timeBudgetMs: 0 })).verdict, "NOT CHECKED");
  assert.equal((await E.roles(list({ "supabase/migrations/1_a.sql": "\u0000 nonsense (" }))).verdict, "NOT CHECKED");
});
test("GitHub's ZIP: a committed .env is found; any other ZIP can't say", async () => {
  const gh = await E.readZip(zip(wrapped(app), { comment: "a".repeat(40) }), E.wanted), other = await E.readZip(zip(wrapped(app)), E.wanted);
  assert.deepEqual([gh.github, other.github], [true, false]);
  const committed = (z) => E.run(z.files, z).blocking.some((f) => /\.env file is saved/.test(f.title));
  assert.deepEqual([committed(gh), committed(other)], [true, false]);
});
test("folders around the project", () => {
  const paths = (l) => E.unwrap(l).map((f) => f.path);
  assert.deepEqual(paths(list({ "a.ts": "" })), ["a.ts"]);
  assert.deepEqual(paths(list({ "a.ts": "" }, "x-main/x-main/")), ["a.ts"], "Windows' unzip");
  assert.deepEqual(paths(list({ "a.ts": "" }, "work/x-main/")), ["x-main/a.ts"], "another folder stays, as in the command");
  assert.deepEqual(paths(list({ "migrations/1.sql": "" }, "supabase/")), ["supabase/migrations/1.sql"]);
});
test("installed packages and git's store are left out, and nothing left says so", () => {
  assert.equal(E.wanted("a/node_modules/x/i.js"), false);
  assert.equal(E.wanted("a/.git/HEAD"), false);
  assert.equal(E.wanted("a/.gitignore"), true);
  assert.equal(E.run([]).status, "NOT CHECKED");
  assert.equal(E.run(list({ "photo.png": "x" })).status, "NOT CHECKED");
});
test("one project never leaks into the next report", () => {
  E.run(list(app));
  assert.equal(E.run(list({ "src/a.ts": "export {}", "package.json": "{}" })).blocking.length, 0);
});
test("ZIPs: stored files, damage, lies about size, climbing paths", async () => {
  const ok = await E.readZip(zip({ "a/b.ts": "hi" }, { store: true }));
  assert.equal(new TextDecoder().decode(ok.files[0].read()), "hi");
  await assert.rejects(E.readZip(enc("not a zip at all, just text")), /isn't a ZIP/);
  await assert.rejects(E.readZip(new Uint8Array(0)), /isn't a ZIP/);
  await assert.rejects(E.readZip(zip({ "a.ts": "x".repeat(5000) }, { lie: -4000 })), /damaged/, "unpacks to more than it says");
  await assert.rejects(E.readZip(zip({ "a.ts": "x".repeat(5000) }, { lie: 4000 })), /damaged/);
  const half = zip(app);
  await assert.rejects(E.readZip(half.slice(0, half.length / 2)), /ZIP/);
  assert.deepEqual((await E.readZip(zip({ "../up.ts": "x", "/abs.ts": "x", "a\\b.ts": "x" }))).files.map((f) => f.path), ["a/b.ts"]);
});
test("the stand-ins do what Node does", () => {
  for (const s of ["", "abc", "é".repeat(100), "x".repeat(55), "x".repeat(56), "x".repeat(64), "y".repeat(5000)]) assert.equal(E.sha1(s), crypto.createHash("sha1").update(s).digest("hex"), s.slice(0, 9));
  for (const s of ["", "abc", "é".repeat(100), "x".repeat(55), "x".repeat(56), "x".repeat(64), "y".repeat(5000)]) assert.equal(E.sha256(enc(s)), crypto.createHash("sha256").update(s).digest("hex"), s.slice(0, 9));
  const P = nodePath.posix, Q = E.path;
  for (const [a, b] of [["/a/b", "../c"], ["/a", "b/./c/"], ["a", "../../x"], ["", "b"], ["/", "x"], ["/a/b/", "/c"]]) {
    assert.equal(Q.join(a, b), P.join(a, b).replace(/(.)\/$/, "$1"), `join ${a} ${b}`);
    assert.equal(Q.relative(Q.resolve("/", a), Q.resolve("/", b)), P.relative(P.resolve("/", a), P.resolve("/", b)), `relative ${a} ${b}`);
  }
  for (const p of ["/a/b", "a", "/a", "a/b/c.ts", "/"]) assert.deepEqual([Q.dirname(p), Q.basename(p)], [P.dirname(p), P.basename(p)], p);
});
test("a second check says what changed, and never counts an unread part as gone", () => {
  const f = (title, where) => ({ title, where }), all = ["x.ts", "y.ts", "z.ts", "a.sql", ".env"];
  const c = (blocking, roles = null, more = {}) => ({ name: "app", label: "app.zip at 13:05", roles, ...more, r: { blocking, status: blocking.length ? "BLOCKED" : "CLEAR", paths: all, notChecked: [{ what: "live" }], other: [], ignored: [], ...more.r } });
  const say = (a, b) => { const x = compare(a, b); return x && [x.gone, x.still, x.added, x.unsure, x.partly]; };
  assert.deepEqual(say(c([f("A", "x.ts:3"), f("B", "y.ts:1")]), c([f("A", "x.ts:9"), f("C", "z.ts:1")])), [1, 1, 1, 0, false], "a moved line is the same hole");
  assert.deepEqual(say(c([f("A", "x.ts:3"), f("A", "x.ts:8")]), c([f("A", "x.ts:3")])), [1, 1, 0, 0, false], "two in one file");
  const roles = (verdict, ...findings) => ({ verdict, findings });
  assert.deepEqual(say(c([], roles("FINDINGS", f("R", "a.sql:1"))), c([], roles("NOTHING FOUND"))), [1, 0, 0, 0, false]);
  assert.equal(say(c([], roles("FINDINGS", f("R", "a.sql:1"))), c([], roles("NOT CHECKED"))), null, "unread is not gone");
  assert.equal(say(c([], roles("FINDINGS", f("R", "a.sql:1"))), c([], null)), null, "a missing database folder is not gone either");
  assert.deepEqual(say(c([f("T", "a.sql:1")]), c([], null, { r: { paths: ["x.ts"] } })), [0, 0, 0, 1, false], "a file left out of the second upload is not fixed");
  assert.deepEqual(say(c([f("Env", ".env")]), c([], null, { r: { notChecked: [{ what: "live" }, { what: "Whether a .env file is committed" }] } })), [0, 0, 0, 1, false], "a check that didn't run this time proves nothing");
  assert.deepEqual(say(c([f("A", "x.ts:3")]), c([], null, { r: { ignored: [{ title: "A", where: "x.ts:3", reason: "ok" }] } })), [0, 1, 0, 0, false], "ignored is not fixed");
  assert.deepEqual(say(c([f("A", "x.ts:3")]), c([], null, { r: { other: [f("A", "x.ts:3")] } })), [0, 1, 0, 0, false], "no longer blocking is still there");
  assert.deepEqual(say(c([f("A", "somewhere")]), c([])), [0, 0, 0, 1, false], "no file named");
  assert.deepEqual(say(c([f("A", "x.ts")], roles("FINDINGS", f("R", "a.sql:1"))), c([], roles("NOT CHECKED"))), [1, 0, 0, 0, true]);
  assert.equal(say(c([f("A", "x.ts")]), c([], null, { r: { status: "NOT CHECKED" } })), null);
  assert.equal(say(c([f("A", "x.ts")]), c([], null, { name: "other" })), null, "another project");
  assert.deepEqual(say(c([f("A", "x.ts")], roles("BLOCKED", f("R", "a.sql:1"))), c([], { ...roles("BLOCKED", f("Q", "y.ts:1")), notChecked: [{ what: "a part" }] })), [1, 0, 0, 0, true], "a blocking hole can hide an unread part");
  assert.deepEqual([["app", "app-2"], ["app 2", "app"], ["app", "app"], ["client-1", "client-2"], ["app", "apple"]].map(([a, b]) => sameProject(a, b)), [true, true, true, false, false]);
  assert.equal(say(null, c([f("A", "x.ts")])), null);
  assert.equal(new Set(["My-App-main.zip", "my-app (2).zip", "my-app-main (1).zip", "my-app"].map(projectName)).size, 1);
  assert.match(changeLine(compare(c([f("A", "x.ts"), f("T", "gone.sql")]), c([]))), /^Since your check of app\.zip at 13:05: 1 no longer found, 0 still there, 0 new\. 1 couldn't be compared/);
});
test("the real check: leaving the database folder out is not a fix, and the paths match the findings", () => {
  const list = (o) => Object.entries(o).map(([path, t]) => ({ path, size: t.length, read: () => new TextEncoder().encode(t) }));
  const sql = "create table public.patients (id uuid primary key, name text);", key = { "shop/package.json": "{}", "shop/src/a.ts": "export {}" };
  const at = (o) => ({ name: "shop", label: "shop.zip at 13:05", roles: null, r: E.run(list(o)) });
  const one = at({ ...key, "shop/supabase/migrations/1_init.sql": sql }), n = one.r.blocking.length;
  assert.ok(n > 0);
  for (const f of one.r.blocking) assert.ok(one.r.paths.some((p) => f.where.startsWith(p)), f.where);
  const left = compare(one, at(key)), fixed = compare(one, at({ ...key, "shop/supabase/migrations/1_init.sql": sql, "shop/supabase/migrations/2_fix.sql": "alter table public.patients enable row level security;" }));
  assert.deepEqual([left.gone, left.unsure], [0, n]);
  assert.deepEqual([fixed.gone, fixed.unsure], [n, 0]);
});
test("the built page file is current and has no way to call out", () => {
  const js = fs.readFileSync(new URL("../../../site/code/worker.js", import.meta.url), "utf8");
  assert.doesNotMatch(js, /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts)\s*\(/);
  const headers = fs.readFileSync(new URL("../../../site/_headers", import.meta.url), "utf8");
  assert.match(headers.slice(headers.indexOf("/code/*")), /! Content-Security-Policy[\s\S]*connect-src 'none'/);
  assert.doesNotMatch(headers, /'unsafe-(eval|inline)'/);
  assert.doesNotMatch(fs.readFileSync(new URL("../../../site/code/app.js", import.meta.url), "utf8"), /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
});

test("the page asks for exactly the files that were built, and names the release it runs", () => {
  const html = fs.readFileSync(new URL("index.html", SITE), "utf8"), app = fs.readFileSync(new URL("app.js", SITE), "utf8");
  assert.ok(app.includes(`"/code/worker.js?v=${hash("worker.js")}"`));
  assert.ok(app.includes(`"/code/roles.js?v=${hash("roles.js")}"`));
  assert.ok(app.includes(`"/code/compare.js?v=${hash("compare.js")}"`));
  assert.ok(html.includes(`"/code/app.js?v=${hash("app.js")}"`));
  assert.ok(html.includes(`"/code/code.css?v=${hash("code.css")}"`));
  const { version } = JSON.parse(fs.readFileSync(new URL("../node_modules/launch-blockers/package.json", import.meta.url), "utf8"));
  assert.ok(html.includes(`Launch Blockers</a> ${version}`));
  const { release } = JSON.parse(fs.readFileSync(new URL("../rolelock-src/SOURCE.json", import.meta.url), "utf8"));
  assert.ok(html.includes(`Rolelock</a> ${release.slice(1)}`));
  assert.equal(release, `v${JSON.parse(fs.readFileSync(new URL("../node_modules/rolelock/package.json", import.meta.url), "utf8")).version}`);
});
