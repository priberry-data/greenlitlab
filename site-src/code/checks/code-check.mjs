// npm test: the engine of the page against the command itself, on the same files. Kept out of the main test run,
// which has no installed packages.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import nodePath from "node:path";
import zlib from "node:zlib";
import { hash, SITE } from "../stamp.mjs";
import * as E from "./.engine.mjs";
import { check } from "../node_modules/launch-blockers/src/check.mjs";

const enc = (t) => new TextEncoder().encode(t);
const list = (o, wrap = "my-app-main/") => Object.entries(o).map(([p, t]) => ({ path: wrap + p, size: enc(t).length, read: () => enc(t) }));
const app = {
  "package.json": '{"dependencies":{"react":"19.0.0","vite":"7.0.0"}}',
  "vite.config.ts": "export default {}",
  "src/ai.ts": "export const key = import.meta.env.VITE_OPENAI_API_KEY;",
  "supabase/migrations/20260101000000_init.sql": 'create table public.patients (id uuid, phone text);\ncreate table public."<img src=x>" (email text);',
  "supabase/functions/chat/index.ts": 'Deno.serve(async (r) => fetch("https://api.openai.com/v1/chat/completions", { method: "POST", headers: { Authorization: `Bearer ${Deno.env.get("OPENAI_API_KEY")}` }, body: await r.text() }));',
  "supabase/config.toml": "[functions.chat]\nverify_jwt = false\n",
  ".env": "DATABASE_PASSWORD=made-up-value-for-tests\n",
};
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
// A small ZIP writer: { name: text }, with the comment GitHub writes.
function zip(files, { comment = "", store = false, lie = 0 } = {}) {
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
const wrapped = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [`my-app-main/${k}`, v]));

test("the page says what the command says", () => {
  const page = JSON.parse(JSON.stringify(E.run(list(app)))), command = onDisk(app);
  assert.equal(page.status, "BLOCKED");
  assert.ok(page.blocking.length >= 4);
  assert.match(page.notChecked.find((n) => /\.env/.test(n.what)).how, /Download ZIP/);
  for (const r of [page, command]) r.notChecked = r.notChecked.filter((n) => !/\.env/.test(n.what));
  assert.deepEqual(page, command);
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
  const P = nodePath.posix, Q = E.path;
  for (const [a, b] of [["/a/b", "../c"], ["/a", "b/./c/"], ["a", "../../x"], ["", "b"], ["/", "x"], ["/a/b/", "/c"]]) {
    assert.equal(Q.join(a, b), P.join(a, b).replace(/(.)\/$/, "$1"), `join ${a} ${b}`);
    assert.equal(Q.relative(Q.resolve("/", a), Q.resolve("/", b)), P.relative(P.resolve("/", a), P.resolve("/", b)), `relative ${a} ${b}`);
  }
  for (const p of ["/a/b", "a", "/a", "a/b/c.ts", "/"]) assert.deepEqual([Q.dirname(p), Q.basename(p)], [P.dirname(p), P.basename(p)], p);
});
test("the built page file is current and has no way to call out", () => {
  const js = fs.readFileSync(new URL("../../../site/code/worker.js", import.meta.url), "utf8");
  assert.doesNotMatch(js, /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts)\s*\(/);
  const headers = fs.readFileSync(new URL("../../../site/_headers", import.meta.url), "utf8");
  assert.match(headers.slice(headers.indexOf("/code/*")), /! Content-Security-Policy[\s\S]*connect-src 'none'/);
  assert.doesNotMatch(fs.readFileSync(new URL("../../../site/code/app.js", import.meta.url), "utf8"), /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
});

test("the page asks for exactly the files that were built, and names the release it runs", () => {
  const html = fs.readFileSync(new URL("index.html", SITE), "utf8"), app = fs.readFileSync(new URL("app.js", SITE), "utf8");
  assert.ok(app.includes(`"/code/worker.js?v=${hash("worker.js")}"`));
  assert.ok(html.includes(`"/code/app.js?v=${hash("app.js")}"`));
  assert.ok(html.includes(`"/code/code.css?v=${hash("code.css")}"`));
  const { version } = JSON.parse(fs.readFileSync(new URL("../node_modules/launch-blockers/package.json", import.meta.url), "utf8"));
  assert.ok(html.includes(`Launch Blockers</a> ${version}`));
});
