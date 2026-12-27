// The mistakes people make the first time, and what Greenlit says to them.
import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { siteScan, explainError, renderSite, compare } from "../src/grade.mjs";

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "greenlit.mjs");
const run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8", input: "" });
const page = (js) => async (u) => {
  const p = new URL(u).pathname;
  if (p === "/") return new Response('<!doctype html><html><head><title>Shop</title><script type="module" src="/a.js"></script></head><body></body></html>', { headers: { "content-type": "text/html" } });
  if (p === "/a.js") return new Response(js, { headers: { "content-type": "text/javascript" } });
  return new Response("no", { status: 404 });
};

test("--mine never says the database was checked when none was found", async () => {
  const r = await siteScan("shop.example", { mine: true, fetcher: page("console.log('hello from the shop')") });
  assert.ok(r.findings.some((f) => f.id === "coverage:no-database"));
  const text = renderSite(r, null, { color: false });
  assert.match(text, /No database was checked/);
  assert.doesNotMatch(text, /database checked with counts/);
  const plain = await siteScan("shop.example", { fetcher: page("console.log('hello from the shop')") });
  assert.ok(!plain.findings.some((f) => f.id === "coverage:no-database"), "only when the owner asked");
  assert.equal(r.score, plain.score, "it doesn't move the grade");
});

test("an address on your own computer gets its own explanation", () => {
  for (const u of ["localhost:3000", "http://localhost:3000", "http://127.0.0.1:5173/", "http://192.168.1.4:3000", "http://[::1]:3000"]) assert.match(explainError(`"${u}" doesn't look like a web address`), /your own computer/, u);
  for (const u of ["myapp", "localhosting", "10ten"]) assert.doesNotMatch(explainError(`"${u}" doesn't look like a web address`), /your own computer/, u);
  const r = run("http://localhost:3000");
  assert.equal(r.status, 1);
  assert.match(r.stderr, /greenlitlab scan/);
});

test("options without an address, a folder and a missing file are usage mistakes (2)", () => {
  for (const [args, says] of [[["--mine"], /which app\?.*--mine/], [["--fail-on", "high"], /which app\?/], [["."], /is a folder/], [["./my-app"], /scan \.\/my-app/], [["C:\\code\\app"], /is a folder/], [["advisor", "nofile.json"], /no file called nofile\.json/]]) {
    const r = run(...args);
    assert.equal(r.status, 2, args.join(" "));
    assert.match(r.stderr, says);
  }
});

test("--fail-on: an app that couldn't be checked is a 3, not a 1", () => {
  assert.equal(run("http://localhost:3000", "--fail-on", "high").status, 3);
});

test("a note about what couldn't be checked is never listed as new or fixed", async () => {
  const r = await siteScan("shop.example", { mine: true, fetcher: page("console.log('hello from the shop')") });
  const without = { at: "2026-12-27", score: r.score, grade: r.grade, findings: r.findings.filter((f) => !f.id.startsWith("coverage:")) };
  assert.deepEqual(compare(without, r).new, []);
  assert.deepEqual(compare({ ...without, findings: r.findings }, { ...r, findings: without.findings }).fixed, []);
});

test("the website refuses your own computer's addresses, and says why", async () => {
  const { publicTarget } = await import("../web/guard.js");
  for (const u of ["localhost:3000", "http://localhost", "localhost.", "app.localhost:8080", "http://127.0.0.1:5173/x", "http://127.1", "http://0.0.0.0:3000", "http://10.0.0.5", "http://192.168.1.4:3000", "http://172.20.0.2", "http://[::1]:3000", "http://mac.local:3000"]) {
    const t = publicTarget(u);
    assert.equal(t.url, undefined, u);
    assert.match(t.error, /your own computer or network/, u);
  }
  for (const u of ["http://8.8.8.8", "myapp.lovable.app:8443", "172.15.0.1", "http://[fd00::1]"]) assert.ok(publicTarget(u).error && !/own computer/.test(publicTarget(u).error), u);
  assert.equal(publicTarget("localhost.example.dev").url, "https://localhost.example.dev/");
});
