// The folder scan (codeScan) and the in-memory scan (scanFiles) must give the same result. Every fixture in
// owner.test.mjs is run both ways: that file is run as it is, with its codeScan swapped for parity-scan.mjs.
import test from "node:test";
import assert from "node:assert";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync, execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { scanFiles, readFolder, codeScan } from "../src/scan.mjs";
import { READ_RULES } from "../src/scan-files.mjs";

// readFolder's Map with every file read now (it normally reads each one when the scan reaches it).
const { LAZY } = READ_RULES;
const loaded = (files) => new Map([...files].map(([k, v]) => [k, v === LAZY ? files[LAZY](k) : v]));

const HERE = path.dirname(fileURLToPath(import.meta.url));
const url = (p) => pathToFileURL(p).href;

test("parity: every owner.test.mjs fixture gives greenlitlab 0.5.4's result, from the folder and from memory", () => {
  const src = fs.readFileSync(path.join(HERE, "owner.test.mjs"), "utf8");
  assert.ok(src.includes('from "../src/scan.mjs"'));
  const swapped = src.replace('from "../src/scan.mjs"', `from ${JSON.stringify(url(path.join(HERE, "parity-scan.mjs")))}`).replaceAll('from "../', `from "${url(path.join(HERE, ".."))}/`);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "greenlit-parity-"));
  const file = path.join(tmp, "owner.parity.mjs");
  fs.writeFileSync(file, swapped);
  const r = spawnSync(process.execPath, [file], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  fs.rmSync(tmp, { recursive: true, force: true });
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
  const checks = Number(/PARITY_CHECKS=(\d+)/.exec(r.stderr)?.[1] ?? 0);
  const snapshots = Number(/SNAPSHOT_CHECKS=(\d+)/.exec(r.stderr)?.[1] ?? 0);
  assert.ok(checks >= 18, `only ${checks} folder scans were compared`);
  assert.equal(snapshots, checks, "every folder scan was checked against greenlitlab 0.5.4's result");
});

const project = (files) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "greenlit-mem-"));
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
};
const git = (dir, ...args) => execFileSync("git", ["-C", dir, ...args], { stdio: "ignore" });

test("scanFiles: paths use / and contents may be strings or bytes", () => {
  const dir = project({ "package.json": "{}", "supabase/migrations/1.sql": "create table notes (id int);\n", "src/lib/a.ts": "const k = import.meta.env.VITE_OPENAI_API_KEY;\n" });
  const { files, opts } = readFolder(dir);
  assert.ok([...files.keys()].every((k) => !k.includes("\\")), "no backslash in a path, on Windows too");
  assert.ok(files.has("supabase/migrations/1.sql") && files.has("src/lib/a.ts"));
  const asText = new Map([...loaded(files)].map(([k, v]) => [k, v == null ? v : Buffer.from(v).toString("utf8")]));
  assert.deepStrictEqual(scanFiles(asText, opts), scanFiles(files, opts));
  assert.deepStrictEqual(scanFiles(files, opts), codeScan(dir));
  fs.rmSync(dir, { recursive: true });
});

test("scanFiles: a tracked .env sent without its values is a medium finding to review, never a blocker; the folder scan never gives it", () => {
  const dir = project({ "package.json": "{}", ".env": "VITE_SUPABASE_URL=https://x.supabase.co\n", "src/a.ts": "x" });
  git(dir, "init", "-q");
  git(dir, "add", "-f", ".env");
  const local = codeScan(dir);
  assert.ok(!local.findings.some((f) => f.id === "scan:env-review"), "the folder scan reads the values instead");
  assert.ok(!local.findings.some((f) => f.id === "scan:env-tracked"), "browser-safe values only: not flagged");
  const files = new Map([["package.json", "{}"], [".env", null], ["src/a.ts", "x"]]);
  const hosted = scanFiles(files, { tracked: [".env", "src/a.ts", "package.json"] });
  const f = hosted.findings.find((x) => x.id === "scan:env-review");
  assert.ok(f, "reported for review");
  assert.equal(f.severity, "medium");
  assert.equal(f.where, ".env");
  assert.ok(!hosted.findings.some((x) => x.id === "scan:env-tracked"));
  // Left out of the map altogether is the same as sent with no content.
  assert.ok(scanFiles(new Map([["src/a.ts", "x"]]), { tracked: [".env"] }).findings.some((x) => x.id === "scan:env-review"));
  // Examples and templates are never flagged; with values, the usual check runs.
  assert.ok(!scanFiles(new Map(), { tracked: [".env.example", "examples/app/.env"] }).findings.length);
  assert.ok(scanFiles(new Map([[".env", "STRIPE_SECRET_KEY=sk_test_value\n"]]), { tracked: [".env"] }).findings.some((x) => x.id === "scan:env-tracked"));
  // Without a tracked list, committed .env files can't be looked for, and the result says so.
  assert.equal(scanFiles(files).gitUnavailable, true);
  fs.rmSync(dir, { recursive: true });
});

test("scanFiles: a file sent without content that matters is reported unread; folder markers and outside paths are never scanned", () => {
  const r = scanFiles(new Map([["supabase/migrations/1.sql", null], ["supabase/", null], ["../x.sql", "create table t (id int);"], ["src/a.ts", "x"]]));
  assert.deepEqual(r.unread, ["supabase/migrations/1.sql"]);
  assert.equal(r.files, 2);
  assert.deepEqual(r.findings, []);
});

test("scanFiles: the package entry exports it, from a module that imports no fs, git or network", async () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(HERE, "..", "package.json"), "utf8"));
  const file = path.join(HERE, "..", pkg.main);
  const entry = await import(url(file));
  assert.equal(typeof entry.scanFiles, "function");
  const imports = [...fs.readFileSync(file, "utf8").matchAll(/^import\b[^;]*?from\s+"([^"]+)"/gm)].map((m) => m[1]).sort();
  assert.deepEqual(imports, ["./key-steps.mjs", "node:crypto", "node:path"]);
  assert.doesNotMatch(fs.readFileSync(path.join(HERE, "..", "src", "key-steps.mjs"), "utf8"), /\bimport\b|\brequire\b/, "one constant, nothing else");
  assert.equal((await import("../src/scan.mjs")).scanFiles, entry.scanFiles, "scan.mjs re-exports the same function");
});
