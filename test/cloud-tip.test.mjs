// The one Priberry Cloud line after `greenlit scan`'s report: in the human report only, off with PRIBERRY_NO_TIPS=1,
// no colour codes when stdout isn't a terminal, and never in --json, --prompt or the exit code.
// scan --json is compared byte for byte with what greenlitlab 0.6.2 printed for the same project
// (test/snapshots/scan-leaky-0.6.2.json; only the absolute folder path, "<dir>" there, differs per run).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const BIN = path.join(ROOT, "bin", "greenlit.mjs");
const TIP = "Run this check on every pull request: priberry.com/cloud";

// The leaky sample from launch-blockers, outside any git repository so the result is the same on every OS.
const LEAKY = {
  "package.json": '{"name":"leaky","scripts":{"deploy":"vercel --prod"},"dependencies":{"@supabase/supabase-js":"2"}}\n',
  "package-lock.json": "{}\n",
  "src/ai.ts": 'const key = import.meta.env.VITE_OPENAI_API_KEY;\nexport const ask = (q: string) => fetch("https://api.openai.com/v1/chat/completions", { headers: { Authorization: `Bearer ${key}` }, method: "POST", body: JSON.stringify({ q }) });\n',
  "supabase/migrations/20260101_init.sql": 'create table public.profiles (id uuid primary key, email text, full_name text);\ncreate table public.messages (id bigint primary key, user_id uuid, body text);\nalter table public.messages enable row level security;\ncreate policy "anyone reads" on public.messages for select using (true);\n',
};
function project(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gl-tip-"));
  for (const [f, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), body);
  }
  return dir;
}
function run(dir, args, env = {}) {
  const e = { ...process.env };
  delete e.PRIBERRY_NO_TIPS;
  delete e.FORCE_COLOR;
  return spawnSync(process.execPath, [BIN, ...args], { cwd: dir, encoding: "utf8", env: { ...e, ...env } });
}
const lines = (s) => s.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");

test("cloud line: the scan report ends with it, once, with no colour codes when piped", () => {
  for (const files of [LEAKY, { "src/a.ts": "export const a = 1;\n" }]) {
    const dir = project(files);
    const r = run(dir, ["scan", "."]);
    assert.equal(r.status, 0);
    assert.equal(lines(r.stdout).at(-1), TIP, "the last line is the cloud line");
    assert.equal(r.stdout.split(TIP).length - 1, 1, "printed once");
    assert.ok(!r.stdout.includes("\x1b"), "no colour codes in a pipe");
    assert.ok(!r.stderr.includes(TIP), "never on stderr");
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("cloud line: PRIBERRY_NO_TIPS=1 leaves it out and changes nothing else", () => {
  const dir = project(LEAKY);
  const on = run(dir, ["scan", "."]);
  const off = run(dir, ["scan", "."], { PRIBERRY_NO_TIPS: "1" });
  assert.ok(on.stdout.includes(TIP), "control: on by default");
  assert.ok(!off.stdout.includes("priberry.com/cloud"));
  assert.deepEqual(lines(off.stdout), lines(on.stdout).slice(0, -1));
  fs.rmSync(dir, { recursive: true, force: true });
});

test("cloud line: never in scan --json, whose bytes match greenlitlab 0.6.2, and exit codes stay the same", () => {
  const dir = project(LEAKY);
  assert.ok(run(dir, ["scan", "."]).stdout.includes(TIP), "control: on by default");
  const before = fs.readFileSync(path.join(ROOT, "test", "snapshots", "scan-leaky-0.6.2.json"), "utf8").replace(/\r\n/g, "\n");
  for (const env of [{}, { PRIBERRY_NO_TIPS: "1" }]) {
    const json = run(dir, ["scan", ".", "--json"], env);
    assert.ok(!(json.stdout + json.stderr).includes("priberry.com/cloud"));
    const out = json.stdout.replace(/\r\n/g, "\n");
    const where = JSON.parse(out).dir;
    assert.equal(path.basename(where), path.basename(dir));
    // 0.6.5, 0.6.9 and 0.6.10 each added a sentence to the prompt for a table without Row Level Security; the rest is 0.6.2's.
    // 0.6.11 changed the order for a leaked key, and who may call the function that holds it.
    const reworded = [["make a new one for your backend, then revoke this one straight away. What uses it stops until the change below is published.", "revoke it and make a new one."], [" (or, if visitors need it without signing in, limits how often it can be called)", ""]];
    for (const [now] of reworded) assert.equal(out.split(now).length, 2, now);
    const parts = reworded.reduce((t, [now, then]) => t.replace(now, then), out).replace(" Drop any old policy that lets everyone in.", "").split(" First list the policies the table already has: they start working once Row Level Security is on, so drop each one that lets in more people than it should. Keep any marked RESTRICTIVE: they only tighten access. If a table then answers \\\"permission denied for table\\\", grant it only to the roles that need it, and never grant a private table to anon. Don't let users change a row that holds their own role, plan, credits, balance or payments, or add one that sets them: only the server should write those.");
    assert.equal(parts.length, 2, "the new sentences, once");
    assert.equal(parts.join(""), before.replace('"dir": "<dir>"', `"dir": ${JSON.stringify(where)}`), "--json is byte for byte what 0.6.2 printed");
  }
  // --fail-on decides the exit code with or without the line.
  assert.equal(run(dir, ["scan", ".", "--fail-on", "high"]).status, 1);
  assert.equal(run(dir, ["scan", ".", "--fail-on", "high", "--json"]).status, 1);
  assert.equal(run(dir, ["scan", ".", "--fail-on", "high"], { PRIBERRY_NO_TIPS: "1" }).status, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("cloud line: not after advisor, questions, help or --version", () => {
  const dir = project({});
  const lints = JSON.stringify([{ name: "rls_disabled_in_public", level: "ERROR", detail: "Table public.x is public, but RLS has not been enabled.", metadata: { schema: "public", name: "x", type: "table" } }]);
  fs.writeFileSync(path.join(dir, "lints.json"), lints);
  for (const args of [["advisor", "lints.json"], ["questions"], ["--help"], ["--version"]]) {
    const r = run(dir, args);
    assert.ok(!(r.stdout + r.stderr).includes("priberry.com/cloud"), args.join(" "));
  }
  fs.rmSync(dir, { recursive: true, force: true });
});
