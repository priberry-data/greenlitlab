import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const bin = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "greenlit.mjs");
const run = (...args) => spawnSync(process.execPath, [bin, "scan", ...args], { encoding: "utf8", env: { ...process.env, PRIBERRY_NO_TIPS: "1" } });

test("scan of a folder with no code says nothing was checked, and --fail-on doesn't pass it", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "greenlit-empty-"));
  const plain = run(dir);
  assert.equal(plain.status, 0);
  assert.match(plain.stdout, /so nothing was checked/);
  assert.doesNotMatch(plain.stdout, /Nothing found/);
  const ci = run(dir, "--fail-on", "high");
  assert.equal(ci.status, 3);
  assert.match(ci.stderr, /nothing was checked/);
  fs.writeFileSync(path.join(dir, "index.js"), "console.log(1);\n");
  const code = run(dir, "--fail-on", "high");
  assert.equal(code.status, 0);
  assert.match(code.stdout, /Nothing found/);
});
