// Test helper for parity.test.mjs: the scan module with codeScan wrapped. Each call scans the folder (readFolder,
// then scanFiles), checks the result against what greenlitlab 0.5.4 gave for the same fixture
// (test/snapshots/scan-0.5.4.json, captured from the released package), and also scans readTree's in-memory copy of
// the folder with scanFiles. It fails if any of the three differ.
import assert from "node:assert";
import fs from "node:fs";
import * as engine from "../src/scan.mjs";
import { readTree } from "./tree.mjs";
import { fixtureKey, comparable } from "./snapshot.mjs";

export * from "../src/scan.mjs";

const SNAPSHOTS = JSON.parse(fs.readFileSync(new URL("./snapshots/scan-0.5.4.json", import.meta.url), "utf8"));
let checks = 0;
let snapshots = 0;
process.on("exit", () => checks && process.stderr.write(`\nPARITY_CHECKS=${checks} SNAPSHOT_CHECKS=${snapshots}\n`));

export function codeScan(dir) {
  const folder = engine.codeScan(dir); // a missing folder throws here, as the test expects
  const key = fixtureKey(dir);
  assert.ok(key in SNAPSHOTS, `no 0.5.4 result recorded for this fixture (${key}): a new or changed fixture needs one`);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(comparable(folder))), SNAPSHOTS[key], `the scan differs from greenlitlab 0.5.4 for ${dir}`);
  snapshots++;
  const { files, opts } = readTree(dir);
  assert.deepStrictEqual(comparable(engine.scanFiles(files, opts)), comparable(folder), `the in-memory scan differs from the folder scan for ${dir}`);
  checks++;
  return folder;
}
