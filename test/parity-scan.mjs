// Test helper for parity.test.mjs: the scan module with codeScan wrapped. Each call scans the folder (readFolder,
// then scanFiles) and also scans readTree's in-memory copy of it with scanFiles, and fails if the two differ.
import assert from "node:assert";
import * as engine from "../src/scan.mjs";
import { readTree } from "./tree.mjs";

export * from "../src/scan.mjs";

let checks = 0;
process.on("exit", () => checks && process.stderr.write(`\nPARITY_CHECKS=${checks}\n`));
// The order other checkouts are listed in follows each reader's walk; the set is what must match.
const norm = (r) => ({ ...r, nested: [...r.nested].sort() });

export function codeScan(dir) {
  const folder = engine.codeScan(dir); // a missing folder throws here, as the test expects
  const { files, opts } = readTree(dir);
  assert.deepStrictEqual(norm(engine.scanFiles(files, opts)), norm(folder), `the in-memory scan differs from the folder scan for ${dir}`);
  checks++;
  return folder;
}
