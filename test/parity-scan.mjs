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
// 0.6.5 rewrote the fix and the prompt for a rule that lets everyone in, and the prompt for a table without Row Level
// Security, a view that skips it, open file storage roles in user_metadata and functions that skip the sign-in check, on purpose (test/policy-advice.test.mjs tests the new words). Its id, severity, place, title and reason must still be 0.5.4's.
// 0.6.10 did the same for Firebase rules (the last tests in test/policy-advice.test.mjs) and functions with full rights
// (test/function-access.test.mjs).
// 0.6.11 did it for leaked keys, login secrets, .env files, payment webhooks and views on auth.users (test/fix-words.test.mjs), `first` included.
const REWORDED = /^scan:(public-secret|key-in-code|service-role-literal|service-role-client|service-role-in-bundle|ai-in-browser|auth-secret-fallback|hardcoded-auth-secret|webhook|google-key|env-tracked|env-review|view-auth-users|matview-exposed|policy-true|no-rls|view-definer|public-bucket|storage-open|policy-user-metadata|verify-jwt|firebase-open|firebase-signed-in|definer-function):/;
const sameAsBefore = (r) => JSON.parse(JSON.stringify(r), (k, v) => (v && typeof v === "object" && REWORDED.test(v.id ?? "") ? { ...v, fix: undefined, first: undefined, prompt: undefined } : v));
let checks = 0;
let snapshots = 0;
process.on("exit", () => checks && process.stderr.write(`\nPARITY_CHECKS=${checks} SNAPSHOT_CHECKS=${snapshots}\n`));

export function codeScan(dir) {
  const folder = engine.codeScan(dir); // a missing folder throws here, as the test expects
  const key = fixtureKey(dir);
  assert.ok(key in SNAPSHOTS, `no 0.5.4 result recorded for this fixture (${key}): a new or changed fixture needs one`);
  assert.deepStrictEqual(sameAsBefore(comparable(folder)), sameAsBefore(SNAPSHOTS[key]), `the scan differs from greenlitlab 0.5.4 for ${dir}`);
  snapshots++;
  const { files, opts } = readTree(dir);
  assert.deepStrictEqual(comparable(engine.scanFiles(files, opts)), comparable(folder), `the in-memory scan differs from the folder scan for ${dir}`);
  checks++;
  return folder;
}
