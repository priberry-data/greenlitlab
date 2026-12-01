// Test helper: a key for a fixture folder, and a scan result made comparable across machines. parity.test.mjs checks
// every owner.test.mjs fixture against the result greenlitlab 0.5.4 gave for it (test/snapshots/scan-0.5.4.json).
// The key is the fixture's own files: their paths and a hash of each one's bytes. Symlinks are left out (a fixture
// that can't make one, on Windows, is then the same fixture), and so is .git.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

export function fixtureKey(dir) {
  const root = path.resolve(dir);
  const rows = [];
  const stack = [root];
  while (stack.length) {
    const d = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {}
    for (const e of entries) {
      if (e.isSymbolicLink() || e.name === ".git") continue;
      const full = path.join(d, e.name);
      const rel = path.relative(root, full).split(path.sep).join("/");
      if (e.isDirectory()) {
        rows.push(`${rel}/`);
        stack.push(full);
      } else if (e.isFile()) rows.push(`${rel} ${crypto.createHash("sha256").update(fs.readFileSync(full)).digest("hex")}`);
    }
  }
  return crypto.createHash("sha256").update(rows.sort().join("\n")).digest("hex").slice(0, 32);
}

// The folder's own path differs on every run, and the order other checkouts are listed in follows the walk.
export const comparable = (r) => ({ ...r, dir: null, nested: [...r.nested].sort() });
