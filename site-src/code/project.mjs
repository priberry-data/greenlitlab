// From what was dropped to a report: finds the project's top folder, puts the files on the pretend disk and runs the
// released check on it.
import { disk, ROOT } from "./shims/disk.mjs";
import { check } from "launch-blockers-check";
import { unwrap, wanted } from "./files.mjs";
export { unwrap, wanted };

export function run(list, { github = false } = {}) {
  const files = unwrap(list.filter((f) => wanted(f.path)));
  if (!files.length) return { status: "NOT CHECKED", reason: "No files were found in what you dropped.", files: 0, blocking: [], other: [], ignored: [], notChecked: [] };
  disk.set(files, { tracked: github ? files.map((f) => f.path) : null });
  try {
    const { dir, ...r } = check(ROOT);
    // The command says "this isn't a git repository"; here the page simply can't see.
    if (!github) r.notChecked = r.notChecked.map((n) => (/\.env file is committed/.test(n.what) ? { ...n, how: "A dropped folder doesn't show which files are on GitHub. Drop the ZIP that GitHub makes (Code, then Download ZIP) to check this too." } : n));
    return { ...r, paths: files.map((f) => f.path) };
  } finally {
    disk.set([]); // the code isn't kept
  }
}
