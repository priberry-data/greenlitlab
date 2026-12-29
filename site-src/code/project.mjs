// From what was dropped to a report: finds the project's top folder, puts the files on the pretend disk and runs the
// released check on it.
import { disk, ROOT } from "./shims/disk.mjs";
import { check } from "launch-blockers-check";

// Installed packages and git's own store are never read, here or by the command.
export const wanted = (path) => !/(^|\/)(node_modules|\.git|__MACOSX)\//.test(path) && !/(^|\/)\.DS_Store$/.test(path);

// A ZIP or a dropped folder wraps the project in one folder. Windows' unzip adds a second with the same name. Any other
// folder stays, so the paths and ids match what the command says for that project.
export function unwrap(files) {
  const topOf = (list) => {
    const top = list[0]?.path.split("/")[0];
    return list.length && list.every((f) => f.path.startsWith(`${top}/`)) ? top : null;
  };
  const strip = (list, top) => list.map((f) => ({ ...f, path: f.path.slice(top.length + 1) }));
  const top = topOf(files);
  // Dropped on its own, a folder the checks go by keeps its name.
  if (!top || /^(supabase|src|app|pages|functions|firebase|\.claude|\.cursor|\.github)$/.test(top)) return files;
  const inner = strip(files, top);
  return topOf(inner) === top ? strip(inner, top) : inner;
}

export function run(list, { github = false } = {}) {
  const files = unwrap(list.filter((f) => wanted(f.path)));
  if (!files.length) return { status: "NOT CHECKED", reason: "No files were found in what you dropped.", files: 0, blocking: [], other: [], ignored: [], notChecked: [] };
  disk.set(files, { tracked: github ? files.map((f) => f.path) : null });
  try {
    const { dir, ...r } = check(ROOT);
    // The command says "this isn't a git repository"; here the page simply can't see.
    if (!github) r.notChecked = r.notChecked.map((n) => (/\.env file is committed/.test(n.what) ? { ...n, how: "A dropped folder doesn't show which files are on GitHub. Drop the ZIP that GitHub makes (Code, then Download ZIP) to check this too." } : n));
    return r;
  } finally {
    disk.set([]); // the code isn't kept
  }
}
