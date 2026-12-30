// greenlit scan [folder]: reads a project's own files, on your computer, for the launch mistakes that can't be
// seen from outside. Reads names in .env files, never values; a key found in code is reported by its kind and place,
// never by its value.
//
// Two parts, one scan:
// - scanFiles(files, opts), in src/scan-files.mjs, does all the checking over a Map of path -> content held in
//   memory, with no disk, git or network.
// - readFolder(dir), here, reads a folder on this computer into that Map (plus what git says is tracked), and
//   codeScan(dir) is readFolder followed by scanFiles. The command line and the MCP tool use codeScan.
// launch-blockers copies this file and scan-files.mjs next to its deploy guard: keep them free of other imports.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { scanFiles, envSecretNames, READ_RULES } from "./scan-files.mjs";

export { scanFiles };
const { SKIP, TEST_DIRS, TEXT, FIRST, MAX_FILES, BIG, LOCKFILE, TRACKED_ENV, BUILT, BUNDLE_FILE, BUNDLE_MAX_FILES, BUNDLE_MAX_BYTES, FUNCTION_FILE, LAZY } = READ_RULES;
const ENV_FILE = /(^|\/)(\.env[^/]*|\.dev\.vars)$/;

function isCheckout(dotGit) {
  try {
    const st = fs.statSync(dotGit);
    if (st.isFile()) return /^gitdir:\s*\S/.test(fs.readFileSync(dotGit, "utf8").slice(0, 4096));
    return st.isDirectory() && fs.existsSync(path.join(dotGit, "HEAD")) && fs.existsSync(path.join(dotGit, "objects"));
  } catch {
    return false;
  }
}

function walk(root) {
  const out = [];
  const nested = [];
  const seen = new Set();
  const stack = [root];
  let truncated = false;
  while (stack.length) {
    const dir = stack.pop();
    let real;
    try {
      real = fs.realpathSync(dir);
    } catch {
      continue;
    }
    if (seen.has(real)) continue;
    seen.add(real);
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {}
    const later = [];
    const first = [];
    for (const e of entries) {
      const full = path.join(dir, e.name);
      let isDir = e.isDirectory();
      let isFile = e.isFile();
      if (e.isSymbolicLink()) {
        try {
          const st = fs.statSync(full);
          isDir = st.isDirectory();
          isFile = st.isFile();
        } catch {}
      }
      if (isDir) {
        if (SKIP.has(e.name)) continue;
        const relDir = path.relative(root, dir).split(path.sep).join("/");
        if (TEST_DIRS.has(e.name) && !/(^|\/)(app|pages|routes)(\/|$)/.test(relDir)) continue;
        // Another checkout inside this one (a git worktree, a submodule, a cloned repo) is a different project.
        // Only a real one: an empty .git can't hide a folder. Every skipped folder is reported.
        if (isCheckout(path.join(full, ".git"))) {
          nested.push(path.relative(root, full).split(path.sep).join("/"));
          continue;
        }
        (FIRST.has(e.name) ? first : later).push(full);
      } else if (isFile && TEXT.test(full.split(path.sep).join("/"))) {
        if (out.length >= MAX_FILES) {
          truncated = true;
          return { files: out, truncated, nested };
        }
        out.push(full);
      }
    }
    stack.push(...later, ...first); // the FIRST folders are popped first
  }
  return { files: out, truncated, nested };
}

// ---------- Reading a folder on this computer into the Map scanFiles takes
// Returns { files, opts } for scanFiles(files, opts). Everything scanFiles may look at is listed here, chosen the way
// the scan always chose it: the walked text files (over 1 MB, a lockfile, or unreadable, as null), every function file
// a signature check may read, the build output, the tracked .env files with their values, and the root files whose
// presence matters. Paths always use "/", on Windows too.
// Contents are read when the scan reaches each file, not here, so a large project or build output is never held in
// memory all at once: the Map holds a marker, and a reader on the Map reads the file from disk. Small .env files are
// read now. The command line runs with no time, size or findings limit.
export function readFolder(dir = ".") {
  const root = path.resolve(dir);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) throw new Error(`"${dir}" isn't a folder`);
  const walked = walk(root);
  const files = new Map();
  const rel = (f) => path.relative(root, f).split(path.sep).join("/");
  const readOrNull = (file) => {
    try {
      return fs.readFileSync(file);
    } catch {
      return null; // unreadable: the scan lists it as unread if it matters
    }
  };
  Object.defineProperty(files, LAZY, { value: (name) => readOrNull(path.join(root, ...name.split("/"))) });
  const isFile = (file) => {
    try {
      return fs.statSync(file).isFile();
    } catch {
      return false;
    }
  };
  for (const file of walked.files) {
    const name = rel(file);
    if (LOCKFILE.test(name)) {
      files.set(name, null);
      continue;
    }
    let size;
    try {
      size = fs.statSync(file).size;
    } catch {
      files.set(name, null);
      continue;
    }
    if (size > BIG && !(name.endsWith(".sql") && size < 16 * BIG)) files.set(name, null);
    else files.set(name, ENV_FILE.test(name) ? readOrNull(file) : LAZY);
  }
  // A function with verify_jwt = false may check a signature or the user in any of its files, tests included.
  for (const name of [...files.keys()]) {
    if (!/(^|\/)supabase\/config\.toml$/.test(name)) continue;
    const stack = [path.join(root, ...name.split("/").slice(0, -1), "functions")];
    while (stack.length) {
      const d = stack.pop();
      let entries = [];
      try {
        entries = fs.readdirSync(d, { withFileTypes: true });
      } catch {}
      for (const e of entries) {
        const full = path.join(d, e.name);
        if (e.isDirectory()) e.name !== "node_modules" && stack.push(full);
        else if (FUNCTION_FILE.test(e.name) && files.get(rel(full)) == null && isFile(full)) files.set(rel(full), LAZY);
      }
    }
  }
  // From the top of the repository: a .env committed above the folder being checked still ships with it.
  let tracked;
  let prefix = "";
  try {
    const top = execFileSync("git", ["-C", root, "rev-parse", "--show-toplevel"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    const listed = execFileSync("git", ["-C", top, "ls-files"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], maxBuffer: 64 * 1024 * 1024 }).split("\n");
    prefix = path.relative(top, fs.realpathSync(root)).split(path.sep).join("/");
    const unreadable = new Set();
    for (const env of listed.filter(TRACKED_ENV)) {
      const name = path.posix.relative(`/${prefix}`, `/${env}`) || env;
      if (files.get(name) != null) continue;
      try {
        files.set(name, fs.readFileSync(path.join(top, env)));
      } catch {
        unreadable.add(env); // gone from the disk (or unreadable): nothing to say about it
      }
    }
    tracked = listed.filter((f) => f && !unreadable.has(f));
  } catch {
    tracked = undefined;
  }
  // The page a Vite app starts from, next to its settings: it names the first script the browser loads.
  for (const name of [...files.keys()]) {
    if (!/(^|\/)vite\.config\.[cm]?[jt]s$/.test(name)) continue;
    const html = path.posix.join(path.posix.dirname(name), "index.html"), full = path.join(root, ...html.split("/"));
    if (files.get(html) == null && isFile(full) && fs.statSync(full).size <= BIG) files.set(html, LAZY);
  }
  // The root files whose presence (not content) the scan asks about. package.json is read in full whatever its size.
  if (files.get("package.json") == null && isFile(path.join(root, "package.json"))) files.set("package.json", LAZY);
  for (const p of ["next.config.js", "next.config.mjs", "next.config.ts", "vite.config.ts", "vite.config.js", "vite.config.mjs", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock"])
    if (!files.has(p) && fs.existsSync(path.join(root, p))) files.set(p, null);
  if (!files.has("supabase") && ![...files.keys()].some((k) => k.startsWith("supabase/")) && fs.existsSync(path.join(root, "supabase"))) files.set("supabase/", null);
  // The build output, read as the scan always read it: a real folder (never a symlink out of the project), depth
  // first, files of 8 MB or less, up to BUNDLE_MAX_FILES of them.
  const built = [];
  for (const out of BUILT) {
    const top = path.join(root, out);
    let st;
    try {
      st = fs.lstatSync(top);
    } catch {
      continue;
    }
    if (!st.isDirectory()) continue;
    built.push(out);
    const stack = [top];
    let read = 0;
    while (stack.length && read < BUNDLE_MAX_FILES) {
      const d = stack.pop();
      let entries = [];
      try {
        entries = fs.readdirSync(d, { withFileTypes: true });
      } catch {}
      for (const e of entries) {
        const full = path.join(d, e.name);
        if (e.isDirectory()) stack.push(full);
        if (!e.isFile() || !BUNDLE_FILE.test(e.name)) continue;
        try {
          if (fs.statSync(full).size > BUNDLE_MAX_BYTES) continue;
        } catch {
          continue;
        }
        if (files.get(rel(full)) == null) files.set(rel(full), LAZY);
        read++;
      }
    }
  }
  return { files, opts: { dir: root, tracked, prefix, nested: walked.nested, truncated: walked.truncated, built, maxFindings: Infinity, maxBytes: Infinity, deadlineMs: Infinity } };
}

export function codeScan(dir = ".") {
  const { files, opts } = readFolder(dir);
  return scanFiles(files, opts);
}

// ---------- Tracked .env files
// Returns the names of filled-in secret values in a .env file, or null if it can't be read.
export function trackedEnvSecrets(file) {
  let text;
  try { text = fs.readFileSync(file, "utf8"); } catch { return null; }
  return envSecretNames(text);
}
