// Test helper: reads a folder the way a hosted check receives a repository. Every file comes with its content
// (node_modules, dist, tests and lockfiles included), another checkout is listed in `nested` (as a submodule is),
// and git's tracked list comes along when the folder is in a repository. It is written apart from readFolder on
// purpose: the parity test then checks scanFiles' own choice of files against the folder walk.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const BUILT = ["dist", "build", "out", ".next/static"];

function isCheckout(dotGit) {
  try {
    const st = fs.statSync(dotGit);
    if (st.isFile()) return /^gitdir:\s*\S/.test(fs.readFileSync(dotGit, "utf8").slice(0, 4096));
    return st.isDirectory() && fs.existsSync(path.join(dotGit, "HEAD")) && fs.existsSync(path.join(dotGit, "objects"));
  } catch {
    return false;
  }
}

export function readTree(dir) {
  const root = path.resolve(dir);
  const files = new Map();
  const nested = [];
  const seen = new Set();
  const visit = (abs, rel) => {
    const real = fs.realpathSync(abs);
    if (seen.has(real)) return;
    seen.add(real);
    for (const e of fs.readdirSync(abs, { withFileTypes: true })) {
      const full = path.join(abs, e.name);
      const name = rel ? `${rel}/${e.name}` : e.name;
      let st = e;
      if (e.isSymbolicLink()) {
        try {
          st = fs.statSync(full);
        } catch {
          continue;
        }
      }
      if (st.isDirectory()) {
        if (e.name === ".git") continue;
        if (isCheckout(path.join(full, ".git"))) nested.push(name);
        else visit(full, name);
      } else if (st.isFile()) files.set(name, fs.readFileSync(full));
    }
  };
  visit(root, "");
  // A build folder that is a symlink is not part of the project.
  const built = BUILT.filter((out) => {
    try {
      return fs.lstatSync(path.join(root, out)).isDirectory();
    } catch {
      return false;
    }
  });
  let tracked;
  let prefix = "";
  try {
    const top = execFileSync("git", ["-C", root, "rev-parse", "--show-toplevel"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    const listed = execFileSync("git", ["-C", top, "ls-files"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).split("\n").filter(Boolean);
    prefix = path.relative(top, fs.realpathSync(root)).split(path.sep).join("/");
    tracked = [];
    for (const f of listed) {
      if (!fs.existsSync(path.join(top, f))) continue; // not in the tree any more
      tracked.push(f);
      // A tracked .env above the project folder: the caller sends it as "../.env".
      const name = path.posix.relative(`/${prefix}`, `/${f}`);
      if (name.startsWith("../") && /(^|\/)(\.env[^/]*|\.dev\.vars)$/.test(f)) files.set(name, fs.readFileSync(path.join(top, f)));
    }
  } catch {
    tracked = undefined;
  }
  return { files, opts: { dir: root, tracked, prefix, nested, built } };
}
