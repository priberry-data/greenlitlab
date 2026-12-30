// A read-only disk held in memory: the files a person dropped on the page. The released checks run on it unchanged.
// disk.set([{ path, size, read() -> Uint8Array }], { tracked }) puts a project at /project.
export const ROOT = "/project";
let files = new Map(), dirs = new Map(), tracked = null;
export const disk = {
  set(list, opts = {}) {
    files = new Map();
    dirs = new Map([["/", new Map([["project", "dir"]])], [ROOT, new Map()]]);
    tracked = opts.tracked ?? null;
    for (const f of list) {
      const parts = f.path.split("/");
      if (parts.some((p) => !p || p === "." || p === "..") || f.path.includes("\0")) continue;
      let dir = ROOT;
      for (const p of parts.slice(0, -1)) {
        dirs.get(dir).set(p, "dir");
        dir += `/${p}`;
        if (!dirs.has(dir)) dirs.set(dir, new Map());
      }
      const full = `${dir}/${parts.at(-1)}`;
      if (dirs.has(full)) continue;
      dirs.get(dir).set(parts.at(-1), "file");
      files.set(full, f);
    }
  },
  tracked: () => tracked,
};
const missing = (p) => Object.assign(new Error(`ENOENT: ${p}`), { code: "ENOENT" });
const clean = (p) => (p.length > 1 ? p.replace(/\/+$/, "") : p);
const kind = (p) => (dirs.has(p) ? "dir" : files.has(p) ? "file" : null);
const info = (k, name, size) => ({ name, size, isDirectory: () => k === "dir", isFile: () => k === "file", isSymbolicLink: () => false });
const statSync = (p) => {
  p = clean(p);
  const k = kind(p);
  if (!k) throw missing(p);
  return info(k, p.split("/").at(-1), k === "file" ? files.get(p).size : 0);
};
const open = new Map();
let last = 2;
const realpathSync = (p) => (statSync(p), clean(p));
realpathSync.native = realpathSync;
const fs = {
  existsSync: (p) => kind(clean(p)) != null,
  statSync,
  lstatSync: statSync,
  // In name order: a real disk's order varies by system, and the check doesn't depend on it.
  readdirSync(p) {
    const d = dirs.get(clean(p));
    if (!d) throw missing(p);
    return [...d].map(([name, k]) => info(k, name, 0)).sort((a, b) => (a.name < b.name ? -1 : 1));
  },
  readFileSync(p, enc) {
    const f = files.get(clean(p));
    if (!f) throw missing(p);
    const bytes = f.read();
    return enc ? new TextDecoder().decode(bytes) : bytes;
  },
  // Opened files, for Rolelock's careful reader. There are no links here, so a path is always its real path.
  constants: { O_RDONLY: 0 },
  openSync(p) {
    const f = files.get(clean(p));
    if (!f) throw missing(p);
    open.set(++last, { p: clean(p), bytes: null });
    return last;
  },
  fstatSync: (fd) => statSync(open.get(fd).p),
  readSync(fd, buf, off, len, pos) {
    const o = open.get(fd), some = (o.bytes ??= files.get(o.p).read()).subarray(pos, pos + len);
    buf.set(some, off);
    return some.length;
  },
  closeSync: (fd) => void open.delete(fd),
  realpathSync,
};
export default fs;
