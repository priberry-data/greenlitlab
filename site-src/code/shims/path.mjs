// The parts of node:path the check uses, for "/" paths.
const normal = (p) => {
  const out = [];
  for (const s of p.split("/")) {
    if (!s || s === ".") continue;
    if (s === ".." && out.length && out.at(-1) !== "..") out.pop();
    else if (s !== ".." || !p.startsWith("/")) out.push(s);
  }
  return (p.startsWith("/") ? "/" : "") + out.join("/") || ".";
};
const join = (...a) => normal(a.filter(Boolean).join("/"));
const resolve = (...a) => normal(a.reduce((x, y) => (y.startsWith("/") ? y : `${x}/${y}`), "/"));
const dirname = (p) => {
  const i = p.replace(/\/+$/, "").lastIndexOf("/");
  return p === "/" ? p : i < 0 ? "." : i === 0 ? "/" : p.slice(0, i);
};
const basename = (p) => p.replace(/\/+$/, "").split("/").at(-1);
const relative = (from, to) => {
  const a = resolve(from).split("/").filter(Boolean), b = resolve(to).split("/").filter(Boolean);
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  return [...a.slice(i).map(() => ".."), ...b.slice(i)].join("/");
};
const path = { sep: "/", join, resolve, dirname, basename, relative, normalize: normal };
path.posix = path;
path.win32 = path; // only asked for the last name of a path that has no backslashes
export default path;
