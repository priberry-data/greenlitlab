// Browsers may keep a file for hours. Each address carries a short hash of the file, so a new page never runs an old checker.
import crypto from "node:crypto";
import fs from "node:fs";
export const SITE = new URL("../../site/code/", import.meta.url);
export const hash = (name) => crypto.createHash("sha256").update(fs.readFileSync(new URL(name, SITE))).digest("hex").slice(0, 10);
const swap = (file, name) => {
  const at = new URL(file, SITE), old = fs.readFileSync(at, "utf8"), find = new RegExp(`/code/${name.replace(".", "\\.")}(\\?v=\\w+)?"`, "g");
  if (!old.match(find)) throw new Error(`${file} does not load ${name}`);
  fs.writeFileSync(at, old.replace(find, `/code/${name}?v=${hash(name)}"`));
};
export const stamp = () => { swap("app.js", "worker.js"); swap("app.js", "roles.js"); swap("app.js", "compare.js"); swap("index.html", "app.js"); swap("index.html", "code.css"); };
