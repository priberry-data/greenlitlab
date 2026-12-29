// node rolelock.mjs vX.Y.Z [path to a rolelock checkout]: copies that release's source here, unedited, and records
// its hashes. The npm package holds only a bundle for Node, so the page builds from the same tag's source.
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
const here = path.dirname(fileURLToPath(import.meta.url)), tag = process.argv[2] ?? "", repo = path.resolve(process.argv[3] ?? path.join(here, "../../../rolelock"));
if (!/^v\d+\.\d+\.\d+$/.test(tag)) { console.error("Give a release, such as v0.1.6"); process.exit(2); }
const git = (...a) => execFileSync("git", ["-C", repo, ...a], { maxBuffer: 1 << 26 });
const names = git("ls-tree", "-r", "--name-only", tag, "cli/src/core", "cli/src/io").toString().trim().split("\n").filter((f) => !/\/load(-bundle)?\.mjs$/.test(f));
const out = path.join(here, "rolelock-src"), files = {};
fs.rmSync(out, { recursive: true, force: true });
for (const f of names) {
  const rel = f.slice("cli/src/".length), bytes = git("show", `${tag}:${f}`), to = path.join(out, rel);
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.writeFileSync(to, bytes);
  files[rel] = crypto.createHash("sha256").update(bytes).digest("hex");
}
fs.writeFileSync(path.join(here, "../../site/code/licences.txt"), Buffer.concat([Buffer.from("The code check page carries these packages too, as part of Rolelock.\n\n"), git("show", `${tag}:cli/dist/THIRD-PARTY-NOTICES.txt`)]));
const { dependencies, devDependencies } = JSON.parse(git("show", `${tag}:cli/package.json`));
fs.writeFileSync(path.join(out, "SOURCE.json"), `${JSON.stringify({ from: "https://github.com/priberry-data/rolelock", release: tag, commit: git("rev-parse", `${tag}^{commit}`).toString().trim(), license: "Apache-2.0", parsers: Object.fromEntries(Object.entries({ ...dependencies, ...devDependencies }).filter(([k]) => /^(@babel\/parser|libpg-query|smol-toml)$/.test(k))), files }, null, 2)}\n`);
console.log(`copied ${names.length} files from Rolelock ${tag}`);
