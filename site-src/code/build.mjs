// node build.mjs: writes ../../site/code/worker.js from the exact launch-blockers release in package-lock.json.
// node build.mjs --test: writes checks/.engine.mjs, the same code with run() and readZip() open to the tests.
import { build } from "esbuild";
import path from "node:path";
import { stamp } from "./stamp.mjs";
import { fileURLToPath } from "node:url";
const here = path.dirname(fileURLToPath(import.meta.url)), at = (p) => path.join(here, p), forTest = process.argv.includes("--test");
const swap = { "node:fs": "shims/disk.mjs", "node:path": "shims/path.mjs", "node:crypto": "shims/crypto.mjs", "node:child_process": "shims/child_process.mjs", "launch-blockers-check": "node_modules/launch-blockers/src/check.mjs" };
await build({
  ...(forTest ? { stdin: { contents: 'export * from "./project.mjs"; export * from "./zip.mjs"; export { sha1 } from "./shims/crypto.mjs"; export { default as path } from "node:path";', resolveDir: here } } : { entryPoints: [at("worker.mjs")] }),
  outfile: at(forTest ? "checks/.engine.mjs" : "../../site/code/worker.js"),
  bundle: true, format: "esm", platform: "browser", target: "es2022", minify: !forTest, legalComments: "none", charset: "utf8", inject: [at("shims/buffer.mjs")], logLevel: "warning",
  plugins: [{ name: "disk", setup(b) { b.onResolve({ filter: /^(node:|launch-blockers-check$)/ }, (a) => { if (!swap[a.path]) return { errors: [{ text: `no stand-in for ${a.path}` }] }; return { path: at(swap[a.path]) }; }); } }],
});
if (!forTest) stamp();
