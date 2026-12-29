// node build.mjs: writes ../../site/code/worker.js (the exact launch-blockers release in package-lock.json) and
// roles.js (the exact Rolelock release in rolelock-src/SOURCE.json).
// node build.mjs --test: writes checks/.engine.mjs, the same code with its parts open to the tests.
import { build } from "esbuild";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { stamp } from "./stamp.mjs";
const here = path.dirname(fileURLToPath(import.meta.url)), at = (p) => path.join(here, p), forTest = process.argv.includes("--test");
const source = JSON.parse(fs.readFileSync(at("rolelock-src/SOURCE.json"), "utf8"));
for (const [f, hash] of Object.entries(source.files)) if (crypto.createHash("sha256").update(fs.readFileSync(at(`rolelock-src/${f}`))).digest("hex") !== hash) throw new Error(`rolelock-src/${f} was changed; copy it again with node rolelock.mjs`);
for (const [name, version] of Object.entries(source.parsers)) if (JSON.parse(fs.readFileSync(at(`node_modules/${name}/package.json`), "utf8")).version !== version) throw new Error(`Rolelock ${source.release} uses ${name} ${version}`);
const swap = { "node:fs": "shims/disk.mjs", "node:path": "shims/path.mjs", "node:crypto": "shims/crypto.mjs", "node:child_process": "shims/child_process.mjs", "launch-blockers-check": "node_modules/launch-blockers/src/check.mjs", "./load.mjs": "shims/load.mjs" };
const tests = 'export * from "./project.mjs"; export * from "./zip.mjs"; export * from "./roles.mjs"; export { sha1, sha256 } from "./shims/crypto.mjs"; export { default as path } from "node:path";';
const make = (entry, outfile) => build({
  ...(forTest ? { stdin: { contents: tests, resolveDir: here } } : { entryPoints: [at(entry)] }),
  outfile: at(outfile),
  bundle: true, format: "esm", platform: "browser", target: "es2022", minify: !forTest, legalComments: "none", charset: "utf8", inject: [at("shims/buffer.mjs")], logLevel: "warning", loader: { ".wasm": "binary" },
  plugins: [{ name: "disk", setup(b) {
    b.onResolve({ filter: /^(node:|launch-blockers-check$|\.\/load\.mjs$)/ }, (a) => {
      // The parser's own Node branch; it never runs in a browser.
      if (/libpg-query/.test(a.importer)) return { path: a.path, external: true };
      return swap[a.path] ? { path: at(swap[a.path]) } : { errors: [{ text: `no stand-in for ${a.path}` }] };
    });
    // The parser's package tries to download its own file the moment it is imported. The page hands it over instead.
    b.onLoad({ filter: /libpg-query\/wasm\/index\.js$/ }, (a) => {
      const text = fs.readFileSync(a.path, "utf8"), parts = text.split("\ninstantiate();\n");
      if (parts.length !== 2) throw new Error("libpg-query changed how it starts; look at build.mjs");
      return { contents: parts.join("\n"), loader: "js" };
    });
  } }],
});
if (forTest) await make("", "checks/.engine.mjs");
else {
  await Promise.all([make("worker.mjs", "../../site/code/worker.js"), make("roles-worker.mjs", "../../site/code/roles.js")]);
  stamp();
}
