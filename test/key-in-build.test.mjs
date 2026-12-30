import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { codeScan } from "../src/scan.mjs";
import { builtInSecrets, scanFiles } from "../src/scan-files.mjs";

const found = (files) => scanFiles(files).findings.filter((f) => f.id.startsWith("scan:key-in-build:"));
const one = (files) => { const f = found(files); assert.equal(f.length, 1, JSON.stringify(f.map((x) => x.title))); return f[0]; };
const vite = (inside, load = 'const env = loadEnv(mode, ".", "");') => `import { defineConfig, loadEnv } from "vite";\nexport default defineConfig(({ mode }) => { ${load}\n return { ${inside} }; });`;
const html = '<script type="module" src="/index.tsx"></script>';
const gemini = 'define: { "process.env.API_KEY": JSON.stringify(env.GEMINI_API_KEY) }';
const service = 'import { GoogleGenAI } from "@google/genai";\nexport const ai = new GoogleGenAI({ apiKey: process.env.API_KEY });';

test("a Gemini app: the key is used by code the browser loads", () => {
  const f = one({ "vite.config.ts": vite(gemini), "index.html": html, "index.tsx": 'import App from "./App";', "App.tsx": 'import { ai } from "./services/gemini";', "services/gemini.ts": service });
  assert.equal(f.severity, "critical");
  assert.match(f.why, /services\/gemini\.ts:2 uses it/);
  assert.match(f.title, /GEMINI_API_KEY/);
});
test("one key under two names is said once", () => {
  const two = 'define: { "process.env.API_KEY": JSON.stringify(env.GEMINI_API_KEY), "process.env.GEMINI_API_KEY": JSON.stringify(env.GEMINI_API_KEY) }';
  assert.equal(one({ "vite.config.ts": vite(two), "src/main.ts": "f(process.env.GEMINI_API_KEY)" }).severity, "critical");
  assert.equal(one({ "vite.config.ts": vite(two), "src/main.ts": "f(1)" }).severity, "medium");
});
test("set up but not used by the browser: a warning", () => {
  const f = one({ "vite.config.ts": vite(gemini), "index.html": html, "index.tsx": "export {};", "server.ts": service });
  assert.equal(f.severity, "medium");
  assert.equal(f.first, null);
});
test("a name of your own, through the @ shortcut, in a folder of a bigger project", () => {
  const f = one({ "web/vite.config.ts": vite("define: { __KEY__: JSON.stringify(process.env.OPENAI_API_KEY) }"), "web/src/main.tsx": 'import "@/ask";', "web/src/ask.ts": "fetch(u, { headers: { a: __KEY__ } });" });
  assert.equal(f.severity, "critical");
});
test("a framework that mixes server and browser code is only warned about", () => {
  assert.equal(one({ "package.json": '{"dependencies":{"@tanstack/react-start":"1"}}', "vite.config.ts": vite(gemini), "src/main.tsx": 'import "./a";', "src/a.ts": service }).severity, "medium");
});
test("everything at once", () => {
  assert.equal(one({ "vite.config.ts": vite('define: { "process.env": env }'), "src/main.ts": "console.log(process.env.MODE)" }).severity, "critical");
  assert.equal(one({ "vite.config.js": vite('define: { "process.env": JSON.stringify(process.env) }', ""), "src/main.ts": "export {}" }).severity, "high");
  assert.deepEqual(found({ "vite.config.ts": vite('define: { "process.env": env }', "const env = loadEnv(mode, process.cwd());"), "src/main.ts": "process.env.X" }), [], "without the empty text, only public settings are read");
  assert.deepEqual(found({ "vite.config.ts": vite('define: { "process.env": {} }'), "src/main.ts": "process.env.X" }), []);
});
test("envPrefix opens other names", () => {
  const cfg = 'export default { envPrefix: ["VITE_", "OPENAI_"] };';
  assert.equal(one({ "vite.config.js": cfg, "src/main.ts": "f(import.meta.env.OPENAI_API_KEY)" }).severity, "critical");
  assert.deepEqual(found({ "vite.config.js": cfg, "src/main.ts": "f(import.meta.env.VITE_URL)" }), []);
});
test("Next.js env", () => {
  const cfg = { "next.config.js": "module.exports = { env: { OPENAI_API_KEY: process.env.OPENAI_API_KEY } };" };
  assert.equal(one({ ...cfg, "app/chat.tsx": '"use client";\nimport { k } from "../lib/k";', "lib/k.ts": "export const k = process.env.OPENAI_API_KEY;" }).severity, "critical");
  assert.equal(one({ ...cfg, "app/api/ask/route.ts": "f(process.env.OPENAI_API_KEY)", "app/page.tsx": "export default () => null" }).severity, "medium");
});
test("Next.js: a page's server function is not browser code", () => {
  const cfg = { "next.config.js": "module.exports = { env: { OPENAI_API_KEY: process.env.OPENAI_API_KEY } };" };
  assert.equal(one({ ...cfg, "pages/index.js": 'import { ask } from "../lib/ask";\nexport async function getServerSideProps() { return { props: await ask(process.env.OPENAI_API_KEY) }; }\nexport default () => null;', "lib/ask.js": "export const ask = () => process.env.OPENAI_API_KEY;" }).severity, "medium");
  assert.equal(one({ ...cfg, "pages/index.js": "export default () => <Chat k={process.env.OPENAI_API_KEY} />;" }).severity, "critical");
});
test("a real folder: the start page is read from the disk", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "key-in-build-"));
  try {
    for (const [f, t] of Object.entries({ "web/vite.config.ts": vite(gemini), "web/index.html": '<script type="module" src="/start.tsx"></script>', "web/start.tsx": 'import "./ai";', "web/ai.ts": service })) {
      fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
      fs.writeFileSync(path.join(dir, f), t);
    }
    assert.deepEqual(codeScan(dir).findings.filter((f) => f.id.startsWith("scan:key-in-build:")).map((f) => f.severity), ["critical"]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
test("ordinary settings are left alone", () => {
  for (const d of ["__V__: JSON.stringify(pkg.version)", "'process.env.NODE_ENV': JSON.stringify(mode)", "'import.meta.env.VITE_SUPABASE_KEY': JSON.stringify(env.VITE_SUPABASE_KEY)", "__AI__: JSON.stringify(!!env.OPENAI_API_KEY)", "__AI__: env.OPENAI_API_KEY ? 'true' : 'false'", "'process.env.API_KEY': mode === 'development' ? JSON.stringify(env.GEMINI_API_KEY) : undefined", "__MAP__: JSON.stringify(env.GOOGLE_MAPS_API_KEY)", "__PK__: JSON.stringify(env.STRIPE_PUBLISHABLE_KEY)", "global: 'globalThis'"])
    assert.deepEqual(found({ "vite.config.ts": vite(`define: { ${d} }`), "src/main.ts": "f(__V__, __AI__, __MAP__, __PK__)" }), [], d);
  assert.deepEqual(found({ "vite.config.ts": `// define: { "process.env.API_KEY": JSON.stringify(env.GEMINI_API_KEY) }\nexport default {};`, "src/main.ts": "process.env.API_KEY" }), []);
});
test("imports in a circle end, and a file built to be slow is read quickly", () => {
  one({ "vite.config.ts": vite(gemini), "src/main.ts": 'import "./a";', "src/a.ts": 'import "./main"; process.env.API_KEY' });
  for (const code of [`define: {`.repeat(30000), `define: {${"a:".repeat(100000)}`, `loadEnv(${"x,".repeat(100000)}`, `loadEnv(`.repeat(40000), `envPrefix: [${"'A',".repeat(60000)}`, `define: { ${"a: env.OPENAI_API_KEY,\n".repeat(20000)} }`]) {
    const t = performance.now();
    builtInSecrets("vite.config.ts", code);
    assert.ok(performance.now() - t < 1000, `${code.slice(0, 30)} ${Math.round(performance.now() - t)} ms`);
  }
});
