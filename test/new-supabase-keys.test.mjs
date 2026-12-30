// Supabase's new keys (sb_secret_…, sb_publishable_…) next to the old service_role ones. Every key here is FAKE, and
// built from parts so that no scanner takes it for a real one.
import test from "node:test";
import assert from "node:assert/strict";
import { scanFiles } from "../src/scan-files.mjs";

const SECRET = ["sb", "secret", "h7Kq2WmZ9rTxB4nLc8VdYp_f3GjQ6sa"].join("_");
const PUBLIC = ["sb", "publishable", "h7Kq2WmZ9rTxB4nLc8VdYp_f3GjQ6sa"].join("_");
const LOCAL = ["sb", "secret", "N7UND0UgjKTVK-Uodkm0Hg", "xSvEMPvz"].join("_"); // printed by every local "supabase start"
const jwt = (body) => ["eyJhbGciOiJIUzI1NiJ9", Buffer.from(JSON.stringify(body)).toString("base64url"), "c2lnbmF0dXJlLWZha2U"].join(".");
const PKG = { "package.json": '{"name":"x","dependencies":{"@supabase/supabase-js":"2.90.0","vite":"7.0.0"}}', "vite.config.ts": "export default {}" };
const C = 'import { createClient } from "@supabase/supabase-js";\n';
const scan = (files) => scanFiles(new Map(Object.entries({ ...PKG, ...files }))).findings;
const keys = (files) => scan(files).filter((f) => /^scan:(service-role|public-secret|key-in)/.test(f.id));

test("a new-style secret key written into browser code is critical, and its value is never repeated", () => {
  const f = keys({ "src/lib/db.ts": `${C}export const db = createClient("https://abc.supabase.co", "${SECRET}");` });
  assert.equal(f.length, 1);
  assert.equal(f[0].severity, "critical");
  assert.match(f[0].title, /^The Supabase secret key is written into code that ships to the browser$/);
  assert.ok(!JSON.stringify(f).includes(SECRET.slice(10, 24)));
});

test("in server code it is high; in a migration too, with Vault as the fix", () => {
  assert.equal(keys({ "supabase/functions/f/index.ts": `${C}const db = createClient(Deno.env.get("SUPABASE_URL")!, "${SECRET}");` })[0].severity, "high");
  for (const k of [SECRET, jwt({ role: "service_role", iss: "supabase" })]) {
    const [f] = keys({ "supabase/migrations/1_job.sql": `select net.http_post(url := 'https://abc.supabase.co/functions/v1/f', headers := jsonb_build_object('apikey', '${k}'));` });
    assert.equal(f.severity, "high");
    assert.match(f.prompt, /decrypted_secrets/);
    assert.ok(!JSON.stringify(f).includes(k.slice(12, 30)));
  }
});

test("in the built app it is critical, both kinds", () => {
  for (const k of [SECRET, jwt({ role: "service_role", iss: "supabase" })]) {
    const f = keys({ "dist/index.html": '<script src="/assets/a.js"></script>', "dist/assets/a.js": `const k="${k}";` });
    assert.ok(f.some((x) => x.id.startsWith("scan:service-role-in-bundle") && x.severity === "critical"), JSON.stringify(f.map((x) => x.id)));
  }
});

test("browser code that builds a client with a secret key's variable is found by name", () => {
  for (const name of ["SUPABASE_SECRET_KEY", "SUPABASE_SECRET_KEYS", "SB_SECRET_KEY", "SUPABASE_SERVICE_ROLE_KEY"]) {
    const f = keys({ "src/lib/db.ts": `${C}export const db = createClient(import.meta.env.VITE_SUPABASE_URL, process.env.${name});` });
    const hit = f.find((x) => x.id.startsWith("scan:service-role-client"));
    assert.ok(hit, name);
    assert.match(hit.title, name.includes("SERVICE_ROLE") ? /service_role key$/ : /Supabase secret key$/);
  }
  assert.ok(keys({ "src/a.ts": "export const k = import.meta.env.VITE_SUPABASE_SECRET_KEYS;" }).some((x) => x.id === "scan:public-secret:VITE_SUPABASE_SECRET_KEYS"));
});

test("what must stay quiet: publishable keys, the shared local key, placeholders, comments and server code by name", () => {
  const quiet = {
    "a publishable key": { "src/lib/db.ts": `${C}export const db = createClient("https://abc.supabase.co", "${PUBLIC}");` },
    "a publishable key's variable": { "src/lib/db.ts": `${C}export const db = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY);` },
    "the local key": { "src/lib/db.ts": `${C}export const db = createClient("http://127.0.0.1:54321", "${LOCAL}");`, "supabase/seed.sql": `select vault.create_secret('${LOCAL}', 'k');` },
    "the old local key": { "scripts/seed.ts": `const k = "${jwt({ iss: "supabase-demo", role: "service_role" })}";` },
    "a placeholder": { "src/lib/db.ts": `const k = "${["sb", "secret", "your_secret_key_goes_here_1234"].join("_")}";` },
    "a comment": { "src/lib/db.ts": `// ${SECRET}\nexport const a = 1;`, "supabase/migrations/1_a.sql": `-- ${SECRET}\nselect 1;` },
    "server code by name": { "supabase/functions/f/index.ts": `${C}const db = createClient(Deno.env.get("SUPABASE_URL")!, JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")!)["default"]);` },
  };
  for (const [what, files] of Object.entries(quiet)) assert.deepEqual(keys(files).map((x) => x.id), [], what);
});

test("files built to be slow finish quickly", () => {
  const imp = 'import { withSupabase } from "npm:@supabase/server@1";\n';
  const cfg = { "supabase/config.toml": "[functions.f]\nverify_jwt = false\n" };
  for (const [what, files] of Object.entries({
    dashes: { "supabase/migrations/1_a.sql": `select '${"-eyJ".repeat(200000)}';` },
    tokens: { "supabase/migrations/1_a.sql": `select '${`eyJ${"a".repeat(12)}.`.repeat(40000)}';` },
    dots: { "supabase/migrations/1_a.sql": `select '${"eyJ.".repeat(200000)}';` },
    prefixes: { "supabase/migrations/1_a.sql": `select '${"sb_secret_".repeat(80000)}';` },
    imports: { ...cfg, "supabase/functions/f/index.ts": imp.replace("withSupabase", "x") + "import {".repeat(100000) },
    wrappers: { ...cfg, "supabase/functions/f/index.ts": imp + "withSupabase({".repeat(60000) },
    spaces: { ...cfg, "supabase/functions/f/index.ts": imp + `withSupabase${" ".repeat(2000)}<a`.repeat(400) },
  })) {
    const t = performance.now();
    scan(files);
    assert.ok(performance.now() - t < 4000, `${what}: ${Math.round(performance.now() - t)}ms`);
  }
});
