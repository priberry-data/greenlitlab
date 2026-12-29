// verify_jwt = false is fine when the function itself refuses callers who don't send a secret it knows.
import test from "node:test";
import assert from "node:assert/strict";
import { scanFiles } from "../src/scan-files.mjs";

const flagged = (code) => scanFiles(new Map([["supabase/config.toml", "[functions.job]\nverify_jwt = false\n"], ["supabase/functions/job/index.ts", code]])).findings.find((f) => f.id === "scan:verify-jwt:job")?.severity;
const serve = (check, env = "JOB_SECRET") => `const secret = Deno.env.get("${env}");\nDeno.serve(async (req) => {\n  const sent = req.headers.get("x-job");\n  ${check}\n  return new Response("ok");\n});`;

test("a function that turns away callers without its secret is a low note, not a high finding", () => {
  for (const c of [
    serve(`if (!secret || sent !== secret) return new Response("no", { status: 401 });`),
    serve(`if (secret !== sent) return new Response("no", { status: 401 });`),
    serve(`if (sent !== Deno.env.get("OTHER_TOKEN")) return new Response("no", { status: 401 });`),
    serve("if (req.headers.get('Authorization') !== `Bearer ${secret}`) return new Response('no', { status: 401 });", "SUPABASE_SERVICE_ROLE_KEY"),
  ]) assert.equal(flagged(c), "low", c);
});

test("still high: no refusal, a mode switch, the public key, a presence check, a comment", () => {
  for (const c of [
    serve(""),
    serve(`const auto = sent === secret;`),
    serve(`if (sent !== secret) return new Response("no", { status: 401 });`, "SUPABASE_ANON_KEY"),
    serve(`if (sent !== secret) return new Response("no", { status: 401 });`, "SUPABASE_PUBLISHABLE_KEY"),
    serve(`if (secret !== undefined) console.log("ready");`),
    serve(`if (secret !== "") console.log("ready");`),
    serve(`// if (sent !== secret) return new Response("no", { status: 401 });`),
    `const key = Deno.env.get("OPENAI_API_KEY");\nDeno.serve(async (req) => { const r = await ask(key); if (r.status !== 200) return new Response(req.headers.get("origin")); return r; });`,
  ]) assert.equal(flagged(c), "high", c);
});

// Supabase's new keys: the secret ones arrive as one JSON value, and its own wrapper can do the check.
const NEW = (get, check) => `const keys = ${get};\nDeno.serve(async (req) => {\n  const sent = req.headers.get("apikey");\n  ${check}\n  return new Response("ok");\n});`;
const ENV = 'JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")!)';

test("a function that compares the new secret key is a low note", () => {
  for (const c of [
    NEW(ENV, 'if (sent !== keys["default"]) return new Response("no", { status: 401 });'),
    NEW(ENV, 'if (sent !== keys.default) return new Response("no", { status: 401 });'),
    NEW(`${ENV}["default"]`, 'if (keys !== sent) return new Response("no", { status: 401 });'),
    NEW(`${ENV}.default`, 'if (!sent || sent !== keys) return new Response("no", { status: 401 });'),
  ]) assert.equal(flagged(c), "low", c);
  for (const c of [
    NEW(ENV.replace("SECRET", "PUBLISHABLE"), 'if (sent !== keys["default"]) return new Response("no", { status: 401 });'),
    NEW(ENV, 'const auto = sent === keys["default"];'),
    NEW(ENV, 'if (keys.default.length !== 40) console.log(sent);'),
  ]) assert.equal(flagged(c), "high", c);
});

const sdk = (cfg, from = "npm:@supabase/server@1") => `import { withSupabase } from "${from}";\nexport default {\n  fetch: withSupabase(${cfg}, async (req, ctx) => new Response("ok")),\n};`;

test("Supabase's own sign-in wrapper counts, by what its settings say", () => {
  for (const c of ['{ auth: "user" }', "{ auth: 'user', cors: true }", "{}", "{ cors: false }", '{ auth: "user", cors: { headers: { "x-a": f("b") } } }', '{ cors: { ...base }, auth: "user" }', '{ auth: ["user", "secret:jobs"] }', '{ allow: "user" }']) assert.equal(flagged(sdk(c)), undefined, c);
  assert.equal(flagged(sdk('{ auth: "user" }').replace("export default {\n  fetch: ", "Deno.serve(").replace(",\n};", ");")), undefined);
  for (const c of ['{ auth: "secret" }', '{ auth: "secret:jobs" }', '{ auth: ["secret:a", "secret:b"] }']) assert.equal(flagged(sdk(c)), "low", c);
  for (const c of ['{ auth: "none" }', '{ auth: "publishable" }', '{ auth: ["user", "none"] }', '{ auth: ["user", "publishable:web"] }', "{ auth: mode }", "{ auth }", "{ ...settings }", '{ auth: "user", ...settings }', "settings", '{ cors: { a: 1 }, auth: "none" }', '{ auth: pick({ auth: "user" }) }', '{ auth: on ? "user" : "none" }', '{ ["auth"]: "none" }', '{ auth: "user", auth: "none" }', '{ auth: [] }']) assert.equal(flagged(sdk(c)), "high", c);
});

test("a wrapper of that name from anywhere else, one open wrapper beside a closed one, or only a comment, isn't a check", () => {
  for (const c of [
    sdk('{ auth: "user" }', "./helpers.ts"),
    sdk('{ auth: "user" }', "npm:@someone/supabase-server"),
    `${sdk('{ auth: "user" }')}\nexport const other = withSupabase({ auth: "none" }, async () => new Response("ok"));`,
    `import { withSupabase } from "npm:@supabase/server@1";\n// withSupabase({ auth: "user" }, handler)\nDeno.serve(async () => new Response("ok"));`,
  ]) assert.equal(flagged(c), "high", c);
});
