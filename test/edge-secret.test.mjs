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
