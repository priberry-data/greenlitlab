import { test } from "node:test";
import assert from "node:assert/strict";
import { returnedSecret, scanFiles } from "../src/scan-files.mjs";

const D = (n) => `Deno.env.get("${n}")`;
const sends = {
  "the function AI builders write": `serve(async () => { try { const k = ${D("OPENAI_API_KEY")}\n if (!k) { throw new Error('No key') }\n return new Response(\n JSON.stringify({ key: k }),\n { headers: { ...cors } }) } catch (e) { return new Response(JSON.stringify({ error: e.message })) } })`,
  "straight from the environment": `Deno.serve(() => Response.json({ key: ${D("SUPABASE_SERVICE_ROLE_KEY")} }));`,
  "new Supabase keys": `Deno.serve(() => Response.json({ keys: ${D("SUPABASE_SECRET_KEYS")} }));`,
  "shorthand, with a default": `const apiKey = ${D("OPENAI_API_KEY")} ?? "";\nDeno.serve(() => Response.json({ ok: true, apiKey }));`,
  "Next.js": `export async function GET() { return NextResponse.json({ key: process.env.OPENAI_API_KEY }) }`,
  "Express, with a status": `app.get("/k", (req, res) => { res.status(200).json({ token: process.env["STRIPE_SECRET_KEY"] }) })`,
  "Hono": `app.get("/k", (c) => c.json({ key: c.env.ANTHROPIC_API_KEY }))`,
  "as plain text": `Deno.serve(() => new Response(${D("OPENAI_API_KEY")}!));`,
  "two handlers that each read it": `export async function GET() { const k = process.env.OPENAI_API_KEY; return ok(); }\nexport async function POST() { const k = process.env.OPENAI_API_KEY; return Response.json({ k }); }`,
  "declared first, filled later": `serve(async (req) => { const { kind } = await req.json();\n let apiKey: string | undefined = undefined\n switch (kind) {\n case "a":\n apiKey = ${D("STRIPE_SECRET_KEY")}\n break\n case "b":\n apiKey = ${D("OPENAI_API_KEY")}\n break }\n return new Response(JSON.stringify({ apiKey, expiresAt: 1 })) })`,
  "a bearer token": `export const GET = () => Response.json({ t: process.env.X_BEARER_TOKEN });`,
  "in a template": "const k = process.env.OPENAI_API_KEY;\nexport const GET = () => new Response(`${k}`);",
  "taken out of process.env": `const { DATABASE_URL: db } = process.env;\nexport const GET = () => Response.json({ db });`,
};
const keeps = {
  "yes or no": `const k = ${D("OPENAI_API_KEY")};\nDeno.serve(() => Response.json({ configured: !!k, has: Boolean(k), n: k.length, set: k ? "yes" : "no" }));`,
  "used in a call": `const k = ${D("OPENAI_API_KEY")};\nDeno.serve(async () => new Response((await fetch(u, { headers: { Authorization: \`Bearer \${k}\` } })).body, { headers: h }));`,
  "handed to a helper inside the answer": `const k = ${D("OPENAI_API_KEY")};\nDeno.serve(async () => Response.json(await ask(k, "hi")));`,
  "the name only": `Deno.serve(() => Response.json({ error: "OPENAI_API_KEY is not set", missing: ["OPENAI_API_KEY"] }));`,
  "map and push keys are for browsers": `export const GET = () => Response.json({ a: process.env.GOOGLE_MAPS_API_KEY, b: process.env.MAPBOX_TOKEN, c: process.env.FIREBASE_VAPID_KEY, d: process.env.STRIPE_PUBLISHABLE_KEY, e: process.env.SUPABASE_ANON_KEY });`,
  "payment keys made for the page": `export const GET = () => Response.json({ a: process.env.PADDLE_CLIENT_TOKEN, b: process.env.RAZORPAY_KEY, c: process.env.RAZORPAY_KEY_ID, d: process.env.STRIPE_KEY });`,
  "which source is in use": `app.get("/", (req, res) => { const source = process.env.X_BEARER_TOKEN ? "x" : "other"; res.json({ source }) })`,
  "the same, written over several lines": `const source = process.env.X_BEARER_TOKEN\n      ? "x"\n      : "other";\nexport const GET = () => Response.json({ source });`,
  "other sums over several lines": `const a = process.env.OPENAI_API_KEY\n  && true;\nconst b = process.env.OPENAI_API_KEY\n  ?.length;\nconst c = process.env.OPENAI_API_KEY\n  !== undefined;\nexport const GET = () => Response.json({ a, b, c });`,
  "swapped for something else later": `let key = process.env.OPENAI_API_KEY;\nkey = await shortLived(key);\nexport const GET = () => Response.json({ key });`,
  "a parameter with the same name": `const key = process.env.OPENAI_API_KEY;\nfunction answer(key) { return Response.json({ key }); }`,
  "taken out of a row under the same name": `const key = process.env.OPENAI_API_KEY;\nasync function a() { const { key } = await row(); return Response.json({ key }); }`,
  "which name was seen, deeply indented": `export const GET = () => Response.json({ seen: process.env.GEMINI_API_KEY\n                      ? "GEMINI_API_KEY"\n                      : process.env.OPENAI_API_KEY\n                        ? "OPENAI_API_KEY"\n                        : null });`,
  "a signed token, not the secret": `const s = process.env.JWT_SECRET;\nexport const GET = async () => Response.json({ token: await sign({ id }, s) });`,
  "the same name is something else": `const key = process.env.OPENAI_API_KEY;\nfunction a() { const key = row.public_key; return Response.json({ key }); }`,
  "a callback's own name": `const key = process.env.OPENAI_API_KEY;\nexport const GET = () => Response.json(rows.map((key) => ({ key })));`,
  "a comment": `// Response.json({ key: process.env.OPENAI_API_KEY })\nexport const GET = () => Response.json({ ok: true });`,
  "a masked key": `const k = process.env.OPENAI_API_KEY;\nexport const GET = () => Response.json({ key: k.slice(0, 4) + "…" });`,
};
const FN = "supabase/functions/get-key/index.ts";
const found = (code, name = FN) => scanFiles({ [name]: code }).findings.filter((f) => f.id.startsWith("scan:key-returned:"));

for (const [what, code] of Object.entries(sends)) test(`sends the secret: ${what}`, () => assert.equal(found(code).length, 1));
for (const [what, code] of Object.entries(keeps)) test(`keeps the secret: ${what}`, () => assert.deepEqual(found(code), []));

test("who can take it decides how serious it is", () => {
  const f = (check) => found(`const k = ${D("OPENAI_API_KEY")};\nDeno.serve(async (req) => { ${check} return Response.json({ k }); });`)[0]?.severity;
  assert.equal(f(""), "critical");
  assert.equal(f("const { data } = await db.auth.getUser(t); if (!data.user) return no();"), "high");
  assert.equal(f("const { data } = await db.auth.getUser(t); if (data.user.role !== 'admin') return no();"), "medium");
  assert.equal(f(`if (req.headers.get("x-secret") !== ${D("INTERNAL_SECRET")}) return no();`), undefined);
});

test("a name that may be made for the page is a warning, never a block", () => {
  const f = found(`Deno.serve(() => Response.json({ k: ${D("STAFF_API_KEY")} }));`)[0];
  assert.equal(f.severity, "medium");
  assert.match(f.why, /meant for the page/);
  assert.deepEqual(found(`Deno.serve(() => Response.json({ k: ${D("POSTHOG_API_KEY")} }));`), []);
  assert.equal(returnedSecret(`Deno.serve(() => Response.json({ a: ${D("STAFF_API_KEY")}, b: ${D("OPENAI_API_KEY")} }));`).name, "OPENAI_API_KEY", "the certain one is named");
});

test("sign-in may sit in the app's middleware", () => {
  const api = "src/app/api/k/route.ts", code = `export const GET = () => Response.json({ k: process.env.OPENAI_API_KEY });`;
  const f = scanFiles({ [api]: code, "src/middleware.ts": "export default auth;" }).findings.find((x) => x.id.startsWith("scan:key-returned:"));
  assert.equal(f.severity, "high");
  assert.match(f.why, /Unless your middleware asks/);
  assert.equal(found(code, api)[0].severity, "critical");
});

test("a file built to be slow is read quickly", () => {
  for (const code of [`env ${"new Response(".repeat(20000)}`, `env ${"Response.json({a:[".repeat(15000)}`, `const k = ${D("OPENAI_API_KEY")};\n${"Response.json(k".repeat(15000)}`, `env ${"const a = Deno.env.get(".repeat(10000)}`, `env const {${"A,".repeat(90000)}`,
    `${Array.from({ length: 15000 }, (_, i) => `const k${i} = ${D("OPENAI_API_KEY")};`).join("\n")}\n${`Response.json({ ${"zz, ".repeat(700)} });\n`.repeat(100)}`,
    `const k = ${D("OPENAI_API_KEY")};\n${"k" + " ".repeat(300000)}`, `const k = ${D("OPENAI_API_KEY")};\n${"const ".repeat(100000)}`, `env const ${"a".repeat(300000)}`, `env ${"const { A } ".repeat(30000)}`, `const k = ${D("OPENAI_API_KEY")};\n${"function (".repeat(40000)}`, `const k = ${D("OPENAI_API_KEY")};\n${"k = ".repeat(80000)}`, `env ${"a: b | ".repeat(50000)}`]) {
    const t = performance.now();
    returnedSecret(code);
    assert.ok(performance.now() - t < 1000, `${code.slice(0, 40)} took ${Math.round(performance.now() - t)} ms`);
  }
});
