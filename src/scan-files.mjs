// greenlitlab's project scan over files held in memory: scanFiles(files, opts).
// It looks in a project's own files for the launch mistakes that can't be seen from outside: rules that let everyone
// in, functions that skip the sign-in check, payment messages nobody verifies, secrets that ship to the browser. It
// reads no disk, runs no git and makes no network call, so it also runs where there is no filesystem (a Cloudflare
// Worker). Names in .env files are reported, never values; a key found in code is reported by its kind and place,
// never by its value. src/scan.mjs reads a folder on this computer into the same Map (readFolder) for the command line.
import path from "node:path";
import crypto from "node:crypto";

// What to do by hand when a Supabase key that skips every rule has got out. Making a new key doesn't stop the old one.
// grade.mjs holds the same words, because this file is copied on its own into other tools and must import nothing of ours
// (test/fix-words.test.mjs keeps the two equal).
export const SERVICE_ROLE_STEPS =
  "In Supabase → Project Settings → API Keys, today: 1) create a new secret key and a publishable key; 2) put the secret key in your server's secrets, never in the code, and the publishable key in the app, and publish; 3) check that the app works; 4) switch off the old key. For an old-style key (it starts with eyJ) that means disabling the legacy keys, which turns off the old anon key too, so do steps 2 and 3 first; 5) for an old-style key, also open the JWT signing keys page: Migrate JWT secret, then Rotate keys, wait 1 hour 15 minutes so nobody is signed out, then revoke the old secret under Previously used, because anything that still trusts that secret can accept the leaked key. The leaked key works until these steps are done. If someone is using it now, do steps 4 and 5 at once, without the wait: your app is then down until step 2 is done, and everyone has to sign in again.";

// Build output, dependencies and agents' working copies. Test folders are skipped too (their made-up secrets and
// tables aren't the app's), except a "test" folder inside a route tree, which is a real page.
const SKIP = new Set(["node_modules", ".claude", "worktrees", "__tests__", "__mocks__", "__fixtures__", "fixtures", "e2e", "cypress", ".git", "dist", "build", ".next", ".nuxt", ".svelte-kit", ".output", ".vercel", ".netlify", ".wrangler", "coverage", ".turbo", ".cache", "vendor", "__pycache__", ".venv", "venv", ".expo", "ios", "android", "Pods"]);
const TEST_DIRS = new Set(["test", "tests", "spec", "specs"]);
const TEXT = /\.(sql|toml|json|jsonc|js|jsx|ts|tsx|mjs|cjs|py|vue|svelte|astro|rules|ya?ml)$|(^|\/)(\.env[^/]*|\.dev\.vars)$/;
// Folders read first, so a cap never lands on the files that matter most.
const FIRST = new Set(["supabase", "migrations", "src", "app", "functions", "api", "server", "lib", "pages", "components", "db", "database", "firebase"]);
const MAX_FILES = 20000;
const BIG = 1024 * 1024;
const PUBLIC_PREFIX = "(?:VITE_|NEXT_PUBLIC_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_|NUXT_PUBLIC_|GATSBY_|STORYBOOK_)";
// The name must END in the secret word: VITE_STRIPE_SECRET_KEY is a secret, VITE_PASSWORD_MIN_LENGTH is a setting.
const SECRET_NAME = new RegExp(`\\b(${PUBLIC_PREFIX}[A-Z0-9_]*?(?:SECRET(?:_ACCESS)?(?:_KEYS?|_TOKEN)?|SERVICE_ROLE(?:_KEY)?|SERVICE_KEY|PRIVATE_KEY|PASSWORD|DATABASE_URL|DB_URL|POSTGRES_URL))(?![A-Z0-9_])`, "g");
// A key for a paid service behind a public prefix (VITE_OPENAI_API_KEY) is the same mistake under another name.
// Keys made to be public (Stripe publishable, Supabase anon) are left out.
const PAID = "OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GOOGLE_GENAI|GROQ|OPENROUTER|MISTRAL|PERPLEXITY|REPLICATE|HUGGINGFACE|HF|DEEPSEEK|XAI|GROK|COHERE|TOGETHER|FIREWORKS|ELEVENLABS|DEEPGRAM|ASSEMBLYAI|PINECONE|VOYAGE|FAL|RUNWAY|STABILITY|TAVILY|SERPAPI|FIRECRAWL|EXA|RESEND|SENDGRID|MAILGUN|POSTMARK|BREVO|TWILIO|GITHUB|STRIPE|PAYPAL|RAZORPAY|LEMONSQUEEZY|LEMON_SQUEEZY|PADDLE|AWS|NOTION|AIRTABLE|SLACK|DISCORD|TELEGRAM|SHOPIFY|HUBSPOT|MAPBOX_SECRET|ALGOLIA_ADMIN|UPSTASH";
const PAID_KEY_NAME = new RegExp(`\\b(${PUBLIC_PREFIX}(?![A-Z0-9_]*(?:PUBLISHABLE|_PK(?:_|$)|PUBLIC_KEY|ANON|CLIENT_ID|SITE_KEY|APP_ID|PROJECT_ID|ACCOUNT_ID|MEASUREMENT|STOREFRONT))[A-Z0-9_]*?(?:${PAID})[A-Z0-9_]*?(?:KEY|TOKEN))(?![A-Z0-9_])`, "g");
const SAMPLE_PATH = /(^|\/)(examples?|fixtures?|__fixtures__|test-fixtures|testdata|__tests__)\/|^tests?\//i;
const TEST_FILE = /(^|\/)test_[^/]*\.py$|_test\.(py|go|rb)$/i;
// WITH (security_invoker) with no value means on, the same as security_invoker = true.
const INVOKER = /security_invoker\s*(=\s*(on|true|1|yes)\b|[,)])/i;
// A folder of SQL written for MySQL or SQLite: one file with their syntax marks the whole folder.
const NOT_PG = /\bAUTO_?INCREMENT\b|\bENGINE\s*=|\bPRAGMA\s|\bWITHOUT\s+ROWID\b|\bINSERT\s+OR\s+(IGNORE|REPLACE)\b|datetime\(\s*'now'|\bsqlite\b/i;
const LOCKFILE = /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock|composer\.lock)$/;
// Files that, left unread, leave a hole in the answer: a partial read is reported, never passed as clean.
const MATTERS = /\.(sql|rules|toml)$|(^|\/)(firebase|database\.rules)\.json$/;
// Committed .env files worth a look (examples, templates and test copies hold no real values).
const TRACKED_ENV = (f) => /(^|\/)(\.env(\.[\w.-]+)?|\.dev\.vars)$/.test(f) && !/\.(example|sample|template|defaults?|dist|schema|fixture|test)$/.test(f) && !SAMPLE_PATH.test(f);
// The build output folders, which hold what ships to every visitor.
const BUILT = ["dist", "build", "out", ".next/static"];
const BUNDLE_FILE = /\.(m?js|cjs|html|json)$/;
const BUNDLE_MAX_FILES = 2000;
const BUNDLE_MAX_BYTES = 8e6;
// Function code that might check a signature or the signed-in user itself.
const FUNCTION_FILE = /\.(ts|js|mjs)$/;

// What readFolder needs to read a folder the way scanFiles reads the Map: the same folders skipped, the same text
// files, the same caps. Not part of the public interface.
export const READ_RULES = Object.freeze({ SKIP, TEST_DIRS, TEXT, FIRST, MAX_FILES, BIG, LOCKFILE, TRACKED_ENV, BUILT, BUNDLE_FILE, BUNDLE_MAX_FILES, BUNDLE_MAX_BYTES, FUNCTION_FILE, LAZY: Symbol.for("greenlitlab.scanFiles.lazy") });

// ---------- Contents in the Map: a string, bytes, or null (the file is there but its content wasn't loaded)
const UTF8 = typeof TextDecoder === "undefined" ? null : new TextDecoder("utf-8", { ignoreBOM: true });
const textOf = (v) => (typeof v === "string" ? v : typeof Buffer !== "undefined" ? Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString("utf8") : UTF8.decode(v));
const fromBase64url = (s) => (typeof Buffer !== "undefined" ? Buffer.from(s, "base64url").toString("utf8") : textOf(Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), (c) => c.charCodeAt(0))));
const sizeOf = (v) => (typeof v === "string" ? (typeof Buffer !== "undefined" ? Buffer.byteLength(v, "utf8") : new TextEncoder().encode(v).length) : v.byteLength);
// A name written in a comment (a doc line, a commented-out example) ships nothing to the browser.
function inComment(text, index) {
  const start = text.lastIndexOf("\n", index - 1) + 1;
  const before = text.slice(start, index);
  return /^\s*(\*|\/\*|\/\/|#|--|<!--)/.test(before) || /(^|[^:"'`])\/\/[^"'`]*$/.test(before);
}
// Keys recognised by their shape, wherever they're written. Only the kind and the place are ever reported.
const KEY_SHAPES = [
  ["a live Stripe secret key", /\b[rs]k_live_[0-9A-Za-z]{10,}/g],
  ["a Stripe webhook signing secret", /\bwhsec_[0-9A-Za-z]{20,}/g],
  ["an OpenAI key", /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,}|\bsk-[A-Za-z0-9]{40,}\b/g],
  ["an Anthropic key", /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,}/g],
  ["an OpenRouter key", /\bsk-or-v1-[a-f0-9]{32,}/g],
  ["a Groq key", /\bgsk_[A-Za-z0-9]{40,}/g],
  ["an xAI key", /\bxai-[A-Za-z0-9]{40,}/g],
  ["a Replicate token", /\br8_[A-Za-z0-9]{30,}/g],
  ["a Hugging Face token", /\bhf_[A-Za-z0-9]{30,}/g],
  ["an AWS access key", /\bAKIA[0-9A-Z]{16}\b/g],
  ["a GitHub token", /\bgh[pousr]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,}/g],
  ["a Slack token", /\bxox[baprs]-[A-Za-z0-9-]{10,}/g],
  ["a SendGrid key", /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g],
  ["a Resend key", /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}/g],
  ["a Supabase access token", /\bsbp_[a-f0-9]{40}\b/g],
  ["a private key", /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----(?:\s|\\n|\\r)*[A-Za-z0-9+\/]{40,}/g],
];
// A Supabase key that skips every Row Level Security rule: an old one (a token whose role is service_role) or a new one
// (sb_secret_…). The key every local "supabase start" prints is the same for everyone and opens nothing online.
const LOCAL_SECRET = ["sb", "secret", "N7UND0UgjKTVK-Uodkm0Hg", "xSvEMPvz"].join("_");
function* supabaseSecrets(text) {
  // Tokens are found by splitting each run of token letters at its dots, never with one long pattern: a file built to
  // make a pattern try every start took minutes.
  for (const run of text.includes("eyJ") ? text.matchAll(/[A-Za-z0-9_.-]{30,}/g) : []) {
    const parts = run[0].split(".");
    for (let i = 0, at = run.index; i + 2 < parts.length; at += parts[i].length + 1, i++) {
      if (!parts[i + 1].startsWith("eyJ") || parts[i + 1].length < 13 || parts[i + 2].length < 8) continue;
      const head = parts[i].search(/\beyJ/);
      if (head < 0 || parts[i].length - head < 13) continue;
      try {
        const t = JSON.parse(fromBase64url(parts[i + 1]));
        if (t.role === "service_role" && t.iss !== "supabase-demo") yield { index: at + head, what: "service_role key" };
      } catch {}
    }
  }
  for (const m of text.matchAll(/\bsb_secret_[A-Za-z0-9_-]{20,}/g)) {
    if (m[0] !== LOCAL_SECRET && !PLACEHOLDER.test(m[0]) && !/^(.)\1+$/.test(m[0].slice(-12))) yield { index: m.index, what: "secret key" };
  }
}
const PLACEHOLDER = /x{4,}|\.\.\.|your[_-]|example|placeholder|dummy|<|\*{3,}|changeme|replace/i;
// A table or policy target the way SQL writes it: orders, public.orders, "public"."orders".
// A quoted name keeps its case and may hold any character ("my-table", "Orders"); an unquoted one is folded to lower
// case, as Postgres does. Read the captured parts with ident().
const NAME = String.raw`(?:"(?:[^"]|"")+"|\w+)`;
const IDENT = String.raw`(?:(${NAME})\s*\.\s*)?(${NAME})`;
// Names are matched exactly as Postgres reads them: a quoted name as written ("orders " and "orders" are two tables),
// an unquoted one folded to lower case. Only the text shown is cleaned: shown() turns anything that could move the
// cursor, recolour a terminal or hide text (control characters, bidi and zero-width marks) into "?", so two different
// names never look the same, and shortens a long name with a hash of the whole so it stays distinct.
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;
const shown = (n) => {
  const t = String(n).replace(UNSAFE, "?");
  return t.length > 63 ? `${t.slice(0, 54)}…${crypto.createHash("sha1").update(String(n)).digest("hex").slice(0, 8)}` : t;
};
const ident = (raw) => (raw == null ? null : raw[0] === '"' ? raw.slice(1, -1).replace(/""/g, '"') : raw.toLowerCase());
const schemaOf = (raw) => (raw == null ? "public" : ident(raw));
// A table name written back into SQL in a fix: quoted when it has to be.
const sqlName = (n) => (/^[a-z_][a-z0-9_]*$/.test(n) ? n : `"${n.replace(/"/g, '""')}"`);
// The statements scanSql reads, built once. Each captures the schema and the name as IDENT does.
const SQL = {
  createTable: new RegExp(String.raw`^\s*create\s+(?:(?:global|local)\s+)?(?:temp(?:orary)?\s+|unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?${IDENT}`, "i"),
  alterRls: new RegExp(String.raw`^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${IDENT}\s+(enable|disable)\s+row\s+level\s+security`, "i"),
  rename: new RegExp(String.raw`^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${IDENT}\s+rename\s+to\s+(${NAME})`, "i"),
  alterTable: new RegExp(String.raw`^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${IDENT}\s+`, "i"),
  identAtStart: new RegExp(`^${IDENT}`),
  literalRls: new RegExp(String.raw`'\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${IDENT}\s+enable\s+row\s+level\s+security\s*;?\s*'`, "gi"),
  createPolicy: new RegExp(String.raw`^\s*create\s+policy\s+(${NAME}|"[^"]*")\s+on\s+${IDENT}`, "i"),
  alterPolicy: new RegExp(String.raw`^\s*alter\s+policy\s+(${NAME}|"[^"]*")\s+on\s+${IDENT}`, "i"),
  renameTo: new RegExp(String.raw`^\s*rename\s+to\s+(${NAME}|"[^"]*")`, "i"),
  dropPolicy: new RegExp(String.raw`^\s*drop\s+policy\s+(?:if\s+exists\s+)?(${NAME}|"[^"]*")\s+on\s+${IDENT}`, "i"),
  createView: new RegExp(String.raw`^\s*create\s+(?:or\s+replace\s+)?(?:materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?${IDENT}`, "i"),
  alterView: new RegExp(String.raw`^\s*alter\s+view\s+(?:if\s+exists\s+)?${IDENT}\s+set\s*\(([^)]*)\)`, "i"),
  grantRevoke: new RegExp(String.raw`^\s*(grant|revoke)\s+(?:grant\s+option\s+for\s+)?([\s\S]+?)\s+on\s+(?:all\s+tables\s+in\s+schema\s+(${NAME})|(?:table\s+)?${IDENT})\s+(?:to|from)\s+([\w\s,"]+)`, "i"),
  revokeTable: new RegExp(String.raw`^\s*revoke\s+[\w\s,]*?\bon\s+(?:table\s+)?${IDENT}\s+from\s+([\w\s,]+)`, "i"),
  identHere: new RegExp(IDENT, "y"),
  createFunction: new RegExp(String.raw`^\s*create\s+(?:or\s+replace\s+)?function\s+${IDENT}`, "i"),
};
// ---------- who may call a function
// Supabase gives every new function in "public" two permissions: Postgres's own (PUBLIC, everyone) and a grant of its own
// to anon, authenticated and service_role. Taking one away leaves the other: "revoke … from public" is the usual mistake
// (https://supabase.com/docs/guides/api/securing-your-api). CREATE OR REPLACE keeps a function's permissions.
const TYPE_ALIAS = { int: "integer", int4: "integer", int8: "bigint", int2: "smallint", bool: "boolean", varchar: "character varying", char: "character", timestamptz: "timestamp with time zone", "timestamp without time zone": "timestamp", timetz: "time with time zone", float8: "double precision", float: "double precision", float4: "real", decimal: "numeric" };
const TYPE_WORDS = /^(double|character|timestamp|time|bit|interval|national)$/;
// The argument types of "(p_id uuid, note text default 'x')", one plain name each; names, defaults and lengths dropped.
function argTypes(list) {
  const parts = [];
  let depth = 0;
  let last = 0;
  for (let i = 0; i <= list.length; i++) {
    const c = list[i];
    if (c === "(" || c === "[") depth++;
    else if (c === ")" || c === "]") depth--;
    else if (i === list.length || (c === "," && depth === 0)) {
      parts.push(list.slice(last, i));
      last = i + 1;
    }
  }
  const out = [];
  for (const raw of parts) {
    let t = raw.trim().toLowerCase().split(/\s+default\s|:?=/)[0].replace(/"/g, "").replace(/\(\s*[\d\s,]*\)/g, "").trim();
    if (!t || /^out\s/.test(t)) continue;
    const w = t.replace(/^(?:in|inout|variadic)\s+/, "").split(/\s+/);
    if (w.length > 1 && !TYPE_WORDS.test(w[0]) && !/^(?:\[\]|array)/.test(w[1])) w.shift();
    t = w.join(" ").replace(/\s*(?:\[\s*\]|\sarray)+/, "[]").replace(/^\w+\.(?=\w)/, "");
    const base = t.replace(/\[\]$/, "");
    out.push((TYPE_ALIAS[base] ?? base) + (t.endsWith("[]") ? "[]" : ""));
  }
  return out;
}
// "public.a(int), b(text)" from `at`: [{ schema, name, args }], args null when no list is given. Reads forward only.
function functionList(s, at) {
  const out = [];
  for (let i = at; out.length < 500; ) {
    SQL.identHere.lastIndex = i;
    const id = SQL.identHere.exec(s);
    if (!id) break;
    i = SQL.identHere.lastIndex;
    while (/\s/.test(s[i] ?? "")) i++;
    let args = null;
    if (s[i] === "(") {
      const inner = parens(s, i);
      if (inner === null) break;
      args = argTypes(inner);
      i += inner.length + 2;
    }
    out.push({ schema: id[1], name: id[2], args });
    while (/\s/.test(s[i] ?? "")) i++;
    if (s[i] !== ",") return { list: out, end: i };
    i++;
    while (/\s/.test(s[i] ?? "")) i++;
  }
  return { list: out, end: at };
}
const FN_PRIV = /^\s*(grant|revoke)\s+(?:grant\s+option\s+for\s+)?(all(?:\s+privileges)?|execute)\s+on\s+(?:(?:function|routine)\s+|all\s+(?:functions|routines)\s+in\s+schema\s+([\w",\s]+?)\s+(?=(?:to|from)\s))/i;
const FN_DEFAULTS = /^\s*alter\s+default\s+privileges\s+(?:for\s+(?:role|user)\s+([\w",\s]+?)\s+)?(?:in\s+schema\s+([\w",\s]+?)\s+)?(grant|revoke)\s+(?:all(?:\s+privileges)?|execute)\s+on\s+(?:functions|routines)\s+(?:to|from)\s+([\w",\s]+)/i;
const FN_ALTER = /^\s*alter\s+(?:function|routine)\s+/i;
const FN_DROP = /^\s*drop\s+(?:function|routine)\s+(?:if\s+exists\s+)?/i;
const RETURNS_TRIGGER = /\breturns\s+(?:"?pg_catalog"?\s*\.\s*)?"?(?:event_)?trigger\b/i;
const roleSet = (text) => new Set(text.toLowerCase().replace(/"/g, "").split(/[\s,]+/));
class FunctionAccess {
  constructor() {
    this.byName = new Map(); // name -> overloads
    this.defaults = { pub: true, anon: true };
  }
  all() {
    return [...this.byName.values()].flat();
  }
  find({ schema, name, args }) {
    if (schemaOf(schema) !== "public") return [];
    const fs = this.byName.get(ident(name)) ?? [];
    if (!args || fs.length < 2) return fs;
    const key = args.join(",");
    const same = fs.filter((f) => f.args.join(",") === key);
    return same.length ? same : fs.filter((f) => f.args.length === args.length);
  }
  create(id, args, replace, info) {
    const name = ident(id);
    const fs = this.byName.get(name) ?? [];
    const old = fs.find((f) => f.args.join(",") === args.join(","));
    if (old && replace) return void Object.assign(old, info);
    this.byName.set(name, [...fs.filter((f) => f !== old), { name, args, ...info, ...this.defaults, cut: new Set(), given: new Set(), looped: new Set(), loop: null }]);
  }
  // `dump`: GRANT ALL, one role at a time, is how a database dump prints what was already there, not a decision.
  set(fs, on, dump, roles) {
    for (const f of fs) {
      for (const [role, key] of [["public", "pub"], ["anon", "anon"]]) if (roles.has(role)) (f[key] = on), on ? (f.cut.delete(role), f.looped.delete(role)) : f.cut.add(role);
      if (on) for (const r of roles) (r !== "anon" || !dump) && f.given.add(r);
      else for (const r of roles) f.given.delete(r);
    }
  }
  // One statement. True when it was about functions' permissions.
  read(s, cond) {
    let m;
    if ((m = FN_PRIV.exec(s))) {
      const on = m[1].toLowerCase() === "grant";
      let fs;
      let rest;
      if (m[3]) {
        fs = roleSet(m[3]).has("public") ? this.all() : [];
        rest = s.slice(m[0].length);
      } else {
        const l = functionList(s, m[0].length);
        fs = l.list.flatMap((x) => this.find(x));
        rest = s.slice(l.end);
      }
      const to = /^\s*(?:to|from)\s+([\w",\s]+)/i.exec(rest);
      if (to && (on || !cond)) this.set(fs, on, /^all/i.test(m[2]), roleSet(to[1].replace(/\b(?:with\s+grant\s+option|granted\s+by\s+\w+|cascade|restrict)\b/gi, " ")));
      return true;
    }
    if ((m = FN_DEFAULTS.exec(s))) {
      if (cond || (m[1] && !roleSet(m[1]).has("postgres"))) return true;
      const roles = roleSet(m[4]);
      const on = m[3].toLowerCase() === "grant";
      // Supabase's grant to anon belongs to the schema and Postgres's to PUBLIC to the whole database: each goes only where it is.
      if (m[2] && roleSet(m[2]).has("public") && roles.has("anon")) this.defaults.anon = on;
      if (!m[2] && roles.has("public")) this.defaults.pub = on;
      return true;
    }
    if ((m = FN_DROP.exec(s))) {
      if (!cond) for (const x of functionList(s, m[0].length).list) for (const f of this.find(x)) this.byName.set(f.name, this.byName.get(f.name).filter((y) => y !== f));
      return true;
    }
    if ((m = FN_ALTER.exec(s))) {
      const l = functionList(s, m[0].length);
      const rest = s.slice(l.end);
      const fs = cond ? [] : l.list.slice(0, 1).flatMap((x) => this.find(x));
      const sec = /\bsecurity\s+(definer|invoker)\b/i.exec(rest);
      const to = /^\s*rename\s+to\s+("(?:[^"]|"")+"|\w+)/i.exec(rest);
      for (const f of fs) {
        if (sec) f.definer = !f.trigger && sec[1].toLowerCase() === "definer";
        if (to || /^\s*set\s+schema\b/i.test(rest)) this.byName.set(f.name, this.byName.get(f.name).filter((y) => y !== f));
        if (to) (f.name = ident(to[1])), this.byName.set(f.name, [...(this.byName.get(f.name) ?? []), f]);
      }
      return true;
    }
    return false;
  }
  // A block that builds its revokes as text. A function written out in that text, or a list of names the block walks, says
  // which ones it may have reached. A block that searches the catalog may reach any: a list there is often the ones to keep.
  readBlock(text, where) {
    for (const m of text.matchAll(/'[^';]{0,40}\brevoke\s+(?:all|execute)[^';]{0,60}\son\s+(?:function|routine)\s+([^;]{0,400}?)\bfrom\s+([\w\s,]{1,80})/gi)) {
      const roles = roleSet(m[2]);
      let fs = this.all();
      const named = /^[^%'|]+\(/.test(m[1]) ? functionList(m[1], 0).list : [];
      if (named.length) fs = named.flatMap((x) => this.find(x));
      else if (!/\bpg_(?:catalog|proc|get_function)|\binformation_schema\b/i.test(text)) {
        const listed = new Set([...text.matchAll(/'(?:public\.)?(\w+)(?:\([^']*\))?'/gi)].map((x) => x[1].toLowerCase()));
        const some = fs.filter((f) => listed.has(f.name));
        if (some.length) fs = some;
      }
      for (const f of fs) for (const role of ["public", "anon"]) if (roles.has(role)) f.looped.add(role), (f.loop = where);
    }
  }
  // Every permission the public still has here may have been taken by such a block.
  maybeLocked(f) {
    return f.looped.size > 0 && (!f.pub || f.looped.has("public")) && (!f.anon || f.looped.has("anon"));
  }
}
// A column name that says the table holds something about a person.
const PERSONAL_COLUMN = /\b(e_?mail|phone|mobile|password|passwd|address|street|postcode|zip_?code|birth|dob|ssn|national_id|passport|full_name|first_name|last_name|ip_address|salary|iban|card_number|medical|diagnosis)\b/i;
// A column that holds a way to reach or identify one person: email, phone, birth date, home address, an ID number.
// Judged by the column's own name split into words ("userEmail", "phone_number", "DateOfBirth"), so a table name or a
// default value never counts. A name, username, avatar or city alone doesn't: apps often show those on purpose.
// Flags about a contact detail (email_verified boolean, phone_confirmed_at, email_hash) aren't the detail. A few words
// (notification, provider) are flags only when the name doesn't end in the detail: notification_email is an email.
const CONTACT_WORD = /^(e_?mails?|emailaddress(es)?|phones?|phonenumbers?|telephones?|tel|cellphones?|whatsapp|msisdn|birth|birthdate|birthday|dob|dateofbirth|address(es)?|addressline\d*|street|streetaddress|postcode|postalcode|zip|zipcode|pincode|ssn|aadhaar|aadhar|passport|passportnumber|cpf|iban|upi)$/;
const CONTACT_PAIR = /(^|_)(e_mail|cell_phone|cell_number|mobile_(number|no|phone)|contact_(number|no|phone)|emergency_contact|whats_app|date_of_birth|post_code|postal_code|zip_code|pin_code|social_security|national_id|national_insurance|tax_id|id_number|id_card|government_id|drivers?_licen[cs]e|driving_licen[cs]e|licen[cs]e_(number|no)|pan_(number|no|card)|bank_account)(_|$)/;
const CONTACT_NOT = /(^|_)(verified|confirmed|confirmation|enabled|disabled|opt|optin|optout|opted|visible|visibility|hidden|show|count|sent|at|preferences?|consent|subscribed|template|hash|hashed|domain|status|frequency|bounced|valid|type|ip|wallet|mac|contract|web|url|token|file|archive)(_|$)/;
const CONTACT_NOT_UNLESS_LAST = /(^|_)(notifications?|notify|provider)(_|$)/;
const columnWords = (n) => String(n).replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2").replace(/[^A-Za-z0-9]+/g, "_").replace(/^_|_$/g, "").toLowerCase();
export function contactColumn(name, type = "") {
  if (/^bool/i.test(type)) return false;
  const w = columnWords(name);
  if (!w || CONTACT_NOT.test(w)) return false;
  if (CONTACT_NOT_UNLESS_LAST.test(w) && !/(^|_)(e_?mail|phone|address)$/.test(w)) return false;
  if (/(^|_)id$/.test(w) && !CONTACT_PAIR.test(w) && /^(uuid|int[248]?|integer|bigint|smallint|serial|bigserial)$/i.test(type)) return false; // address_id: a link to a row elsewhere
  return w === "mail" || w === "pan" || /(^|_)mobile$/.test(w) || CONTACT_PAIR.test(w) || w.split("_").some((t) => CONTACT_WORD.test(t));
}
// A business's own contact detail, public on purpose: support_email, venue_address, agent_phone, public_email.
const BUSINESS_COLUMN = (name) => /^(support|business|venue|store|office|company|agent|shop|public)_|_public$/.test(columnWords(name));
// A table of places, listings or organisations: its address and phone are usually there to be shown. Judged by the
// table name's last word, so event_attendees and company_employees still hold people.
const LISTING_TABLE = (name) => /^(stores?|shops?|restaurants?|cafes?|venues?|locations?|places?|business(es)?|compan(y|ies)|organi[sz]ations?|events?|listings?|propert(y|ies)|jobs?|vendors?|suppliers?|clinics?|hospitals?|hotels?|branch(es)?|offices?|schools?|gyms?|salons?)$/.test(columnWords(name).split("_").pop());
// Column names and types from a CREATE TABLE body ("id uuid, "Email" text not null, constraint …"), or from the
// actions of an ALTER TABLE (add column, drop column, rename column).
const COLUMN_SKIP = /^(constraint|primary|unique|foreign|check|exclude|like)$/i;
function splitTop(body) {
  const parts = [];
  let depth = 0;
  let part = "";
  for (let j = 0; j < body.length; j++) {
    const c = body[j];
    if (c === '"') {
      const end = body.indexOf('"', j + 1);
      const stop = end < 0 ? body.length : end;
      part += body.slice(j, stop + 1);
      j = stop;
      continue;
    }
    if (c === "(") depth++;
    else if (c === ")") depth--;
    if (c === "," && depth === 0) parts.push(part), (part = "");
    else part += c;
  }
  parts.push(part);
  return parts.map((p) => p.trim()).filter(Boolean);
}
const COLUMN_DEF = new RegExp(String.raw`^("(?:[^"]|"")+"|\w+)\s+("(?:[^"]|"")+"|\w+)`);
function tableColumns(stmt, from) {
  const open = stmt.indexOf("(", from);
  if (open < 0 || /^\s*(as|partition|of)\b/i.test(stmt.slice(from, open))) return [];
  const body = parens(stmt, open);
  if (body == null) return [];
  const cols = [];
  for (const p of splitTop(body)) {
    const m = p.match(COLUMN_DEF);
    if (m && !COLUMN_SKIP.test(m[1])) cols.push({ name: ident(m[1]), type: m[2].replace(/"/g, "").toLowerCase() });
  }
  return cols;
}
const SENSITIVE_BUCKET =/(^|[-_])(ids?|identity|identities|kyc|verif\w*|documents?|docs|passports?|licen[cs]es?|selfies?|private|secure|medical|health|invoices?|receipts?|contracts?|statements?|tax|payslips?|resumes?|cvs?|uploads?|attachments?|records?|backups?)([-_]|$)/i;

// Comments blanked out, keeping every character's position so line numbers stay right. With `strings`,
// text inside single quotes is blanked too: it is data or SQL run later, not a statement in this file.
// Double-quoted names are kept, so an apostrophe in a policy's name ("Users can't …") starts nothing.
const sqlBlank = (sql, strings = true) =>
  sql.replace(/"(?:[^"]|"")*"|'(?:[^']|'')*'|\/\*[\s\S]*?\*\/|--[^\n]*/g, (m) => (m[0] === '"' ? m : m[0] === "'" ? (strings ? `'${m.slice(1, -1).replace(/[^\n]/g, " ")}'` : m) : m.replace(/[^\n]/g, " ")));
const noComments = (sql) => sqlBlank(sql, true);
const jsNoComments = (t) => t.replace(/("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`)|\/\*[\s\S]*?\*\/|(^|[^:\\])\/\/[^\n]*/g, (m, str, pre) => (str ? m : pre != null ? pre + m.slice(pre.length).replace(/[^\n]/g, " ") : m.replace(/[^\n]/g, " ")));
const shortHash = (s) => crypto.createHash("sha1").update(s).digest("hex").slice(0, 8);
// The line a position falls on. lineOf is for one-off lookups; linesOf(text) answers many lookups in the same text
// (or in a copy with comments blanked, which keeps every newline in place) without rescanning it each time.
const lineOf = (text, index) => text.slice(0, index).split("\n").length;
function linesOf(text) {
  let starts = null;
  return (index) => {
    if (index < 0) return lineOf(text, index);
    if (!starts) {
      starts = [];
      for (let j = text.indexOf("\n"); j >= 0; j = text.indexOf("\n", j + 1)) starts.push(j);
    }
    let lo = 0;
    let hi = starts.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (starts[mid] < index) lo = mid + 1;
      else hi = mid;
    }
    return lo + 1; // newlines before index, plus one
  };
}

// Splits SQL into statements at semicolons, keeping $tag$ … $tag$ bodies whole. Linear in the file's length.
function statements(code) {
  const out = [];
  let start = 0;
  let i = 0;
  const n = code.length;
  while (i < n) {
    const c = code[i];
    if (c === "$") {
      const m = code.slice(i, i + 64).match(/^\$([A-Za-z_]\w*)?\$/);
      if (m) {
        const end = code.indexOf(m[0], i + m[0].length);
        i = end < 0 ? n : end + m[0].length;
        continue;
      }
    }
    if (c === ";") {
      out.push({ text: code.slice(start, i), index: start });
      start = i + 1;
    }
    i++;
  }
  if (code.slice(start).trim()) out.push({ text: code.slice(start), index: start });
  return out;
}
// The SQL statements inside an anonymous DO block, which runs as the migration does. Each comes with `cond`: true when
// the block has any control flow (IF, CASE, a loop, an exception handler, RETURN or EXIT), so a statement may never
// run, or may be rolled back. Such a statement can open access (it is counted) but never closes it. Judged for the
// whole block: working out which statement each branch covers is where a closed door gets reported that is open.
// SQL passed to EXECUTE is a string and isn't read.
const MAX_ALTERNATIVES = 20;
const DO_OPEN = /^\s*do\s+(?:language\s+(?:\w+|'[^']*'|"[^"]*")\s+)?(\$(?:[A-Za-z_]\w*)?\$)/i;
const PL_TOKEN = /"(?:[^"]|"")*"|\$(?:[A-Za-z_]\w*)?\$|>>|[()]|[A-Za-z_]\w*/g;
const PL_BEFORE = new Set([null, "begin", "then", "else", "loop", ">>"]);
const PL_FLOW = /^(if|case|exception|return|exit|continue)$/;
const PL_SQL = /^(create|alter|drop|grant|revoke|insert|update|truncate)$/;
function doStatements(st) {
  const open = st.text.match(DO_OPEN);
  if (!open) return [];
  const close = st.text.lastIndexOf(open[1]);
  const body = st.text.slice(open[0].length, close >= open[0].length ? close : st.text.length);
  const out = [];
  let flow = false;
  const token = new RegExp(PL_TOKEN);
  for (const part of statements(body)) {
    let prev = null;
    let depth = 0;
    token.lastIndex = 0;
    for (let m; (m = token.exec(part.text)); ) {
      const t = m[0].toLowerCase();
      if (t[0] === "$") {
        const end = part.text.indexOf(m[0], token.lastIndex);
        if (end < 0) break; // never closed: the rest is one string, and looking again from each tag would take minutes
        token.lastIndex = end + m[0].length;
        prev = ")";
        continue;
      }
      if (t === "(") depth++;
      else if (t === ")") depth--;
      if (depth > 0 || t === ")") {
        prev = ")";
        continue;
      }
      const first = PL_BEFORE.has(prev);
      if (t === "loop" || (first && PL_FLOW.test(t))) flow = true;
      else if (first && PL_SQL.test(t)) {
        out.push({ text: part.text.slice(m.index), index: st.index + open[0].length + part.index + m.index });
        break;
      }
      prev = t;
    }
  }
  return out.map((s) => ({ ...s, cond: flow }));
}
// The text inside the parentheses that open at `from` (which must point at "(").
function parens(s, from) {
  let depth = 0;
  for (let j = from; j < s.length && j < from + 20000; j++) {
    if (s[j] === "(") depth++;
    else if (s[j] === ")" && --depth === 0) return s.slice(from + 1, j);
  }
  return null;
}
const clause = (stmt, word) => {
  const m = stmt.match(new RegExp(`\\b${word}\\s*\\(`, "i"));
  return m ? parens(stmt, m.index + m[0].length - 1) : null;
};
// Splits a condition at top-level OR / ||.
function disjuncts(expr) {
  const parts = [];
  let depth = 0;
  let last = 0;
  for (let j = 0; j < expr.length; j++) {
    const c = expr[j];
    if (c === "(") depth++;
    else if (c === ")") depth--;
    else if (depth === 0) {
      if (/^\s+or\s/i.test(expr.slice(j, j + 5)) || expr.slice(j, j + 2) === "||") {
        parts.push(expr.slice(last, j));
        j += expr.slice(j, j + 2) === "||" ? 1 : 3;
        last = j + 1;
      }
    }
  }
  parts.push(expr.slice(last));
  return parts.map((p) => p.trim().replace(/^\(+|\)+$/g, (x) => x).toLowerCase().replace(/\s+/g, " "));
}
const unwrapParens = (p) => {
  let s = p.trim();
  while (s.startsWith("(") && parens(s, 0) === s.slice(1, -1)) s = s.slice(1, -1).trim();
  return s;
};
// "true", "1=1", "true or …": a condition that lets everyone through.
// "(select true)" too: wrapping a condition in a select (as Supabase advises for auth.uid()) doesn't change it.
const ALWAYS = (d) => {
  const u = unwrapParens(d);
  const t = /^select\s+/.test(u) ? unwrapParens(u.replace(/^select\s+/, "")) : u;
  return /^(true|'t'|'true'|1\s*=\s*1|true::bool(ean)?|not\s+false)$/.test(t);
};
// A condition that only asks "is anyone signed in?": every signed-in user passes.
const ANY_SIGNED_IN = (d) => /^(\(?\s*(select\s+)?auth\.uid\s*\(\s*\)\s*\)?\s+is\s+not\s+null|\(?\s*(select\s+)?auth\.role\s*\(\s*\)\s*\)?\s*=\s*'authenticated'|\(?\s*(select\s+)?auth\.jwt\s*\(\s*\)\s*\)?\s+is\s+not\s+null|auth\.uid\s*\(\s*\)\s*<>\s*null)$/.test(unwrapParens(d));

// Whether a function's own code checks a webhook signature (Stripe, Svix/Resend/Clerk, GitHub, Lemon Squeezy, Paddle).
const SIGNATURE = /constructEvent(?:Async)?\s*\(|webhooks?\.verify\s*\(|new\s+Webhook\s*\([\s\S]*?\.verify\s*\(|x-hub-signature|x-signature|paddle-signature|timingSafeEqual|construct_event\s*\(/i;

// A function that checks the signed-in user in its own code (common when verify_jwt is off for the newer signing keys).
const CHECKS_USER = /\bauth\s*\.\s*getUser\s*\(|\bgetClaims\s*\(|\bjwtVerify\s*\(|\bverify(?:JWT|Jwt|Token)\s*\(|headers\.get\(\s*["'`]x-(?:api-key|cron-secret|webhook-secret)["'`]\s*\)|\bCRON_SECRET\b/i;

// A function that lets in only a caller who sends a secret it knows (a cron job, Telegram's secret header, another
// function): something is compared with a secret read from the environment, in code that reads the request's headers.
const COMPARES_SECRET = {
  test(code) {
    if (!/\bheaders\s*\.\s*get\s*\(/.test(code)) return false;
    const env = "(?:Deno\\.env\\.get\\(\\s*[\"'`](?!\\w*(?:ANON|PUBLIC|PUBLISHABLE))\\w*(?:SECRET|TOKEN|KEY|PASSWORD)\\w*[\"'`]\\s*\\)!?)";
    const names = [...code.matchAll(new RegExp(`\\b(?:const|let|var)\\s+(\\w+)\\s*(?::\\s*[\\w |<>,]+)?=\\s*(?:JSON\\.parse\\(\\s*)?${env}`, "g"))].map((m) => m[1]);
    const secret = `(?:${[env, ...names.map((n) => `${n}\\b(?:\\??\\.default\\b|(?:\\?\\.)?\\[\\s*["'\`]\\w+["'\`]\\s*\\])?(?!\\s*[.([])`)].join("|")})`;
    const empty = "(?:undefined|null|[\"'`]{2})";
    // Only "isn't equal" counts: that refuses. "Is equal" may just choose a mode and let everyone else through.
    return new RegExp(`!==?\\s*(?:\`Bearer \\$\\{\\s*)?${secret}|[^\\w.]${secret}\\s*(?:\\}\`)?\\s*!==?(?!=|\\s*${empty})`).test(code);
  },
};

// Supabase's own wrapper (@supabase/server 1.x) checks the caller before the handler runs: "user" (also when nothing is
// said) wants a signed-in user, "secret" the project's secret key. "none" and "publishable" let anyone in, a list is as
// open as its most open entry, and settings that aren't written out in place prove nothing.
const sdkGate = (want) => ({
  test(code) {
    if (!/\bfrom\s+["'](?:npm:|jsr:)?@supabase\/server(?:@[\w.^~-]+)?["']/.test(code) || !/\bimport\s{0,20}\{[^{}]{0,1000}\bwithSupabase\s{0,20}[,}]/.test(code)) return false;
    const calls = [...code.matchAll(/(?<![\w$.])withSupabase\s{0,20}(?:<[^()]{0,100}>)?\s{0,20}\(\s{0,200}/g)];
    if (calls.length > 20) return false; // no real function has that many
    const modes = calls.map((m) => {
      let at = code.slice(m.index + m[0].length, m.index + m[0].length + 1500);
      if (at[0] !== "{") return null;
      at = at.slice(1);
      for (let i = 0; i < 4; i++) at = at.replace(/\{[^{}()]*\}|\([^{}()]*\)/g, " 0 "); // settings inside a setting (cors: { … })
      const arg = /^([^{}()]*)\}\s*,/.exec(at)?.[1];
      if (arg == null || /\.\.\.|\[\s*["'`]?\w+["'`]?\s*\]\s*:/.test(arg)) return null;
      const said = [...arg.matchAll(/(?:^|[,{\s])["']?(?:auth|allow)["']?\s*(?:(:)\s*("[^"]*"|'[^']*'|\[[^\]]*\])\s*(?=,|$))?/g)];
      if (!said.length) return "user";
      if (said.length > 1 || !said[0][1]) return null;
      const list = said[0][2].replace(/^\[|\]$/g, "").split(",").map((x) => x.trim()).filter(Boolean).map((x) => /^(["'])(user|secret(?::[\w*-]+)?)\1$/.exec(x)?.[2]);
      return !list.length || list.includes(undefined) ? null : list.includes("user") ? "user" : "secret";
    });
    return modes.length > 0 && !modes.includes(null) && (modes.includes("user") ? "user" : "secret") === want;
  },
});
const SDK_USER = sdkGate("user");
const SDK_SECRET = sdkGate("secret");

// A function that sends a secret back to its caller: Response.json({ key: Deno.env.get("OPENAI_API_KEY") }). AI builders
// write these ("get-openai-key") so the page can call the provider itself; everyone who opens the app gets the key.
// Only names that are certainly secret count (map, push and other browser keys are meant to be sent), and only the value
// itself: not !!key, key.length, or a key handed to another call inside the answer.
const SENT_SECRET = new RegExp(`(?:SERVICE_ROLE|SUPABASE_SECRET|SECRET_ACCESS)_KEYS?$|(?:^|_)SECRET(?:_KEY|_TOKEN)?$|PRIVATE_KEY$|BEARER_TOKEN$|SERVICE_ACCOUNT|PASSWORD$|(?:DATABASE|DB|POSTGRES|REDIS)_URL$|MONGODB_URI$|(?:^|_)(?:${PAID})(?:_|$)[A-Z0-9_]*(?:KEY|TOKEN)$|^(?:${PAID})_?(?:API)?_?KEY$`);
const SENT_ON_PURPOSE = /PUBLISHABLE|_PK(?:_|$)|PUBLIC|ANON|CLIENT_ID|SITE_KEY|APP_ID|PROJECT_ID|MEASUREMENT|STOREFRONT|MAPS?(?:_|$)|MAPBOX|SEARCH_(?:ONLY|KEY)|VAPID_KEY|TEMP|EPHEMERAL|SHORT_LIVED|CLIENT_TOKEN|^(?:RAZORPAY|STRIPE|PADDLE|PAYPAL)_KEY$/;
// Probably secret, but some services make keys with these names for the page: a warning, never a block.
const SENT_MAYBE = /(?:^|_)(?:API_KEY|API_TOKEN|ACCESS_TOKEN|AUTH_TOKEN)$/;
const PAGE_SERVICES = /FIREBASE|POSTHOG|AMPLITUDE|SEGMENT|MIXPANEL|SENTRY|GIPHY|TMDB|ALGOLIA|TINYMCE|INTERCOM|CRISP/;
const isSentSecret = (n) => (SENT_SECRET.test(n) || (SENT_MAYBE.test(n) && !PAGE_SERVICES.test(n))) && !SENT_ON_PURPOSE.test(n);
const ENV_READ = "(?:Deno\\s*\\.\\s*env\\s*\\.\\s*get\\(\\s*[\"'`]([A-Z0-9_]{3,80})[\"'`]\\s*\\)|(?:process|import\\.meta|Bun|c|ctx|context)\\s*\\.\\s*env\\s*(?:\\.\\s*([A-Z0-9_]{3,80})\\b|\\[\\s*[\"'`]([A-Z0-9_]{3,80})[\"'`]\\s*\\])|(?<![\\w.$])env\\s*\\.\\s*([A-Z0-9_]{3,80})\\b)";
const ANSWER_CALL = /\bnew\s+Response\s*\(|\b(?:Next)?Response\s*\.\s*json\s*\(|\b(?:res|response|reply)\s*(?:\.\s*status\s*\(\s*\d{3}\s*\)\s*)?\.\s*(?:json|send|end)\s*\(|\bc\s*\.\s*(?:json|text|body)\s*\(|(?<![\w.$])json\s*\(/g;
const MAX_ANSWERS = 300, MAX_ANSWER = 3000; // answers read in one file, and characters read of each
export function returnedSecret(code) {
  if (!/\benv\b/.test(code)) return null;
  // Variable -> { env, n }: n declarations, all holding that same secret.
  const vars = new Map();
  const holds = (v, env) => {
    const had = vars.get(v);
    if (!had) vars.set(v, { env, n: 1 });
    else {
      had.n++;
      if (!SENT_SECRET.test(had.env) && SENT_SECRET.test(env)) had.env = env;
    }
  };
  for (const m of code.matchAll(new RegExp(`(?<![\\w$.])([A-Za-z_$][\\w$]{0,60})\\s{0,20}(?::\\s{0,20}[\\w |]{1,40})?=\\s*(?:JSON\\.parse\\(\\s*)?${ENV_READ}`, "g"))) {
    const env = m[2] ?? m[3] ?? m[4] ?? m[5];
    // What follows must leave the value as it is: nothing, "!", a cast or an empty default.
    if (isSentSecret(env) && /^(?!\s*\)?\s*!?\s*(?:\?(?!\?)|&&|[.[+*/%<>=-]))\s*\)?\s*(?:!|as\s+string\b)?\s*(?:(?:\?\?|\|\|)\s*["'`]{2})?\s*(?:\)?\s*(?:;|,|\n|$))/.test(code.slice(m.index + m[0].length, m.index + m[0].length + 120))) holds(m[1], env);
  }
  for (const m of code.matchAll(/\b(?:const|let|var)\s*\{([^{}]{1,600})\}\s*=\s*(?:process|c|ctx|context)\s*\.\s*env\b/g))
    for (const part of m[1].split(",")) {
      const p = part.match(/^\s*([A-Z0-9_]{3,80})\s*(?::\s*([A-Za-z_$][\w$]*)\s*)?$/);
      if (p && isSentSecret(p[1])) holds(p[2] ?? p[1], p[1]);
    }
  // A name that also stands for something else in the file, or is a callback's parameter, may not be the secret where it is sent.
  if (vars.size) {
    // Every value the name is given, but for "nothing yet" (let k; let k = null), must be a secret counted above.
    const given = new Map();
    for (const m of code.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s{0,20}(?::\s{0,20}[\w |]{1,40})?=(?![=>]|\s{0,20}(?:undefined|null|""|'')\s{0,20}(?:[;,\n)]|$))/g)) if (vars.has(m[1])) given.set(m[1], (given.get(m[1]) ?? 0) + 1);
    for (const [v, n] of given) if (n > vars.get(v).n) vars.delete(v);
    // const { key } = row, or a function's own parameter called key.
    for (const m of code.matchAll(/(?:\b(?:const|let|var)\s{1,20}[{[]([^{}=;]{1,400})[}\]]\s{0,20}=(?!\s{0,20}(?:process|c|ctx|context)\s*\.\s*env\b)|\bfunction\b[^(){}]{0,80}\(([^()]{1,400})\))/g)) for (const w of (m[1] ?? m[2]).match(/[A-Za-z_$][\w$]*/g) ?? []) vars.delete(w);
    for (const m of code.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s{0,20}(?:,\s{0,20}\w{1,60}\s{0,20})?\)?\s{0,20}=>/g)) vars.delete(m[1]);
  }
  let answers = 0, maybe = null;
  for (const m of code.matchAll(ANSWER_CALL)) {
    if (++answers > MAX_ANSWERS) break;
    const from = m.index + m[0].length;
    const end = Math.min(code.length, from + MAX_ANSWER);
    // Every place in the answer that isn't inside another call (JSON.stringify aside) or a quoted string.
    const calls = [];
    let quote = null, open = "";
    for (let k = from; k < end; k++) {
      const c = code[k];
      if (quote) {
        if (c === "\\") { open += "  "; k++; continue; }
        if (c === quote || c === "\n") quote = null;
        open += " ";
        continue;
      }
      if (c === '"' || c === "'") {
        // The name in env.get("NAME") and env["NAME"] is kept.
        const name = /^["']([A-Z0-9_]{3,80})["']/.exec(code.slice(k, k + 84));
        if (name && /env\s*(?:\.\s*get\s*\(|\[)\s*$/.test(code.slice(Math.max(0, k - 24), k))) {
          open += name[0];
          k += name[0].length - 1;
          continue;
        }
        quote = c;
        open += " ";
        continue;
      }
      if (c === "(") calls.push(/(?:JSON\s*\.\s*stringify|\benv\s*\.\s*get|[({[,:?=]|^)\s*$/.test(code.slice(Math.max(0, k - 24), k)));
      else if (c === ")" && !calls.length) break;
      open += calls.every(Boolean) ? c : " ";
      if (c === ")") calls.pop();
    }
    const whole = (at, len) => /(?:^|[:,{([?]|\$\{|=>|\|\||\?\?)\s{0,300}$/.test(open.slice(Math.max(0, at - 300), at)) && /^\s*!?\s*(?:$|[,})\]]|(?:\?\?|\|\|)\s)/.test(open.slice(at + len, at + len + 300));
    for (const x of open.matchAll(new RegExp(ENV_READ, "g"))) {
      const env = x[1] ?? x[2] ?? x[3] ?? x[4];
      if (!isSentSecret(env) || !whole(x.index, x[0].length)) continue;
      if (SENT_SECRET.test(env)) return { name: env, index: m.index, sure: true };
      maybe ??= { name: env, index: m.index, sure: false };
    }
    if (vars.size)
      for (const x of open.matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*/g)) {
        const v = vars.get(x[0]);
        if (!v || !whole(x.index, x[0].length)) continue;
        if (SENT_SECRET.test(v.env)) return { name: v.env, index: m.index, sure: true };
        maybe ??= { name: v.env, index: m.index, sure: false };
      }
  }
  return maybe;
}

// "Each user reaches their own rows" is the wrong lock for a row the user must not edit: it would let them promote or pay themselves.
// Since 2026 Supabase gives a new table no grants by itself (new projects first, then all: supabase.com/changelog/45329),
// but files can't show which default a project has. So the finding stays as it is, and says so when the table is new and
// no file grants it to anon.
const NEW_DEFAULT = 20260530;
const madeUnderNewDefault = (where) => Number(String(where).match(/(?:^|\/)(20\d{6})\d{6}[-_]/)?.[1] || 0) >= NEW_DEFAULT;
const MAY_BE_CLOSED = " (On newer Supabase defaults a new table stays closed until a grant opens it, and Greenlit saw no such grant for this one, so it may be closed today. Fix it anyway: the first grant would open every row.)";
// Every grant that could let visitors or signed-in users at a table, however it is written: several tables at once, a
// whole schema, default privileges, inside a DO block or built at run time. When in doubt it counts, and the note stays away.
function visitorGrants(sql) {
  const out = [];
  if (!/\bgrant\b/i.test(sql)) return out;
  for (const part of sql.split(";")) {
    if (!/\bgrant\b(?!\s+(?:execute|usage)\b)/i.test(part)) continue; // functions, schemas and counters open no table
    const to = part.toLowerCase().lastIndexOf("to ");
    if (to < 0 || /\b(?:anon|authenticated|public)\b|%|\|\||\$/i.test(part.slice(to))) out.push(part.toLowerCase());
  }
  return out;
}
const OLD_RULES = 'First list the policies the table already has: they start working once Row Level Security is on, so drop each one that lets in more people than it should. Keep any marked RESTRICTIVE: they only tighten access.';
const GRANT_NOTE = 'If a table then answers "permission denied for table", grant it only to the roles that need it, and never grant a private table to anon.';
// In Firestore, resource.data is the stored document, so a rule that checks only that refuses every new one.
const NEW_DOC = "For a new document, check request.resource.data (the data being written), because resource.data is empty until the document exists, and don't let an update change the owner. Remove any other rule that also matches these documents and lets more people in: one rule that allows is enough. If several people share a document (a chat, a team), check its list of members instead of one owner, and write rules for its subcollections too: a rule for a document doesn't cover them. Where the app lists documents, it must ask only for the ones the user may read, or the list is refused. Tell me about documents with no owner field: nobody could reach them.";
// Realtime Database: the same traps in its own words.
const NEW_RECORD = "If records aren't stored under the user's id, check newData when one is created and don't let its owner change. Where the app lists such records, allow only a query for the user's own and change the app to ask that way. If several people share a record (a chat, a team), check its list of members instead of one owner. Don't let users write their own role, plan, credits or balance: keep those in a separate path users can't write and change the app to read them there, because a \".write\" of false under a path the user may write does nothing.";
const NEVER = "Don't let users change a row that holds their own role, plan, credits, balance or payments, or add one that sets them: only the server should write those.";

// Code that runs in the visitor's browser, judged by where it lives and what it says about itself.
// Frameworks that keep server and browser code side by side in one build.
const MIXED = ["@tanstack/react-start", "@tanstack/start", "@remix-run/node", "@react-router/node", "@sveltejs/kit", "nuxt", "astro", "@solidjs/start", "vinxi", "@builder.io/qwik-city"];
// Build settings that copy a secret into the website. Vite's "define" and Next.js's "env" put the value wherever browser
// code uses the name, with no VITE_ or NEXT_PUBLIC_ to give it away; Vite's "envPrefix" opens other names to the browser.
// Public apps often do this with a Gemini key.
const BUILD_CONFIG = /(^|\/)(vite|next)\.config\.[cm]?[jt]s$/;
const PUBLIC_NAME = new RegExp(`(?:^|\\.)${PUBLIC_PREFIX}`);
// The text between the bracket at "open" and the one that closes it. Quotes are skipped; comments are gone already.
function insideBrackets(code, open) {
  let depth = 0, quote = null;
  for (let k = open; k < code.length && k - open < 6000; k++) {
    const c = code[k];
    if (quote) {
      if (c === "\\") k++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'" || c === "`") quote = c;
    else if (c === "{" || c === "[" || c === "(") depth++;
    else if ((c === "}" || c === "]" || c === ")") && --depth === 0) return code.slice(open + 1, k);
  }
  return "";
}
const nameIn = (as) => new RegExp(`(?<![\\w$.])${as.replace(/[.$]/g, "\\$&")}(?![\\w$])`);
export function builtInSecrets(name, code) {
  const out = [];
  const next = /next\.config/.test(name);
  const key = next ? /(?<![\w$.])env\s{0,20}:\s{0,20}\{/g : /(?<![\w$.])define\s{0,20}:\s{0,20}\{/g;
  // loadEnv(mode, dir, "") reads every setting; with fewer arguments it reads only the public ones.
  const all = /\bloadEnv\s*\([^;]{0,200}?,\s*["'`]{2}\s*\)/.test(code);
  let n = 0;
  for (const m of code.matchAll(key)) {
    if (++n > 20) break;
    const at = m.index + m[0].length - 1, body = insideBrackets(code, at);
    for (const e of body.matchAll(/(?:["'`]([\w.$]{1,100})["'`]|(?<![\w$.'"`])([A-Za-z_$][\w$]{0,100}))\s{0,20}:\s{0,20}([^,\n]{1,300})/g)) {
      const as = e[1] ?? e[2], value = e[3], where = at + 1 + e.index;
      if (PUBLIC_NAME.test(as)) continue; // found by its name elsewhere
      if (!next && /^(process\.env|import\.meta\.env)$/.test(as)) {
        if (/^(?:JSON\s*\.\s*stringify\(\s*)?(?:\{\s*\.\.\.\s*)?process\s*\.\s*env\b(?!\s*[.[])/.test(value) || (all && /^(?:JSON\s*\.\s*stringify\(\s*)?(?:\{\s*\.\.\.\s*)?\w*env\w*\s*(?:[)}]|$)/i.test(value))) out.push({ as, env: null, index: where });
        continue;
      }
      const read = value.match(/(?:process\s*\.\s*env|(?<![\w$.])\w*[eE]nv\w*)\s*(?:\.\s*([A-Z0-9_]{3,80})\b|\[\s*["'`]([A-Z0-9_]{3,80})["'`]\s*\])/);
      const env = read?.[1] ?? read?.[2];
      // !!env.KEY, Boolean(env.KEY) and env.KEY ? 1 : 0 say only whether it is there.
      if (!env || PUBLIC_NAME.test(env) || /^(?:JSON\s*\.\s*stringify\(\s*)?(?:!|Boolean\()|\?(?![?.])|[!=]==?/.test(value) || !isSentSecret(env)) continue;
      out.push({ as: next && !as.includes(".") ? `process.env.${as}` : as, env, index: where });
    }
  }
  if (!next)
    for (const m of code.matchAll(/(?<![\w$.])envPrefix\s{0,20}:\s{0,20}(?:\[([^\]]{0,400})\]|(["'`][^"'`\n]{0,80}["'`]))/g))
      for (const x of (m[1] ?? m[2]).matchAll(/["'`]([A-Z0-9_]{2,60})["'`]/g)) if (!PUBLIC_NAME.test(x[1])) out.push({ prefix: x[1], index: m.index });
  return out;
}

function clientSide(name, text, project) {
  if (/(^|\/)(api|server|backend|functions|netlify\/functions|supabase\/functions|scripts|workers?|cron|jobs|lib\/server|routes\/api|app\/api|pages\/api)\//.test(name)) return false;
  if (/(^|\/)(route|middleware|\+server|\+page\.server|\+layout\.server|server)\.[jt]s$|\.(server|nitro|worker|cron|edge)\.[jt]sx?$/.test(name)) return false;
  if (/^\s*["']use server["']/m.test(text)) return false;
  if (/^\s*["']use client["']/m.test(text)) return true;
  // Server functions (TanStack Start, SolidStart, Remix loaders) and anything reading process.env run on a server:
  // a Vite build gives the browser import.meta.env, not process.env.
  if (/\bcreateServerFn\b|\bcreateServerAction\b|\bcreateMiddleware\b|["']server-only["']|["']@tanstack\/(?:react-)?start\/server["']|\bexport\s+(?:async\s+)?function\s+(?:loader|action)\b/.test(text)) return false;
  // Outside a single-page app, a file reading a non-public process.env value runs on a server. In a Vite or
  // Create React App build it may still be bundled for the browser, so there it proves nothing.
  if (!project.spa && /\bprocess\.env\.(?!NODE_ENV\b|REACT_APP_|NEXT_PUBLIC_|EXPO_PUBLIC_|VITE_|GATSBY_)[A-Z_]/.test(text)) return false;
  if (/import\.meta\.env\b/.test(text)) return true;
  if (/\.(vue|svelte|html)$/.test(name)) return true;
  if (/\.astro$/.test(name)) return false; // frontmatter runs on the server
  // In a single-page app (Vite, Create React App, Expo) everything under src/ or app/ ships to the browser or phone.
  return project.spa && /^(src|app|components|pages|hooks|screens|public)\//.test(name);
}

// ---------- Which paths in the Map the scan reads: the same choice the folder walk makes
// Skips the same folders as the folder walk in scan.mjs (build output, dependencies, tests outside a route tree, other checkouts) and
// keeps the same text files. Paths outside the project ("../") and folder markers ("x/") are never scanned.
function picked(name, nested) {
  if (!name || name.endsWith("/") || name.startsWith("/") || name.startsWith("../")) return false;
  const parts = name.split("/");
  for (let i = 0; i < parts.length - 1; i++) {
    const seg = parts[i];
    if (!seg || seg === "." || seg === ".." || SKIP.has(seg)) return false;
    if (TEST_DIRS.has(seg) && !/(^|\/)(app|pages|routes)(\/|$)/.test(parts.slice(0, i).join("/"))) return false;
  }
  if (nested.some((n) => name.startsWith(`${n}/`))) return false;
  return TEXT.test(name);
}

// Whether the folder walk reaches a folder (to report it as another checkout): no skipped folder on the way to it,
// and not inside another checkout.
function reachable(dir, nested) {
  const parts = dir.split("/");
  for (let i = 0; i < parts.length; i++) {
    if (!parts[i] || parts[i] === "." || parts[i] === ".." || SKIP.has(parts[i])) return false;
    if (TEST_DIRS.has(parts[i]) && !/(^|\/)(app|pages|routes)(\/|$)/.test(parts.slice(0, i).join("/"))) return false;
  }
  return !nested.some((n) => dir.startsWith(`${n}/`));
}

// A folder tree built from paths, for walking them in the order a disk walk would (names in order, depth first).
function treeOf(names, strip = 0) {
  const root = { dirs: new Map(), files: [] };
  for (const n of names) {
    const parts = n.slice(strip).split("/");
    let node = root;
    for (let i = 0; i < parts.length - 1; i++) {
      if (!node.dirs.has(parts[i])) node.dirs.set(parts[i], { dirs: new Map(), files: [] });
      node = node.dirs.get(parts[i]);
    }
    node.files.push([parts[parts.length - 1], n]);
  }
  return root;
}
const entriesOf = (node) => [...node.files, ...node.dirs].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

// Over MAX_FILES, the files the folder walk would reach first: the FIRST folders before the rest, as on disk.
function firstFiles(names) {
  const out = [];
  const stack = [treeOf(names)];
  while (stack.length) {
    const later = [];
    const first = [];
    for (const [name, v] of entriesOf(stack.pop())) {
      if (typeof v === "string") {
        if (out.length >= MAX_FILES) return out;
        out.push(v);
      } else (FIRST.has(name) ? first : later).push(v);
    }
    stack.push(...later, ...first);
  }
  return out;
}

// ---------- What scanFiles accepts
// readFolder fills its Map with this marker instead of a file's bytes, plus a reader on the Map under the same symbol,
// so the command line holds one file at a time rather than the whole project. Not part of the public interface.
const LAZY = Symbol.for("greenlitlab.scanFiles.lazy");
// The limits a hosted check runs under unless the caller sets its own. readFolder (the command line) sets none.
// Bytes are counted rather than time because some hosts (a Cloudflare Worker) stop the clock while code runs.
export const HOSTED_LIMITS = Object.freeze({ maxFindings: 1000, maxBytes: 64 * 1024 * 1024, deadlineMs: 20000 });

// A file's content as the scan uses it: a string, bytes, or null. Anything else is the caller's mistake, reported
// before the scan starts and naming the file.
function contentOf(name, v, files) {
  if (v == null || typeof v === "string" || v instanceof Uint8Array) return v ?? null;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  if (v === LAZY && typeof files?.[LAZY] === "function") return v;
  throw new TypeError(`scanFiles: the content of ${JSON.stringify(name)} must be a string, a Uint8Array, an ArrayBuffer or null, not ${v === null ? "null" : typeof v}`);
}
// A path as the scan uses it: "/" only, no leading "./", no control characters. A path that leaves the project
// (an absolute path, or ".." inside it) is dropped with the reason. Leading "../" is kept: that is how a tracked .env
// above the project folder is sent (see opts.prefix), and it is never scanned as code.
function pathOf(raw) {
  if (typeof raw !== "string") return { reason: "the path isn't a string" };
  if (raw.includes("\0")) return { reason: "the path holds a NUL character" };
  let p = raw.replace(/\\/g, "/").replace(/[\u0001-\u001f\u007f]/g, "");
  if (/^\/|^[A-Za-z]:(\/|$)/.test(p)) return { reason: "an absolute path, outside the project" };
  const marker = p.endsWith("/");
  const parts = p.split("/").filter((s) => s && s !== ".");
  let up = 0;
  while (parts[up] === "..") up++;
  if (parts.slice(up).includes("..")) return { reason: "the path climbs out with \"..\"" };
  if (parts.length === up) return { reason: "an empty path" };
  p = parts.join("/") + (marker ? "/" : "");
  return { key: p };
}
// The files as one Map with clean paths, plus the paths that were dropped and why.
function normalise(files) {
  let entries;
  if (files instanceof Map) entries = files.entries();
  else if (files && typeof files === "object" && !Array.isArray(files) && !ArrayBuffer.isView(files)) entries = Object.entries(files);
  else throw new TypeError("scanFiles: files must be a Map or a plain object of path -> content");
  const out = new Map();
  const skipped = [];
  for (const [raw, v] of entries) {
    const content = contentOf(raw, v, files);
    const { key, reason } = pathOf(raw);
    // Shown with "?" for each control character; judged by the path with them taken out, so "002.sql\0" is SQL.
    const clean = String(raw).replace(/\\/g, "/").replace(/[\u0000-\u001f\u007f]/g, "");
    if (!key) skipped.push({ path: String(raw).replace(/[\u0000-\u001f\u007f]/g, "?"), reason, matters: MATTERS.test(clean) });
    else if (out.has(key)) skipped.push({ path: key, reason: "the same path as another file", matters: MATTERS.test(key) });
    else out.set(key, content === LAZY ? () => files[LAZY](raw) : content);
  }
  return { map: out, skipped };
}
const cleanList = (list) => (Array.isArray(list) ? list.map((n) => String(n).replace(/\\/g, "/").replace(/^(\.\/)+/, "")) : list);

// scanFiles(files, opts): the whole scan over files held in memory.
//   files  a Map (or a plain object) of path -> content. Paths are relative to the project folder; "\" is read as
//          "/" and a leading "./" is dropped. A path that leaves the project (absolute, or with ".." inside it) or
//          holds a NUL character is not scanned and is listed in the result's skippedPaths. Content is a string,
//          bytes (Uint8Array or ArrayBuffer), or null: the file exists but its content wasn't loaded (too big, a
//          lockfile, unreadable, or a .env file whose values the caller doesn't send). A key ending in "/" marks a
//          folder that exists with nothing in it worth sending. Any other content is a TypeError naming the path.
//   opts.tracked    the paths git tracks, relative to the top of the repository (what `git ls-files` lists there).
//                   Without it, committed .env files can't be looked for and the result says gitUnavailable.
//   opts.prefix     where the project folder sits in the repository ("" when the project is the whole repository).
//                   A tracked .env above the project folder is then found in `files` as "../.env".
//   opts.nested     folders that are other checkouts (submodules, worktrees): nothing under them is scanned.
//   opts.built      the build output folders to look in (default: dist, build, out and .next/static).
//   opts.truncated  the caller stopped listing files at a cap, so the result says truncated.
//   opts.dir        the folder name to put in the result.
//   opts.maxFindings, opts.maxBytes, opts.deadlineMs   when to stop (defaults: HOSTED_LIMITS; Infinity for none).
//                   A scan that stops early says so: truncated is true and stopped says which limit was reached,
//                   so it never reads as a clean result.
// A tracked .env file sent with no content is reported for review ("scan:env-review", medium), never as a blocker:
// without its values nobody can tell whether it holds a secret. readFolder always sends the values it can read.
export function scanFiles(input, opts = {}) {
  const now = typeof opts.now === "function" ? opts.now : Date.now;
  const started = now();
  // Pass one leaves DO blocks unread (only what EXECUTE switches on). If there is one, pass two reads the statements
  // inside them, and what it finds is added to pass one. So reading a DO block can add a finding or raise one, and
  // never removes or lowers one: the statements there may be guarded, rolled back or never reached.
  const base = scanPass(input, opts, null);
  if (!base.hasDo || base.result.stopped) return base.result;
  const deadlineMs = typeof opts.deadlineMs === "number" && opts.deadlineMs >= 0 ? opts.deadlineMs : HOSTED_LIMITS.deadlineMs;
  const left = deadlineMs === Infinity ? Infinity : Math.max(0, deadlineMs - (now() - started));
  const maxFindings = typeof opts.maxFindings === "number" && opts.maxFindings >= 0 ? opts.maxFindings : HOSTED_LIMITS.maxFindings;
  try {
    return merged(base.result, scanPass(input, { ...opts, deadlineMs: left }, { publicRead: base.publicRead }).result, maxFindings);
  } catch {
    return { ...base.result, truncated: true };
  }
}
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
function merged(a, b, maxFindings) {
  const byId = new Map(a.findings.map((f) => [f.id, f]));
  let stopped = a.stopped ?? b.stopped;
  for (const f of b.findings) {
    const was = byId.get(f.id);
    if (!was && byId.size >= maxFindings) stopped ??= { reason: "findings", limit: maxFindings };
    // The second pass's list of public tables already holds the first's.
    else if (!was || SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(was.severity) || (f.tables && f.tables.length > (was.tables?.length ?? 0))) byId.set(f.id, f);
  }
  const findings = [...byId.values()].sort((x, y) => SEVERITIES.indexOf(x.severity) - SEVERITIES.indexOf(y.severity));
  const result = { ...a, findings, truncated: a.truncated || b.truncated || stopped != null };
  if (stopped) result.stopped = stopped;
  return result;
}
function scanPass(input, opts, doPass) {
  let hasDo = false;
  const { map: files, skipped: skippedPaths } = normalise(input);
  const nested = (cleanList(opts.nested) ?? []).map((n) => n.replace(/\/+$/, ""));
  const tracked = cleanList(opts.tracked);
  const keys = [...files.keys()];
  // A file's content, read when it's needed (and, from readFolder, dropped again once used).
  const get = (k) => {
    const v = files.get(k);
    if (typeof v !== "function") return v ?? null;
    return contentOf(k, v(), null);
  };
  let chosen = keys.filter((k) => picked(k, nested));
  let truncated = Boolean(opts.truncated);
  if (chosen.length > MAX_FILES) {
    chosen = firstFiles(chosen);
    truncated = true;
  }
  // In name order, which for migrations is the order they ran in: a later file can undo an earlier one.
  const list = chosen.sort();
  const findings = [];
  const unread = [];
  // A path dropped for a NUL character may hide a file that matters: never a clean result over it.
  // A dropped path that would have been SQL, rules or config is never passed over as clean, whatever the reason.
  for (const s of skippedPaths) if (s.matters) unread.push(s.path);
  for (const s of skippedPaths) delete s.matters;

  // When to stop. Checked between files, every few hundred SQL statements, and on every finding.
  const limit = (v, d) => (typeof v === "number" && v >= 0 ? v : d);
  const maxFindings = limit(opts.maxFindings, HOSTED_LIMITS.maxFindings);
  const maxBytes = limit(opts.maxBytes, HOSTED_LIMITS.maxBytes);
  const deadlineMs = limit(opts.deadlineMs, HOSTED_LIMITS.deadlineMs);
  const now = typeof opts.now === "function" ? opts.now : Date.now;
  const started = deadlineMs === Infinity ? 0 : now();
  let bytes = 0;
  let stopped = null;
  const stop = (reason, at) => {
    stopped ??= { reason, limit: at };
    return true;
  };
  const over = () => stopped != null || (bytes > maxBytes && stop("bytes", maxBytes)) || (deadlineMs !== Infinity && now() - started > deadlineMs && stop("time", deadlineMs));
  const ids = new Set();
  const add = (f) => {
    if (ids.has(f.id) || stopped) return;
    if (findings.length >= maxFindings) return void stop("findings", maxFindings);
    ids.add(f.id);
    findings.push(f);
  };
  const exists = (p) => files.has(p) || keys.some((k) => k.startsWith(`${p}/`));
  let pkg = {};
  try {
    if (get("package.json") != null) pkg = JSON.parse(textOf(get("package.json")));
  } catch {}
  const deps = { ...pkg.dependencies, ...pkg.devDependencies };
  const project = {
    spa: !MIXED.some((d) => d in deps) && !exists("next.config.js") && !exists("next.config.mjs") && !exists("next.config.ts") && (["vite.config.ts", "vite.config.js", "vite.config.mjs"].some(exists) || "react-scripts" in deps || "expo" in deps),
    gemini: "@google/generative-ai" in deps || "@google/genai" in deps,
  };
  let usesSupabase = exists("supabase") || Object.keys(deps).some((d) => d.startsWith("@supabase/"));

  // Database state across every migration, in order.
  const created = new Map(); // table -> { where, people }
  const protectedTables = new Set();
  const dynamic = new Set(); // tables created before an EXECUTE … enable row level security we can't read
  const conditionalRls = new Set(); // switched on only under a condition inside a DO block
  const publicRead = { everyone: [], "every signed-in user": [] };
  const publicReadSeen = { everyone: new Set(), "every signed-in user": new Set() };
  const policies = new Map(); // "schema.table|name" -> { action, roles, using, check, where, table, schema, restrictive }
  // What the API roles may select from each public table: Supabase grants every table to anon and authenticated, so a
  // table is readable until a revoke says otherwise; a column grant after a revoke opens only those columns.
  const privs = new Map(); // table -> { anon: { table, cols }, authenticated: { table, cols } }
  const privOf = (t) => {
    if (!privs.has(t)) privs.set(t, { anon: { table: true, cols: new Set() }, authenticated: { table: true, cols: new Set() } });
    return privs.get(t);
  };
  const grantsSeen = [];
  const mayBeClosed = (t) => {
    if (!madeUnderNewDefault(created.get(t)?.where) || privs.get(t)?.anon.granted || privs.get(t)?.authenticated.granted) return "";
    return grantsSeen.length >= 2000 || grantsSeen.some((g) => g.includes(t.toLowerCase()) || /\btables\b|%|\|\|/.test(g)) ? "" : MAY_BE_CLOSED;
  };
  const buckets = new Map(); // bucket id -> { public, where }
  const views = new Map(); // view -> { where, invoker, auth, revoked }
  const functions = new FunctionAccess();
  const keyFiles = [];
  const buildConfigs = [];
  // The files a browser loads, found by following imports from where the app starts: file -> code. Files that say they
  // run on a server are left out, and in a framework that mixes the two, only files marked "use client" are a start.
  const browserCode = (config) => {
    const dir = path.posix.dirname(config), at = (p) => path.posix.normalize(path.posix.join(dir, p));
    const isJs = /\.([cm]?[jt]sx?|vue|svelte)$/, next = /next\.config/.test(config);
    const SERVER = /(^|\/)(pages\/api|app\/api|supabase\/functions|server)\/|(^|\/)(route|middleware|proxy)\.[jt]s$|\.server\.[jt]sx?$/;
    let mixed = false;
    try {
      const own = JSON.parse(textOf(get(at("package.json")) ?? "{}"));
      mixed = MIXED.some((d) => d in { ...own.dependencies, ...own.devDependencies });
    } catch {}
    const seen = new Map(), queue = [];
    const read = (f) => {
      const v = get(f);
      return v == null || sizeOf(v) > BIG ? null : jsNoComments(textOf(v));
    };
    const inside = dir === "." ? list : list.filter((k) => k.startsWith(`${dir}/`));
    if (next) {
      for (const k of inside) {
        if (over()) break;
        if (!isJs.test(k) || SERVER.test(k) || queue.length >= 3000) continue;
        const v = get(k);
        if (v == null || sizeOf(v) > BIG) continue;
        const code = textOf(v);
        // Next.js takes getServerSideProps and getStaticProps, and what only they import, out of the browser's copy.
        if (/^\s*["']use client["']/m.test(code) || (/^(src\/)?pages\//.test(path.posix.relative(dir, k)) && !/\bget(?:ServerSide|Static)(?:Props|Paths)\b/.test(code))) queue.push(k);
      }
    } else if (!mixed) {
      const html = get(at("index.html"));
      if (html != null) for (const m of textOf(html).matchAll(/<script\b[^>]{0,300}?\bsrc\s*=\s*["']([^"'?#]{1,200})/gi)) queue.push(at(m[1].replace(/^\//, "")));
      if (!queue.length) for (const d of ["src/", ""]) for (const n of ["main", "index", "App"]) for (const x of ["tsx", "ts", "jsx", "js"]) queue.push(at(`${d}${n}.${x}`));
    }
    while (queue.length && seen.size < 3000 && !over()) {
      const f = queue.pop();
      if (seen.has(f) || !isJs.test(f) || SERVER.test(f)) continue;
      const code = read(f);
      if (code == null || /^\s*["']use server["']|["']server-only["']/m.test(code)) continue;
      seen.set(f, code);
      for (const m of code.matchAll(/(?:\bfrom|\bimport|\brequire)\s{0,5}\(?\s{0,5}["']([^"'\n]{1,300})["']/g)) {
        const bases = m[1].startsWith(".") ? [path.posix.join(path.posix.dirname(f), m[1])] : /^[@~]\//.test(m[1]) ? [at(`src/${m[1].slice(2)}`), at(m[1].slice(2))] : m[1].startsWith("/") ? [at(m[1].slice(1))] : /^src\//.test(m[1]) ? [at(m[1])] : [];
        for (const base of bases) {
          const hit = [base, ...["tsx", "ts", "jsx", "js", "mjs", "vue", "svelte"].flatMap((x) => [`${base}.${x}`, `${base}/index.${x}`]), base.replace(/\.js$/, ".ts"), base.replace(/\.jsx?$/, ".tsx")].find((p) => isJs.test(p) && files.has(p));
          if (hit) { queue.push(hit); break; }
        }
      }
    }
    return seen;
  };

  // A folder of SQL written for MySQL or SQLite: one file with their syntax marks the whole folder.
  const notPgDirs = new Map();
  let sqlByDir = null;
  const notPostgres = (dir) => {
    if (!sqlByDir) {
      sqlByDir = new Map();
      for (const k of keys) if (k.endsWith(".sql")) sqlByDir.set(path.posix.dirname(k), [...(sqlByDir.get(path.posix.dirname(k)) ?? []), k]);
    }
    if (!notPgDirs.has(dir)) {
      let hit = false;
      for (const k of sqlByDir.get(dir) ?? []) {
        const v = get(k);
        if (v == null) continue;
        if (sizeOf(v) < 4 * 1024 * 1024 && NOT_PG.test(textOf(v))) { hit = true; break; }
      }
      notPgDirs.set(dir, hit);
    }
    return notPgDirs.get(dir);
  };
  // Whether a function's own code (every .ts, .js and .mjs file in its folder, outside node_modules) matches.
  const signsItself = (dir, re = SIGNATURE) => {
    for (const k of keys) {
      if (!k.startsWith(`${dir}/`) || !FUNCTION_FILE.test(k)) continue;
      if (k.slice(dir.length + 1).split("/").slice(0, -1).includes("node_modules")) continue;
      const v = get(k);
      if (v != null && re.test(jsNoComments(textOf(v)))) return true;
    }
    return false;
  };

  // Which browser code uses which table, and how: table -> [{ at, does }]. Only used to word advice.
  const pageUse = new Map();
  const TABLE_CALL = /\.from\(\s*["'`](\w{1,63})["'`]\s*(?:as\s+any\s*)?\)\s*\.(select|insert|upsert|update|delete)\b/g;
  const pagesUsing = (table, action) =>
    [...new Set((pageUse.get(table) ?? []).filter(({ does }) => action === "all" || does === action || (does === "upsert" && action !== "select" && action !== "delete")).map((u) => u.at))];
  const readBy = (view) => {
    const at = pagesUsing(ident(view), "select");
    return at.length ? ` (at least ${firstFew(at)})` : "";
  };
  const firstFew = (list) => list.slice(0, 3).join(", ") + (list.length > 3 ? ` and ${list.length - 3} more` : "");

  for (const name of list) {
    if (over()) break;
    if (/\.(test|spec)\.[a-z]+$/i.test(name)) continue;
    if (TEST_FILE.test(name)) continue;
    // Examples, fixtures and tests aren't the app people use: security tools plant leaks there on purpose.
    // Only a key with a real key's shape still counts there, since a real one works wherever it is written.
    const sample = SAMPLE_PATH.test(name);
    if (LOCKFILE.test(name)) continue;
    const raw = get(name);
    if (raw == null || (sizeOf(raw) > BIG && !(name.endsWith(".sql") && sizeOf(raw) < 16 * BIG))) {
      if (MATTERS.test(name)) unread.push(name);
      continue;
    }
    bytes += sizeOf(raw);
    const text = textOf(raw);
    if (text.includes("\0")) continue;
    if (!usesSupabase && /@supabase\/(supabase-js|ssr|auth-helpers)/.test(text)) usesSupabase = true;
    if (!project.gemini && /generativelanguage\.googleapis\.com|GoogleGenerativeAI|@google\/genai/.test(text)) project.gemini = true;
    const isEnv = /(^|\/)(\.env[^/]*|\.dev\.vars)$/.test(name);
    const lineAt = linesOf(text); // text and code below keep the same newlines

    // Names only: a secret behind a public prefix is copied into the code every visitor downloads.
    if (!sample) {
      // In a .env file, only a name the file sets (NAME=…, at the start of a line) counts.
      const defined = isEnv ? new Set(Array.from(text.matchAll(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/gm), (d) => d[1])) : null;
      for (const re of [SECRET_NAME, PAID_KEY_NAME]) {
        for (const m of text.matchAll(re)) {
          if (stopped) break;
          if (isEnv && !defined.has(m[1])) continue;
          if (!isEnv && inComment(text, m.index)) continue;
          if (ids.has(`scan:public-secret:${m[1]}`)) continue;
          add({ id: `scan:public-secret:${m[1]}`, severity: "critical", where: `${name}:${lineAt(m.index)}`, title: `The secret ${m[1]} is named so it ships to the browser`, why: "Anything whose name starts with a public prefix (VITE_, NEXT_PUBLIC_ and the like) is copied into the JavaScript every visitor downloads. A secret there is public.", fix: "Rename it without the public prefix and use it only in backend code.", first: "Treat this key as leaked if the app has ever been deployed with it: make a new one for your backend, then revoke this one straight away. What uses it stops until the change below is published.", prompt: `My project has a secret named ${m[1]}. The public prefix means it is built into the frontend, where anyone can read it. Rename it without the prefix, move every use of it into backend code (an edge function or server route) that checks the user is signed in (or, if visitors need it without signing in, limits how often it can be called), and confirm it no longer appears anywhere in the frontend build. List the files you changed.` });
        }
      }
    }
    if (isEnv) continue;
    if (sample && (/\.(rules|sql)$/.test(name) || /(^|\/)(database\.rules\.json|supabase\/config\.toml)$/.test(name))) continue;

    // Firebase rules, wherever firebase.json says they are.
    if (/\.rules$/.test(name) || (/(^|\/)database\.rules\.json$/.test(name))) {
      scanFirebase(name, text, add);
      continue;
    }

    if (name.endsWith(".sql")) {
      // Row Level Security is a Postgres idea. A MySQL or SQLite schema, or SQL in an examples or fixtures
      // folder, isn't the app's Supabase database. Anything under supabase/ always counts.
      if (!/(^|\/)supabase\//.test(name) && notPostgres(path.posix.dirname(name))) continue;
      scanSql(name, text);
      continue;
    }

    if (/(^|\/)supabase\/config\.toml$/.test(name)) {
      scanSupabaseConfig(name, text);
      continue;
    }

    const code = /\.(js|jsx|ts|tsx|mjs|cjs|vue|svelte|astro)$/.test(name) ? jsNoComments(text) : text;
    const client = clientSide(name, text, project);

    if (sample && /\.(example|sample)\./.test(name)) continue;
    // Keys written into the code itself, recognised by their shape.
    if (!/\.(example|sample)\./.test(name)) {
      for (const [kind, re] of KEY_SHAPES) {
        for (const m of code.matchAll(re)) {
          if (PLACEHOLDER.test(m[0].slice(6)) || /^(.)\1+$/.test(m[0].slice(-12))) continue;
          const line = lineAt(m.index);
          add({ id: `scan:key-in-code:${name}:${shortHash(kind)}`, severity: client ? "critical" : "high", where: `${name}:${line}`, title: `${kind[0].toUpperCase()}${kind.slice(1)} is written into ${client ? "code that ships to the browser" : "the code"}`, why: client ? "Anyone who opens the app can read it from the JavaScript they download." : "Everyone with access to the code, now or later, has this key. If the repository is ever public, so does the world.", fix: "Move it into a server-side secret and read it from there.", first: "Revoke this key and make a new one: it has been copied wherever this code has been.", prompt: `${name} line ${line} contains ${kind} written directly in the code. Don't show me the value. Move it into a server-side secret (an environment variable that never reaches the browser, or your platform's secret store), read it only in backend code, and remove it from this file. Use a new key, not this one: before you start, remind me to make it and to revoke this one.` });
          break;
        }
      }
      if (sample) continue;
      // A Supabase key whose role is service_role: it skips every Row Level Security rule.
      for (const m of supabaseSecrets(code)) {
        const line = lineAt(m.index);
        add({ id: `scan:service-role-literal:${name}`, severity: client ? "critical" : "high", where: `${name}:${line}`, title: `The Supabase ${m.what} is written into ${client ? "code that ships to the browser" : "the code"}`, why: `The ${m.what} skips every Row Level Security rule: whoever has it can read, change and delete every row in the database.`, fix: "Use the publishable key in the app, and keep the secret key only in server-side secrets.", first: SERVICE_ROLE_STEPS, prompt: `${name} line ${line} contains my Supabase ${m.what} written into the code. Don't show me the value. Replace it with the publishable key (sb_publishable_…) if this code runs in the browser, or read it from a server-side secret if it runs on a server. ${m.what === "secret key" ? "Also find every place that still uses this key, because I am about to delete it." : "Also find every place that still reads the old service_role or anon key, because I am about to switch both off."}` });
      }
      // Google keys (AIza…) became Gemini keys on projects with the Generative Language API on.
      for (const m of code.matchAll(/\bAIza[0-9A-Za-z_-]{35}\b/g)) keyFiles.push({ name, line: lineAt(m.index), client });
    }
    if (client && !sample)
      for (const m of code.matchAll(TABLE_CALL)) {
        if (/storage\s*$/.test(code.slice(Math.max(0, m.index - 12), m.index))) continue; // a file bucket, not a table
        const uses = pageUse.get(ident(m[1])) ?? [];
        if (uses.length < 50) uses.push({ at: `${name}:${lineAt(m.index)}`, does: m[2] });
        pageUse.set(ident(m[1]), uses);
      }
    if (!sample && buildConfigs.length < 20 && BUILD_CONFIG.test(name)) buildConfigs.push({ config: name, code });
    // A function that hands a secret to whoever calls it. One that asks its caller for a secret first is left alone.
    if (!sample && /\.(js|jsx|ts|tsx|mjs|cjs)$/.test(name)) {
      const sent = returnedSecret(code);
      if (sent && !COMPARES_SECRET.test(code) && !SIGNATURE.test(code)) {
        const line = lineAt(sent.index), signedIn = CHECKS_USER.test(code), db = /SERVICE_ROLE|SUPABASE_SECRET/.test(sent.name);
        const front = !signedIn && !/(^|\/)supabase\//.test(name) && [...files.keys()].some((f) => /(^|\/)(middleware|proxy)\.[jt]s$/.test(f));
        const who = signedIn ? "Everyone who can sign in" : front ? "Unless your middleware asks for a sign-in first, anyone who finds its address" : "Anyone who finds its address";
        const severity = !sent.sure ? "medium" : signedIn ? (/\badmin\b|is_?admin/i.test(code) ? "medium" : "high") : front ? "high" : "critical";
        add({ id: `scan:key-returned:${name}`, severity, where: `${name}:${line}`, title: `A server function sends ${sent.sure ? "the secret " : ""}${sent.name} to its caller`, why: `The key is kept on the server, but this function answers with it. ${who} can call the function and take the key${db ? ", which skips every Row Level Security rule" : ""}. It never shows up in the app's own code, so it looks safe.${sent.sure ? "" : " Some services make keys that are meant for the page. If this is one, it's fine."}`, fix: "Do the work that needs the key inside the function and send back only the result.", first: db ? `If this has been deployed, treat the key as public. Change the function first, or it hands out the new key too. ${SERVICE_ROLE_STEPS}` : "If this has been deployed, treat the key as public. Once the function no longer sends it, make a new key, put it on the server, then revoke the old one the same day. In the other order, the function hands out the new key too.", prompt: `${name} line ${line} sends ${sent.sure ? "the secret " : ""}${sent.name} back to whoever calls it. Don't show me the value.${sent.sure ? "" : " Check first whether the provider makes this key for use in web pages; if it does, tell me and change nothing."} First find every place in my app that calls this function and what it does with the key. Then move that work into a server function: it checks that the caller is signed in and allowed, uses the key itself, limits how often one person can call it, and sends back only the result. Change the app to use it, and remove the answer that contains the key. If the browser has to talk to the provider directly (live voice, for example), use the provider's short-lived tokens instead, made for one signed-in person. If only my own servers need this function, tell me before changing anything. Once that is live, remind me to replace the key: new key on the server first, then revoke the old one.` });
      }
    }
    // The service_role key used in browser code, by name.
    const SR_USE = /\benv(?:\.|\[\s*["'])[A-Z0-9_]*(?:SERVICE_ROLE|SUPABASE_SECRET|SB_SECRET)[A-Z0-9_]*|\b[A-Z0-9_]*(?:SERVICE_ROLE|SUPABASE_SECRET|SB_SECRET)_KEYS?\b(?!["'`]\s*[,\]])/;
    if (client && SR_USE.test(code) && /\bcreateClient\s*\(/.test(code)) {
      const what = /SERVICE_ROLE/.test(SR_USE.exec(code)[0]) ? "service_role key" : "secret key";
      add({ id: `scan:service-role-client:${name}`, severity: "critical", where: `${name}:${lineAt(code.search(SR_USE))}`, title: `Browser code uses the Supabase ${what}`, why: `This file runs in the visitor's browser and builds a Supabase client with the ${what}, which skips every Row Level Security rule. Anyone can take it from the page.`, fix: "Use the publishable key here and move anything that needs the other key into an edge function.", first: `If this has been deployed, the key is public. ${SERVICE_ROLE_STEPS}`, prompt: `${name} runs in the browser and uses my Supabase ${what}. Change it to use the publishable key (sb_publishable_…), move anything that really needs that key into a Supabase edge function or server route that checks the signed-in user, and confirm the ${what} appears nowhere in the frontend build.` });
    }
    // An AI SDK told to run in the browser ships its key to every visitor.
    // Bring-your-own-key apps (the visitor types their own key) are fine: flag only a key from the build env or written in.
    if (/[{,]\s*dangerouslyAllowBrowser\s*:\s*true/.test(code) && (/\b(import\.meta\.env|process\.env|Deno\.env)\b/.test(code) || /\bapiKey\s*:\s*["'`]((sk-|sk_|gsk_|xai-|pplx-|AIza)[A-Za-z0-9_-]{16,}|[A-Za-z0-9]{32,})["'`]/.test(code)))
      add({ id: `scan:ai-in-browser:${name}`, severity: "high", where: `${name}:${lineAt(code.search(/dangerouslyAllowBrowser/))}`, title: "An AI SDK is set to run in the browser", why: "dangerouslyAllowBrowser: true means the AI provider's key is in the page. Anyone can copy it and run up your bill, as happened to thousands of sites with exposed ChatGPT keys.", fix: "Call the AI provider from a server route or edge function and keep the key there.", first: "Revoke the key this code uses and make a new one.", prompt: `${name} calls an AI provider from the browser with dangerouslyAllowBrowser: true, so the API key ships to every visitor. Move the call into a server route or edge function that checks the user is signed in and limits how often they can call it (for a public chat, limit each address and the whole app instead), keep the key in a server-side secret, and remove dangerouslyAllowBrowser. Show me the change.` });

    // A login or session secret written into the code: anyone with the code can sign in as anyone.
    if (!/\.(md|html)$/.test(name)) {
      const yaml = /\.ya?ml$/.test(name);
      const re = yaml
        ? /\b(JWT_SECRET|JWT_KEY|SECRET_KEY|SESSION_SECRET|NEXTAUTH_SECRET|AUTH_SECRET|TOKEN_SECRET|COOKIE_SECRET|APP_SECRET|SECRET_KEY_BASE)\s*[:=]\s*["']?([^"'\s#${}][^"'\s#]{0,200})/g
        : /\b(JWT_SECRET|JWT_KEY|SECRET_KEY|SESSION_SECRET|NEXTAUTH_SECRET|AUTH_SECRET|TOKEN_SECRET|COOKIE_SECRET|APP_SECRET|jwtSecret|jwt_secret|sessionSecret|secretKey|secret_key)\b["']?\s*(?:[:=]|\|\||\?\?|,)\s*["'`]([^"'`\s$]{1,200})["'`]|\b(?:JWT_SECRET|SESSION_SECRET|SECRET_KEY|NEXTAUTH_SECRET|AUTH_SECRET)\b["']?\s*\)?\s*(?:\|\||\?\?|or)\s*["'`]([^"'`\s$]{1,200})["'`]|(?:environ\.get|getenv)\(\s*["'](?:JWT_SECRET|SECRET_KEY|SESSION_SECRET)["']\s*,\s*["']([^"'\s]{1,200})["']/g;
      // The same secret passed straight to the code that uses it, with no variable name to go on:
      // jwt.sign(user, "supersecretkey"), session({ secret: "keyboard cat" }), cookieParser("..."),
      // Flask's app.config["SECRET_KEY"] = "...". The literal must end the argument, so a quoted key inside the payload doesn't count.
      const direct = yaml ? [] : [
        /\b(?:jwt|jsonwebtoken|JWT)\s*\.\s*(?:sign|verify)\s*\([^;]{0,300}?,\s*()["'`]([^"'`\s$]{1,200})["'`]\s*[,)]/g,
        /\b(?:session|cookieSession|expressSession)\s*\(\s*\{[^}]{0,300}?\b(?:secret|keys)\s*:\s*\[?\s*()["'`]([^"'`$\n]{1,200})["'`]/g,
        /\bcookieParser\s*\(\s*()["'`]([^"'`\s$]{1,200})["'`]/g,
        /\bconfig\s*\[\s*["'](?:SECRET_KEY|JWT_SECRET_KEY)["']\s*\]\s*=\s*()["']([^"'\s]{1,200})["']/g,
      ];
      for (const m of [...code.matchAll(re), ...direct.flatMap((d) => [...code.matchAll(d)])]) {
        const v = m[2] ?? m[3] ?? m[4] ?? "";
        if (!v || /^(process|import|os\.|env|config|settings|\$|\{|true|false|null|none|undefined)/i.test(v) || PLACEHOLDER.test(v) && !/secret|changeme/i.test(v)) continue;
        if (/\.(example|sample)\b/.test(name)) continue;
        // A list of names, like ['publishableKey', 'secretKey', 'webhookSecret'], or a name held as a value
        // ({ "env": "APP_SECRET", "bytes": 32 }) is not a secret.
        if (/["'`]$/.test(code.slice(0, m.index)) && /[[,:]\s*["'`]$/.test(code.slice(Math.max(0, m.index - 40), m.index))) continue;
        const line = lineAt(m.index);
        // process.env.JWT_SECRET || "dev-secret", os.getenv("SECRET_KEY", "dev"): the literal is used only when
        // the variable is missing. Still a blocker (that is how the Invicti admin takeover worked), named for what it is.
        const fallback = /\|\||\?\?|\bor\b/.test(m[0]) || /^(?:environ\.get|getenv)\(/.test(m[0]) || (/,/.test(m[0]) && /(getenv|environ\.get|env\.get|Deno\.env\.get|config\.get)\s*\(\s*["'`]?$/.test(code.slice(Math.max(0, m.index - 80), m.index)));
        if (fallback) {
          add({ id: `scan:auth-secret-fallback:${name}`, severity: "high", where: `${name}:${line}`, title: "If the login secret isn't set, the app signs logins with one written in the code", why: "The app reads its signing secret from an environment variable but falls back to a fixed value when it's missing. One forgotten variable on a new server and anyone who has read this code can make a valid login for any user. Invicti found the same few fallback values (like \"supersecretkey\") in over a thousand AI-generated apps.", fix: "Set the variable everywhere the app runs, then remove the fallback and make the app refuse to start without it.", first: "Set the variable in production, previews and on your own computer before you publish the change below, or the app won't start. If production ever ran without it, use a new value: that signs everyone out once.", prompt: `${name} line ${line} falls back to a fixed login secret when the environment variable is missing. Don't show me the value. Remove the fallback, make the app refuse to start if the variable isn't set, and tell me how to generate a long random one.` });
          break;
        }
        add({ id: `scan:hardcoded-auth-secret:${name}`, severity: "high", where: `${name}:${line}`, title: "A login secret is written into the code", why: "The secret that signs login tokens or sessions is a fixed value in this file. Anyone who reads it can make a valid login for any user. Invicti found the same few values (like \"supersecretkey\") in over a thousand AI-generated apps.", fix: "Generate a long random secret, keep it in an environment variable, and fail to start if it's missing.", first: "Make a new secret and set it as an environment variable in production, previews and on your own computer. Then publish the change below: until the code reads the variable, setting it changes nothing. Every login signed with the old one works until then, and everyone is signed out once.", prompt: `${name} line ${line} sets the secret that signs logins or sessions to a fixed value (or falls back to one when the environment variable is missing). Don't show me the value. Make the app read it only from an environment variable, refuse to start if it isn't set, and tell me how to generate a long random one. Then remind me that changing it signs everyone out.` });
        break;
      }
    }

    // Payment webhooks that act on a message without checking who sent it.
    if (/\.(js|ts|mjs|tsx|py)$/.test(name)) {
      const stripe = !client && /from\s+["'](?:npm:|https?:\/\/[^"'\s]*\/)?stripe(?:@[^"'?\/\s]*)?(?:\?[^"'\s]*)?["']|require\(\s*["']stripe["']\)|^\s*import\s+stripe\b/m.test(code);
      const events = /checkout\.session\.completed|invoice\.(?:paid|payment_succeeded)|customer\.subscription\.|payment_intent\.succeeded|event\.type\s*===?|event\[["']type["']\]/.test(code);
      const named = /webhook/i.test(name);
      // A route that takes a Stripe event as JSON, whatever the file is called (but not one that creates a checkout).
      const takesEvent = /\b(?:const|let|var)\s+(?:event|evt)\s*=\s*(?:await\s+)?(?:req|request)\.json\(\)|\.data\.object\b/.test(code);
      if (stripe && (named || events || takesEvent) && !/constructEvent|construct_event|stripe-signature|Stripe-Signature/i.test(code)) {
        const trusts = /\b(req|request)\.json\(\)|JSON\.parse\(|\breq\.body\b|request\.get_json|await\s+request\.body/.test(code);
        add({ id: `scan:webhook:${name}`, severity: trusts ? "high" : "medium", where: name, title: "Greenlit couldn't see a signature check in this payment webhook", why: "This file handles Stripe messages but never checks the Stripe-Signature header (constructEvent). If the check isn't done in another file it calls, anyone can send a fake \"payment succeeded\" message and get what was paid for.", fix: "Verify the signature with stripe.webhooks.constructEvent and the signing secret.", first: null, prompt: `My Stripe webhook handler in ${name} doesn't verify the Stripe-Signature header. Change it to read the raw request body and call stripe.webhooks.constructEvent (constructEventAsync on edge runtimes) with the signing secret from a server secret, reject anything that fails with a 400, and only then act on the event. Before this goes live, tell me where to copy the signing secret for my live webhook (it starts with whsec_) and how to check it is set: without it every real payment message is refused. Show me the change.` });
      }
    }

    // Coding agents with a database connection that can write.
    if (/(^|\/)(\.mcp\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json|\.windsurf\/mcp_config\.json|\.gemini\/settings\.json|claude_desktop_config\.json|\.roo\/mcp\.json|\.kiro\/settings\/mcp\.json)$/.test(name) && (/postgres(?:ql)?:\/\//i.test(text) || (/supabase/i.test(text) && !/read[-_]only/i.test(text))))
      add({ id: `scan:agent-db:${name}`, severity: "medium", where: name, title: "Your coding agent can change your database", why: "This agent configuration gives the AI a database connection that isn't read-only. An agent has deleted a production database this way, and a support ticket with hidden instructions made an agent leak private tables through the Supabase MCP server.", fix: "Use the read-only mode, scope it to one development project, and keep user-written text away from the agent.", first: null, prompt: `My agent configuration in ${name} gives you a database connection that can write. Tell me how to change it to read-only and scoped to a development project (for the Supabase MCP server: the read-only and project-ref options), and whether the live database is reachable with it today. Change nothing until I confirm.` });
  }

  // ---------- SQL: every statement, in the order the migrations run
  function scanSql(name, text) {
    const code = noComments(text); // strings blanked: for structure
    const orig = sqlBlank(text, false); // comments blanked, strings kept: for names and conditions
    // A webhook or a scheduled job written in SQL often carries the key that opens the whole database.
    for (const m of supabaseSecrets(orig)) {
      const line = linesOf(text)(m.index);
      add({ id: `scan:service-role-literal:${name}`, severity: "high", where: `${name}:${line}`, title: `The Supabase ${m.what} is written into a database file`, why: "This key skips every Row Level Security rule. Everyone with access to the code, now or later, has it.", fix: "Keep the key in Supabase Vault and read it from there when the job runs.", first: SERVICE_ROLE_STEPS, prompt: `${name} line ${line} has my Supabase ${m.what} written into the SQL. Don't show me the value. Don't edit this file if it has already run. Write a new migration that recreates the job, trigger or function so it reads the key from Supabase Vault when it runs (select decrypted_secret from vault.decrypted_secrets where name = '…'), and tell me the statement to run myself, outside the migrations, to put a new key in Vault. A new-style key (sb_secret_…) goes on the apikey header, not Authorization, and the edge function it calls must check it itself.` });
      break;
    }
    if (grantsSeen.length < 2000) grantsSeen.push(...visitorGrants(orig).slice(0, 2000));
    const lineAt = linesOf(code);
    const at = (i) => `${name}:${lineAt(i)}`;
    const pkey = (schema, table, pol) => `${schemaOf(schema)}.${ident(table)}|${ident(pol)}`;
    let count = 0;
    const list = [];
    for (const st of statements(code)) {
      if (!/^\s*do\b/i.test(st.text)) list.push(st);
      else {
        hasDo = true;
        if (doPass) for (const inner of doStatements(st)) list.push(inner);
        list.push({ ...st, block: true }); // the block itself last, for what EXECUTE switches on
      }
    }
    // A policy kept beside one of the same name, when only one of the two can be the real one.
    // Numbered from 1 with no gaps (they are only ever removed all together), so finding them costs nothing.
    const alternatives = (key) => {
      const out = [];
      while (doPass && out.length < MAX_ALTERNATIVES && policies.has(`${key}\u0001${out.length + 1}`)) out.push(`${key}\u0001${out.length + 1}`);
      return out;
    };
    const another = (key) => `${key}\u0001${Math.min(alternatives(key).length + 1, MAX_ALTERNATIVES)}`;
    for (const st of list) {
      if (++count % 256 === 0 && over()) return;
      const s = st.text;
      const o = orig.slice(st.index, st.index + s.length);
      const lead = s.length - s.trimStart().length;
      const i = st.index + lead;
      const cond = st.cond === true;
      let m;
      if (!st.block && (m = s.match(SQL.createTable))) {
        if (schemaOf(m[1]) !== "public" || /\btemp/i.test(m[0])) continue;
        const table = ident(m[2]);
        if (!created.has(table) || created.get(table).dropped) {
          protectedTables.delete(table);
          privs.delete(table);
          created.set(table, { where: at(i), people: PERSONAL_COLUMN.test(s), columns: tableColumns(s, m[0].length) });
        }
        continue;
      }
      if ((m = s.match(SQL.alterRls))) {
        if (schemaOf(m[1]) !== "public") continue;
        const table = ident(m[2]);
        if (m[3].toLowerCase() !== "enable") protectedTables.delete(table), conditionalRls.delete(table);
        else if (!cond) protectedTables.add(table);
        else if (!protectedTables.has(table)) conditionalRls.add(table); // a question, not a clean bill
        continue;
      }
      if ((m = s.match(SQL.rename))) {
        const [from, to] = [ident(m[2]), ident(m[3])];
        if (cond && created.has(to)) continue; // it may not run, and the table already there keeps its own state
        if (created.has(from)) created.set(to, created.get(from)), created.delete(from);
        if (protectedTables.delete(from)) protectedTables.add(to);
        if (conditionalRls.delete(from)) conditionalRls.add(to);
        if (privs.has(from)) privs.set(to, privs.get(from)), privs.delete(from);
        // Policies stay on the table under its new name.
        const schema = schemaOf(m[1]);
        for (const [k, pol] of [...policies]) {
          if (pol.schema !== schema || pol.table !== from) continue;
          policies.delete(k);
          policies.set(`${schema}.${to}|${k.slice(k.indexOf("|") + 1)}`, { ...pol, table: to });
        }
        continue;
      }
      // Columns added, dropped or renamed later: what a read policy hands out is the table's columns at the end.
      if ((m = s.match(SQL.alterTable))) {
        const info = schemaOf(m[1]) === "public" ? created.get(ident(m[2])) : null;
        if (info) {
          for (const act of splitTop(s.slice(m[0].length))) {
            let a;
            if ((a = act.match(/^add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?("(?:[^"]|"")+"|\w+)\s+("(?:[^"]|"")+"|\w+)/i)) && (/^add\s+column\b/i.test(act) || !COLUMN_SKIP.test(a[1]))) {
              const name = ident(a[1]);
              info.columns = [...info.columns.filter((c) => c.name !== name), { name, type: a[2].replace(/"/g, "").toLowerCase() }];
            } else if (!cond && (a = act.match(/^drop\s+(?:column\s+)?(?:if\s+exists\s+)?("(?:[^"]|"")+"|\w+)/i)) && (/^drop\s+column\b/i.test(act) || !/^constraint$/i.test(a[1]))) {
              const name = ident(a[1]);
              info.columns = info.columns.filter((c) => c.name !== name);
            } else if ((a = act.match(/^rename\s+(?:column\s+)?("(?:[^"]|"")+"|\w+)\s+to\s+("(?:[^"]|"")+"|\w+)/i)) && !/^constraint$/i.test(a[1])) {
              const [from, to] = [ident(a[1]), ident(a[2])];
              info.columns = cond
                ? [...info.columns, ...(info.columns.length >= 1600 || info.columns.some((c) => c.name === to) ? [] : info.columns.filter((c) => c.name === from).map((c) => ({ ...c, name: to })))]
                : info.columns.map((c) => (c.name === from ? { ...c, name: to } : c));
            }
          }
        }
        continue;
      }
      if (/^\s*drop\s+table\b/i.test(s)) {
        for (const t of s.replace(/^\s*drop\s+table\s+(?:if\s+exists\s+)?/i, "").replace(/\b(cascade|restrict)\b/gi, "").split(",")) {
          const mm = t.trim().match(SQL.identAtStart);
          if (!mm) continue;
          const table = ident(mm[2]);
          const schema = schemaOf(mm[1]);
          if (cond) continue;
          if (schema === "public") {
            conditionalRls.delete(table);
            created.delete(table);
            protectedTables.delete(table);
            privs.delete(table);
          }
          for (const k of [...policies.keys()]) if (k.startsWith(`${schema}.${table}|`)) policies.delete(k);
        }
        if (/(^|\/)migrations\//.test(name))
          add({ id: `scan:destructive:${name}`, severity: "low", where: at(i), title: "A migration deletes data", why: `It contains "${s.trim().slice(0, 60)}". Run against the live database, that data is gone unless you have a backup.`, fix: "Make sure a backup exists before this runs on the live database.", first: null, prompt: `My migration ${name} contains a statement that deletes data (drop table). Tell me exactly what would be lost if it runs on the live database, whether that is intended, and how to back up that data first. Change nothing.` });
        continue;
      }
      if (/^\s*truncate\b/i.test(s) && /(^|\/)migrations\//.test(name)) {
        add({ id: `scan:destructive:${name}`, severity: "low", where: at(i), title: "A migration deletes data", why: `It contains "${s.trim().slice(0, 60)}". Run against the live database, that data is gone unless you have a backup.`, fix: "Make sure a backup exists before this runs on the live database.", first: null, prompt: `My migration ${name} contains a statement that deletes data (truncate). Tell me exactly what would be lost if it runs on the live database, whether that is intended, and how to back up that data first. Change nothing.` });
        continue;
      }
      // Row Level Security switched on at run time.
      // Only an anonymous DO block runs here; a function that does the same may never be called.
      if (st.block) functions.readBlock(o, at(i));
      if (st.block) {
        if (!/\bexecute\b/i.test(o) || !/enable\s+row\s+level\s+security/i.test(o)) continue;
        const arr = o.match(/foreach\s+\w+\s+in\s+array\s+(?:array\s*)?\[([^\]]*)\]/i);
        if (arr) {
          // Names in a list: format('%I') keeps their case, a plain || folds it, so both count.
          for (const n of arr[1].matchAll(/'((?:[^']|'')+)'/g)) {
            const t = n[1].replace(/''/g, "'").replace(/^"?public"?\./i, "").replace(/^"(.*)"$/, "$1");
            protectedTables.add(t).add(t.toLowerCase());
          }
        } else if (/pg_tables|information_schema\.tables|pg_class|pg_catalog/i.test(o)) for (const t of created.keys()) protectedTables.add(t); // a loop over every table
        else {
          // A fixed statement in quotes names its table; one built from pieces (%I, ||, a variable) can't be read.
          for (const l of o.matchAll(SQL.literalRls)) if (schemaOf(l[1]) === "public") protectedTables.add(ident(l[2]));
          if (/%I|%s|\|\||execute\s+(?!')\w/i.test(o)) for (const t of created.keys()) if (!protectedTables.has(t)) dynamic.add(t);
        }
        continue;
      }
      // Policies.
      if ((m = s.match(SQL.createPolicy))) {
        const rest = o.slice(m[0].length);
        // A restrictive policy narrows access and opens nothing; it is kept only to narrow what a permissive one opens.
        const restrictive = /\bas\s+restrictive\b/i.test(rest);
        const roles = (rest.match(/\bto\s+([\w\s,"]+?)(?=\s+(?:using|with)\b|\s*$)/i) || [, "public"])[1].toLowerCase();
        const action = (rest.match(/\bfor\s+(select|insert|update|delete|all)\b/i) || [, "all"])[1].toLowerCase();
        let key = pkey(m[2], m[3], m[1]);
        if (cond && restrictive) continue;
        if (cond && policies.has(key)) key = another(key);
        else if (!cond) for (const k of alternatives(key)) policies.delete(k);
        policies.set(key, { schema: schemaOf(m[2]), table: ident(m[3]), roles, action, using: clause(rest, "using"), check: clause(rest, "with\\s+check"), where: at(i), restrictive });
        continue;
      }
      if ((m = s.match(SQL.alterPolicy))) {
        const key = pkey(m[2], m[3], m[1]);
        const p = policies.get(key);
        const rest = o.slice(m[0].length);
        const ren = rest.match(SQL.renameTo);
        if (ren) {
          const to = pkey(m[2], m[3], ren[1]);
          // A rename that may not run leaves the policy under both names.
          if (p && !(cond && policies.has(to))) {
            policies.set(to, p);
            if (!cond) policies.delete(key);
          }
          continue;
        }
        if (!p) continue;
        const roles = rest.match(/\bto\s+([\w\s,"]+?)(?=\s+(?:using|with)\b|\s*$)/i);
        const altered = (q) => ({ ...q, roles: roles ? roles[1].toLowerCase() : q.roles, using: clause(rest, "using") ?? q.using, check: clause(rest, "with\\s+check") ?? q.check, where: at(i) });
        if (cond) policies.set(another(key), altered(p));
        else for (const k of [key, ...alternatives(key)]) policies.set(k, altered(policies.get(k)));
        continue;
      }
      if ((m = s.match(SQL.dropPolicy))) {
        const key = pkey(m[2], m[3], m[1]);
        // Dropping a restrictive policy opens access, so that counts even when it may not run.
        if (!cond || policies.get(key)?.restrictive) for (const k of [key, ...alternatives(key)]) policies.delete(k);
        continue;
      }
      // Storage buckets made public.
      if (/^\s*insert\s+into\s+storage\.buckets\b/i.test(s)) {
        const cols = (o.match(/storage\.buckets\s*\(([^)]*)\)/i) || [, ""])[1].split(",").map((c) => c.trim().replace(/"/g, "").toLowerCase());
        const idIdx = cols.indexOf("id") >= 0 ? cols.indexOf("id") : cols.indexOf("name");
        const pubIdx = cols.indexOf("public");
        const valuesAt = o.search(/\bvalues\b/i);
        if (valuesAt >= 0 && pubIdx >= 0) {
          for (const tup of o.slice(valuesAt).matchAll(/\(([^()]*)\)/g)) {
            const vals = tup[1].split(",").map((v) => v.trim());
            const id = (vals[idIdx] || "").replace(/^'|'$/g, "");
            if (/^(true|'t'|'true')$/i.test(vals[pubIdx] || "")) buckets.set(id, { public: true, where: at(i) });
            else if (!cond || !buckets.get(id)?.public) buckets.set(id, { public: false, where: at(i) });
          }
        }
        continue;
      }
      if ((m = o.match(/^\s*update\s+storage\.buckets\s+set\s+public\s*=\s*(true|false)\b[\s\S]*?\bwhere\s+(?:id|name)\s*=\s*'([^']+)'/i))) {
        const isPublic = m[1].toLowerCase() === "true";
        if (isPublic || !cond || !buckets.get(m[2])?.public) buckets.set(m[2], { public: isPublic, where: at(i) });
        continue;
      }
      // Views and functions that run with their owner's rights.
      if ((m = s.match(SQL.createView))) {
        if (schemaOf(m[1]) !== "public") continue;
        const was = views.get(ident(m[2]));
        if (cond && was && !was.invoker && INVOKER.test(s)) continue;
        views.set(ident(m[2]), { where: at(i), invoker: INVOKER.test(s), auth: /\bauth\s*\.\s*users\b/i.test(s), materialized: /materialized/i.test(m[0]), revoked: false });
        continue;
      }
      if ((m = s.match(SQL.alterView))) {
        const v = schemaOf(m[1]) === "public" ? views.get(ident(m[2])) : null;
        if (!cond && v && INVOKER.test(m[3])) v.invoker = true;
        continue;
      }
      // Table and column privileges for anon and authenticated. PUBLIC is left out: Supabase grants to anon and
      // authenticated by name, so a revoke from PUBLIC alone doesn't stop them reading.
      if ((m = s.match(SQL.grantRevoke))) {
        const grant = m[1].toLowerCase() === "grant";
        if (cond && !grant) continue;
        const targets = m[3] != null ? (ident(m[3]) === "public" ? [...created.keys()] : []) : schemaOf(m[4]) === "public" ? [ident(m[5])] : [];
        const roles = m[6].split(",").map((r) => ident(r.trim().split(/\s+/)[0] || "")).filter((r) => r === "anon" || r === "authenticated");
        for (const item of splitTop(m[2])) {
          const pm = item.match(/^(select|all(?:\s+privileges)?)\b\s*(?:\(([\s\S]*)\))?\s*$/i);
          if (!pm) continue;
          const cols = pm[2] != null ? splitTop(pm[2]).map((c) => ident(c.trim())) : null;
          for (const t of targets)
            for (const r of roles) {
              const pr = privOf(t)[r];
              if (cols && grant) pr.granted = true;
              if (cols) for (const c of cols) grant ? pr.cols.add(c) : pr.cols.delete(c);
              else if (grant) (pr.table = true), (pr.granted = true);
              else (pr.table = false), pr.cols.clear(); // revoking the table's privilege revokes its column privileges too
            }
        }
      }
      if (!cond && (m = s.match(SQL.revokeTable))) {
        const v = schemaOf(m[1]) === "public" ? views.get(ident(m[2])) : null;
        if (v && /anon|public/i.test(m[3])) v.revoked = true;
      }
      if (functions.read(s, cond)) continue;
      if ((m = s.match(SQL.createFunction))) {
        if (schemaOf(m[1]) !== "public") continue;
        const inner = parens(s, s.indexOf("(", m[0].length));
        // Triggers can't be called through the API.
        const trigger = RETURNS_TRIGGER.test(s);
        const definer = !trigger && /\bsecurity\s+definer\b/i.test(s);
        functions.create(m[2], argTypes(inner ?? ""), /^\s*create\s+or\s+replace\b/i.test(s), { where: at(i), trigger, definer, dynamicSql: /\bexecute\s+(?:format\s*\(|'|\w+\s*\|\||\w+\s*;)/i.test(o) || /\bexecute\s+\w+/i.test(o.replace(/\bexecute\s+(procedure|function)\b/gi, "")) });
        continue;
      }
    }
  }

  // ---------- Supabase config: functions without the sign-in check, public buckets
  function scanSupabaseConfig(name, text) {
    let section = null;
    const lines = text.split("\n");
    for (let k = 0; k < lines.length; k++) {
      const line = lines[k].replace(/(^|[^"'])#.*$/, "$1");
      const h = line.match(/^\s*\[\s*([^\]]+?)\s*\]\s*$/);
      if (h) {
        section = h[1].split(".").map((p) => p.trim().replace(/^["']|["']$/g, ""));
        continue;
      }
      if (!section) continue;
      if (section[0] === "functions" && section[1] && /^\s*verify_jwt\s*=\s*false\b/.test(line)) {
        const rawFn = section[1];
        const fn = shown(rawFn);
        const where = `${name}:${k + 1}`;
        const fnDir = path.posix.join(path.posix.dirname(name), "functions", rawFn);
        if (signsItself(fnDir, CHECKS_USER) || signsItself(fnDir, SDK_USER)) continue;
        if (signsItself(fnDir))
          add({ id: `scan:verify-jwt:${fn}`, severity: "low", where, title: `The function "${fn}" skips the sign-in check and verifies a signature instead`, why: "That is the right setup for a webhook. Greenlit saw a signature check in its code but can't confirm it runs before anything else.", fix: "Make sure the signature check is the first thing the function does.", first: null, prompt: `My Supabase edge function "${fn}" has verify_jwt = false and verifies a webhook signature. Confirm the signature check runs before the function reads or changes anything, and that a request with a missing or wrong signature gets a 400. Change nothing unless it doesn't.` });
        else if (signsItself(fnDir, COMPARES_SECRET) || signsItself(fnDir, SDK_SECRET))
          add({ id: `scan:verify-jwt:${fn}`, severity: "low", where, title: `The function "${fn}" skips the sign-in check and asks for a secret instead`, why: "That is the right setup for a scheduled job or another server. Greenlit saw it refuse callers without the secret, but can't confirm the check runs first or that the secret is strong. Whoever has that secret can do everything this function does.", fix: "Make sure the check comes first and the secret is long, random and never in the app's own code.", first: null, prompt: `My Supabase edge function "${fn}" has verify_jwt = false and refuses callers who don't send a secret. Confirm the check runs before the function reads or changes anything, that it refuses everyone when the secret isn't set, and that the secret's name appears nowhere in my frontend. Don't print the secret. Change nothing unless one of those is wrong.` });
        else add({ id: `scan:verify-jwt:${fn}`, severity: "high", where, title: `The function "${fn}" skips the sign-in check`, why: "verify_jwt = false means anyone on the internet can call this function. That is right only for webhooks that check a signature themselves.", fix: "If only signed-in users call it, remove verify_jwt = false and check the user inside the function too: the setting alone also lets in the app's public key. For a webhook or a scheduled job, check a signature or a secret inside the function.", first: null, prompt: `My Supabase edge function "${fn}" has verify_jwt = false, so anyone can call it. First find everything that calls it and tell me who that is. If it is a webhook, make it verify the sender's signature before doing anything. If a scheduled job or another function calls it, make it refuse any request without a secret only they know, and set that secret and update every caller to send it before the check goes live, or the job stops without telling you. If visitors who aren't signed in must reach it (sign-up, password reset, a contact form, an unsubscribe link), don't ask for a sign-in: limit how often it can be called, check every input, and let it do only that one thing. Otherwise remove that setting and make the function check the signed-in user and what they are allowed to do. Show me what you changed.` });
      }
      if (section[0] === "storage" && section[1] === "buckets" && section[2] && /^\s*public\s*=\s*true\b/.test(line)) buckets.set(section[2], { public: true, where: `${name}:${k + 1}` });
    }
  }

  // ---------- after every file: what's still open
  // A scan that stopped early adds nothing more (add() is closed): a table whose Row Level Security is switched on in
  // a file never read must not be reported open.
  if (usesSupabase || [...created.keys()].length)
    for (const [rawTable, info] of created) {
      if (protectedTables.has(rawTable) || !usesSupabase) continue;
      const maybe = dynamic.has(rawTable) || conditionalRls.has(rawTable);
      const table = shown(rawTable);
      add({ id: `scan:no-rls:${table}`, severity: maybe ? "medium" : "high", where: info.where, title: maybe ? `Greenlit couldn't see Row Level Security switched on for "${table}"` : `The table "${table}" is created without Row Level Security`, why: `No migration turns Row Level Security on for it.${conditionalRls.has(rawTable) ? " (A migration switches it on only under a condition, so check the live database.)" : maybe ? " (A statement built at run time switches it on for some tables, and Greenlit can't tell whether this is one of them.)" : ""} If the app's public key can reach the table, every row is readable. (If you turned it on in the dashboard instead, the live database may be fine: check with npx greenlitlab <your app> --mine.)${mayBeClosed(rawTable)}`, fix: `Add: alter table public.${sqlName(table)} enable row level security; plus a policy for the owner. Drop any old policy that lets everyone in.`, first: null, prompt: `My migrations create the table "${table}" but never enable Row Level Security on it${maybe ? " in a statement I can read" : ""}. Write a new migration that enables it and adds policies so a signed-in user reaches only their own rows (auth.uid() = the owner column; add one if needed). If the table is meant to be public to read, say so and add a read-only policy. ${OLD_RULES} ${GRANT_NOTE} ${NEVER} Show me the SQL.` });
    }

  const openProfiles = new Map(); // table -> { everyone, where, contact, signedInCheck }
  // The API roles a policy's TO list reaches (public reaches both).
  const apiRoles = (roles) => {
    const list = roles.split(",").map((r) => r.trim().replace(/"/g, ""));
    const out = new Set();
    if (list.includes("public") || list.includes("anon")) out.add("anon");
    if (list.includes("public") || list.includes("authenticated")) out.add("authenticated");
    return out;
  };
  for (const [polKey, p] of policies) {
    if (p.restrictive) continue; // narrows access, opens nothing
    if (p.schema !== "public" && p.schema !== "storage") continue;
    // The service role skips every rule anyway; a policy for it alone opens nothing.
    if (/service_role/.test(p.roles) && !/anon|authenticated|public/.test(p.roles)) continue;
    const conds = [p.using, p.check].filter((c) => c != null);
    if (!conds.length) continue;
    const parts = conds.flatMap(disjuncts);
    const always = parts.some(ALWAYS);
    const anySignedIn = !always && conds.every((c) => disjuncts(c).some((d) => ALWAYS(d) || ANY_SIGNED_IN(d)));
    const meta = conds.some((c) => /user_metadata|raw_user_meta_data/i.test(c));
    const table = shown(p.schema === "public" ? p.table : `${p.schema}.${p.table}`);
    if (meta)
      add({ id: `scan:policy-user-metadata:${table}`, severity: "high", where: p.where, title: `A rule on "${table}" trusts user_metadata, which users can change themselves`, why: "user_metadata is written by the user (supabase.auth.updateUser), so a rule that checks it can be passed by anyone who edits their own metadata. Supabase's own Security Advisor flags this as an error (lint 0015).", fix: "Check app_metadata (set only by the server) or a column in your own table instead.", first: null, prompt: `A Row Level Security policy on "${table}" checks user_metadata, which every user can change for themselves. Rewrite it to use app_metadata (which only the server can set) or a roles column in my own table that users can't write, as a new migration. Check that no trigger or function copies a role from the sign-up metadata (raw_user_meta_data) into that column, and remove it if one does, or a stranger can still sign up as an admin. Before the switch, list who has each role today and let me say who should: anyone could have given it to themselves, and nobody passes the new check until their role is set in the new place. Show me the SQL and how roles get assigned.` });
    // A read rule covers every column. On a table with contact columns, a rule that lets anyone (or any account) read
    // every row hands out those columns too: one finding per table, instead of a line in the question below.
    if (p.schema === "public" && (p.action === "select" || p.action === "all") && p.using != null && /\b(anon|public|authenticated)\b/.test(p.roles) && (protectedTables.has(p.table) || conditionalRls.has(p.table))) {
      const reads = disjuncts(p.using);
      const readAll = reads.some(ALWAYS);
      const readSignedIn = !readAll && reads.some(ANY_SIGNED_IN);
      const contactCols = (created.get(p.table)?.columns ?? []).filter((c) => contactColumn(c.name, c.type)).map((c) => c.name);
      if ((readAll || readSignedIn) && contactCols.length) {
        const readers = apiRoles(p.roles);
        if (readSignedIn) readers.delete("anon"); // anon has no auth.uid()
        // A restrictive select (or all) policy with a real condition narrows who gets through: one that only asks
        // whether someone is signed in keeps out anon, any other keeps out every role it covers.
        for (const r of policies.values()) {
          if (!r.restrictive || r.schema !== p.schema || r.table !== p.table || (r.action !== "select" && r.action !== "all") || r.using == null) continue;
          const rd = disjuncts(r.using);
          if (rd.some(ALWAYS)) continue;
          for (const role of apiRoles(r.roles)) if (!rd.some(ANY_SIGNED_IN) || role === "anon") readers.delete(role);
        }
        // Privileges: a revoked table hides every column, a column grant shows only its columns.
        const readable = (role) => {
          const pr = privs.get(p.table)?.[role];
          return !pr || pr.table ? contactCols : contactCols.filter((c) => pr.cols.has(c));
        };
        const anonCols = readers.has("anon") ? readable("anon") : [];
        const authCols = readers.has("authenticated") ? readable("authenticated") : [];
        const everyone = anonCols.length > 0;
        const contact = everyone ? anonCols : authCols;
        if (contact.length) {
          const seen = openProfiles.get(p.table);
          if (!seen || (everyone && !seen.everyone)) openProfiles.set(p.table, { everyone, where: p.where, contact, signedInCheck: readSignedIn });
        }
        // Handled here, found or not: a table whose contact columns are shut off isn't "read in full" either.
        if (p.action === "select") continue;
      }
    }
    if (!always && !anySignedIn) continue;
    const toAuthed = anySignedIn || (/authenticated/.test(p.roles) && !/anon|public/.test(p.roles));
    const who = toAuthed ? "every signed-in user" : "everyone";
    if (p.schema === "storage") {
      if (p.table !== "objects") continue;
      const bucket = conds.join(" ").match(/bucket_id\s*=\s*'([^']+)'/i)?.[1];
      if (p.action === "select" || p.action === "all") {
        if (bucket && p.action === "select") continue; // a policy naming one bucket is judged with the bucket below
        add({ id: `scan:storage-open:${p.action}`, severity: toAuthed && p.action === "select" ? "medium" : "high", where: p.where, title: `${who === "everyone" ? "Anyone" : "Any signed-in user"} can ${p.action === "all" ? "read, replace and delete" : "read"} every file in storage`, why: "The policy on storage.objects lets this through with no condition on the bucket or the file's owner, so every uploaded file is reachable: profile photos, documents, ID scans. The Tea app leaked verification selfies and IDs this way.", fix: "Limit the policy to one bucket and to files under the user's own folder (auth.uid()).", first: null, prompt: `My storage.objects policy lets ${who} ${p.action === "all" ? "read, replace and delete" : "read"} every file in every bucket. Rewrite it as a new migration so each user reaches only files in their own folder (storage.foldername(name))[1] = auth.uid()::text, limited to the right bucket. Keep only truly public buckets (like avatars) readable by everyone, and tell me which you kept. First look at the paths my app uploads to: a rule for each user's own folder hides every file stored under any other path, old ones included. If the paths are different, write the rule to fit them, or plan how to move the files.` });
      } else if (!bucket && p.action !== "insert") add({ id: `scan:storage-open:${p.action}`, severity: "high", where: p.where, title: `${who === "everyone" ? "Anyone" : "Any signed-in user"} can ${p.action} any file in storage`, why: "The policy on storage.objects has no condition on the bucket or the owner.", fix: "Limit it to the user's own folder.", first: null, prompt: `My storage.objects policy for ${p.action} lets ${who} through for any file. Rewrite it as a new migration so a user can ${p.action} only files in their own folder ((storage.foldername(name))[1] = auth.uid()::text). First look at the paths my app uploads to: a rule for each user's own folder hides every file stored under any other path, old ones included. If the paths are different, write the rule to fit them, or plan how to move the files. Show me the SQL.` });
      continue;
    }
    // Reading a whole table is often meant (products, courses), so those are gathered into one question below.
    if (p.action === "select") {
      const key = `${p.schema}.${p.table}`;
      if (!publicReadSeen[who].has(key) && publicReadSeen[who].add(key)) publicRead[who].push({ table, where: p.where, people: Boolean(created.get(p.table)?.people), known: created.has(p.table) });
      continue;
    }
    // Adding rows is right for a contact form, a waitlist or a log. Changing and deleting rarely is.
    const addOnly = p.action === "insert";
    // "Service role can manage credits" with no role named: meant for the server, and open to everyone.
    // "Authenticated users can create system logs" names people too, so it isn't only the server's.
    const polName = polKey.slice(polKey.indexOf("|") + 1).replace(/_/g, " ");
    const forServer = /\b(?:service|server|backend|system)\b|\bedge[\s-]*functions?\b/i.test(polName) && !/\b(?:authenticated|anon\w*|users?|members?|customers?|visitors?|anyone|any|everyone|allow all|public|people|admins?|owners?|staff)\b(?!$)/i.test(polName);
    const pages = forServer ? pagesUsing(table, p.action) : [];
    const seen = firstFew(pages);
    const own = `so a user can only ${p.action === "all" ? "reach" : p.action} their own rows (auth.uid() = the owner column; add that column if it's missing).`;
    const ask = forServer
      ? `Its name says it is for the server, ${pages.length ? `but my own pages use this table too: ${seen}` : "but many apps' own pages use such a table too"}. Change nothing yet. First list every place that ${addOnly ? "adds rows to" : "reads or changes"} "${table}": browser code (with the anon key), server code (with the service_role key), and triggers and database functions, noting any without SECURITY DEFINER, which run as the signed-in user. If only the server does, drop this policy and put nothing in its place, because service_role skips Row Level Security. If anything else does, write a policy for exactly those people and actions, or move that step to the server, and test it before the old policy goes. ${NEVER}`
      : addOnly
        ? `Tell me first whether "${table}" is meant to take rows from ${toAuthed ? "any signed-in user" : "strangers"} (a form, a waitlist, a log). If it is, keep it but make sure the new row can't claim to belong to someone else (set the owner column from auth.uid(), never from the request) and can't be flooded. If it isn't, rewrite it ${own}`
        : `Tell me first who is meant to use this rule. If each user has rows of their own, rewrite it ${own} If only admins should, check their role in a table users can't change. If only my server does, drop the policy: the service_role key skips Row Level Security. ${NEVER}`;
    add({ id: `scan:policy-true:${table}:${p.action}`, severity: addOnly ? "medium" : "high", where: p.where, title: `A rule lets ${who} ${p.action === "all" ? "read, change and delete" : addOnly ? "add" : p.action} rows in "${table}"`, why: `${anySignedIn ? "The policy's condition only asks whether someone is signed in, so any account passes" : 'The policy\'s condition is simply "true"'}: Row Level Security is on but checks nothing about whose row it is.${forServer ? " Its name says it is for the server, but the server's service_role key skips Row Level Security and needs no rule. This one lets everyone else in, and your own pages may have come to depend on it." : ""}${addOnly ? " That is right for a contact form, a waitlist or a log, and a problem if anything in the app trusts what is in this table." : ""}`, fix: forServer ? pages.length ? `Your own pages use this table too (${seen}), so don't just drop the rule: write one for only the people who need it, or move that step to your server.` : "Search your app for this table first. If only your server uses it, drop the rule: the service_role key works without one. If your pages use it too, write a rule for just those people." : addOnly ? "If strangers are meant to add rows here (a contact form, a waitlist), keep it and limit how many. Otherwise compare auth.uid() with the row's owner column." : "Compare auth.uid() with the row's owner column. If only your server or admins should change these rows, let only them.", first: null, prompt: `In my database, a Row Level Security policy on "${table}" for ${p.action} ${anySignedIn ? "only checks that the user is signed in" : "uses the condition true"}, so ${toAuthed ? "any signed-in user" : "anyone"} passes it. ${ask} Write this as a new migration, don't edit old ones, and show me the SQL.` });
  }

  for (const [rawTable, o] of openProfiles) {
    const table = shown(rawTable);
    const cols = o.contact.map(shown);
    const list = cols.length > 4 ? `${cols.slice(0, 4).join(", ")} and ${cols.length - 4} more` : cols.join(", ");
    const who = o.everyone ? "Anyone on the internet" : "Any signed-in user";
    // A table of places or listings, or columns that are a business's own (support_email, venue_address), is usually
    // public on purpose: asked about, not blocked. People's details are blocked.
    const listing = LISTING_TABLE(rawTable) || o.contact.every(BUSINESS_COLUMN);
    const lock = `drops every policy that lets other people read the table (list them first: while one is left, a new one closes nothing) and adds one so a user can read only their own row (auth.uid() = id, or the table's owner column). If admins need every row, give them their own policy, based on a role users can't change. If the app must show other users' public fields, such as a display name or avatar, keep only those columns in a public view or table and lock "${table}" to its owner. A view must be created with security_invoker = true, and then it follows "${table}"'s locked rule, so if other users' names must still show, use a separate public table with only those columns, filled now with the rows that already exist, kept in step by a trigger (security definer, with search_path set to ''), with Row Level Security on, one read-only policy, and select granted to the roles that read it`;
    add({
      id: `scan:open-profile:${table}`,
      severity: o.everyone && !listing ? "high" : "medium",
      where: o.where,
      columns: cols,
      title: listing ? `${who} can read ${list} in every row of "${table}": check that's meant to be public` : `${who} can read every row of "${table}", including ${list}`,
      why: `A Row Level Security policy lets ${o.everyone ? "everyone, with no login," : "every signed-in user"} read all of "${table}"${o.signedInCheck ? " (its condition only asks whether someone is signed in)" : ' (its condition is simply "true")'}, and a read rule covers every column in the row: ${list}. ${listing ? "That is right for a business's public details (a shop's address and phone, a job's application email) and a leak if they belong to people." : "A profiles table meant to show a name and an avatar hands out contact details this way."}${o.everyone ? mayBeClosed(rawTable) : " Only signed-in users pass, but anyone can sign up."}`,
      fix: listing ? "If these are a business's public details, keep them. If they are people's, limit reads to the row's owner (auth.uid() = id)." : "Limit reads to the row's owner (auth.uid() = id), or keep the public fields (display name, avatar) in their own table or view and lock this table to its owner.",
      first: null,
      prompt: listing
        ? `In my database, a Row Level Security policy lets ${o.everyone ? "anyone, with no login," : "any signed-in user"} read every row of "${table}", including ${list}. Is this meant to be public? Tell me what these columns hold and change nothing yet. If they are a business's public details (a shop's address and phone, a job's application email), keep the policy and tell me so, and I'll mark this finding reviewed (with launch-blockers: a line in .launch-blockers-ignore with the reason). If they are people's personal details, write a new migration (don't edit old ones) that ${lock}. Show me the SQL.`
        : `In my database, a Row Level Security policy lets ${o.everyone ? "anyone, with no login," : "any signed-in user"} read every row of "${table}", and the table holds ${list}. Write a new migration (don't edit old ones) that ${lock}. Tell me which screens read these columns, and show me the SQL.`,
    });
  }

  // Buckets: public ones, judged by what their name says they hold.
  const bucketPolicies = [...policies.values()].filter((p) => !p.restrictive && p.schema === "storage" && p.table === "objects" && p.action === "select");
  for (const p of bucketPolicies) {
    const conds = [p.using].filter(Boolean).join(" ");
    const id = conds.match(/bucket_id\s*=\s*'([^']+)'/i)?.[1];
    if (!id || /auth\.uid|auth\.jwt|storage\.foldername/i.test(conds)) continue;
    if (/authenticated/.test(p.roles) && !/anon|public/.test(p.roles)) continue;
    if (!buckets.has(id)) buckets.set(id, { public: true, where: p.where, viaPolicy: true });
  }
  for (const [rawId, b] of buckets) {
    const id = shown(rawId);
    if (!b.public) continue;
    const sensitive = SENSITIVE_BUCKET.test(rawId) || SENSITIVE_BUCKET.test(rawId.replace(UNSAFE, ""));
    add({ id: `scan:public-bucket:${id}`, severity: sensitive ? "critical" : "medium", where: b.where, title: `The storage bucket "${id}" can be read by anyone`, why: `${b.viaPolicy ? "A policy lets everyone read every file in it" : "It is created as a public bucket"}: anyone with a file's address can download it, with no login.${sensitive ? " Its name says it holds documents or IDs. The Tea app leaked 72,000 images, including ID photos, from a bucket like this." : " That is fine for avatars or product photos, and a leak for anything private."}`, fix: "Make the bucket private and hand out short-lived signed URLs to the file's owner.", first: sensitive ? "Check the bucket's access logs: files may already have been downloaded." : null, prompt: `My Supabase storage bucket "${id}" is public, so anyone with a link can download its files. Tell me what it holds. If anything in it is private, write a migration that makes it private (public = false), drop each storage.objects policy that lets everyone, or every signed-in user, reach its files (while one is there, a new one closes nothing; if it also serves other buckets, narrow it to those instead, or their files disappear too), add policies so users read, and where the app needs it upload, replace and delete, only their own files, and change the app to use createSignedUrl with a short expiry. If the app saved public links in the database, save the file's path instead and make the link when it is shown. First look at the paths my app uploads to: a rule for each user's own folder hides every file stored under any other path, old ones included. If the paths are different, write the rule to fit them, or plan how to move the files. Show me the changes.` });
  }

  for (const [rawView, v] of views) {
    const view = shown(rawView);
    if (v.revoked) continue;
    if (v.auth)
      add({ id: `scan:view-auth-users:${view}`, severity: "critical", where: v.where, title: `The view "${view}" exposes your users' accounts`, why: "It reads from auth.users (emails, phone numbers, sign-in details) and sits in the public schema, where the app's public key can reach it. Supabase's Security Advisor flags this as an error (lint 0002).", fix: "Move the view out of the public schema, or select only harmless columns from your own profiles table.", first: null, prompt: `My view "${view}" in the public schema reads from auth.users, so the app's public key may reach my users' emails and sign-in details. Replace it with a view over my own profiles table that has only the columns the app needs, created with (security_invoker = on), or move it to a private schema. With security_invoker each user sees only the rows that table's own policies let them see, so if a page shows other people, such as a team list, tell me before you change it. Write it as a new migration and show me the SQL.` });
    else if (!v.invoker && !v.materialized)
      add({ id: `scan:view-definer:${view}`, severity: "high", where: v.where, title: `The view "${view}" skips Row Level Security`, why: "Views run with their creator's rights unless they're created with security_invoker = on, so this view returns rows the user's own rules would hide. Supabase's Security Advisor flags this as an error (lint 0010).", fix: "Set security_invoker = on, or revoke access from anon and authenticated. If visitors are meant to see it, check they still can: it may come back empty with no error.", first: null, prompt: `My view "${view}" isn't created with security_invoker = on, so it ignores the Row Level Security on the tables it reads. First list its columns, where my app reads it${readBy(view)}, and whether that is a visitor, a signed-in user or only my server. If only my server does, revoke all on it from anon and authenticated. If each user should see only their own rows, write a new migration: alter view public.${sqlName(view)} set (security_invoker = on); If everyone is meant to see it (public totals, a leaderboard), that change can leave the page empty with no error, so don't make it: check that the view returns only columns that are fine for anyone to read, take out the rest, and tell me it is public on purpose. Don't open the tables underneath to make the view work. Then check the pages that use it, signed in and signed out, and show me the SQL.` });
    else if (v.materialized)
      add({ id: `scan:matview-exposed:${view}`, severity: "medium", where: v.where, title: `The materialized view "${view}" has no Row Level Security`, why: "Materialized views can't have Row Level Security. If it's in the public schema, the app's public key can read all of it (Supabase lint 0016).", fix: "Move it to a private schema, or revoke select from anon and authenticated.", first: null, prompt: `My materialized view "${view}" is in the public schema, and materialized views can't have Row Level Security. Tell me what it contains. First find which pages read it, because they stop working. If any of it is private, move it to a private schema or revoke select on it from anon and authenticated, in a new migration.` });
  }
  // Access rules that call a function need their readers to keep EXECUTE on it: take it from anon alone, and every table
  // with such a rule answers a visitor with "permission denied for function". Who those rules apply to decides the fix.
  const rulesCalling = (name) => {
    const call = new RegExp(`(?:^|[^\\w".]|\\bpublic"?\\s*\\.\\s*)"?${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"?\\s*\\(`, "i");
    const rules = [...policies.values()].filter((p) => call.test(`${p.using ?? ""} ${p.check ?? ""}`));
    return { any: rules.length > 0, visitors: rules.filter((p) => /\b(anon|public)\b/.test(p.roles)) };
  };
  const inLoop = [];
  for (const [rawFn, overloads] of functions.byName) {
    const fn = shown(rawFn);
    const open = overloads.filter((f) => f.definer && (f.pub || f.anon));
    // Taken from PUBLIC, then given to anon by name: somebody decided the public may call it.
    const f = open.find((x) => !functions.maybeLocked(x) && x.cut.size && !x.given.has("anon")) ?? open.find((x) => !functions.maybeLocked(x) && !(x.cut.has("public") && x.given.has("anon")));
    if (!f) {
      if (open.some((x) => functions.maybeLocked(x))) inLoop.push([fn, open.find((x) => functions.maybeLocked(x))]);
      continue;
    }
    const sql = f.dynamicSql ? " It also builds SQL from text at run time, so a caller may be able to run any query (lint 0031)." : "";
    const sqlPrompt = f.dynamicSql ? ". It also runs SQL built from text: rewrite that part without dynamic SQL, or with format('%I', …) and a fixed list of allowed names" : "";
    const rules = rulesCalling(rawFn);
    const onTables = [...new Set(rules.visitors.map((p) => shown(p.table)))];
    const some = `${onTables.slice(0, 3).map((t) => `"${t}"`).join(", ")}${onTables.length > 3 ? ` and ${onTables.length - 3} more` : ""}`;
    // Two warnings that belong with every version of the fix.
    const path = "sets search_path = '' and writes every table, function and type in it with its schema (public.name)";
    const elsewhere = "First look for anything that calls it for people who would lose it: an access rule (policy), a view, a column default, or my app's own code. Those would fail with \"permission denied for function\", so tell me what you find and change them in the same migration.";
    const inRules = rules.visitors.length
      ? {
          why: ` Your access rules call it too, on ${some}, and those rules cover visitors: revoke it on its own and visitors get an error from ${onTables.length > 1 ? "those tables" : "that table"} instead of rows.`,
          fix: "Limit the access rules that call it to signed-in users first, then revoke execute from anon and public.",
          steps: `My access rules (policies) call it, on ${some}, so revoking it on its own would break those tables for visitors. Write one new migration, in this order. 1) Find every policy that calls it. Give each one that applies to everyone or to anon the line "to authenticated". If a policy also lets visitors in, such as (published = true or ${fn}(...)), split it in two: one for visitors without the function, one for signed-in users with it. 2) Revoke execute on it from public and anon, and grant execute to authenticated and service_role. 3) With create or replace (dropping it would reset its permissions), make it one that ${path}, and keep it SECURITY DEFINER${sqlPrompt}. Look for a view, a column default or app code that calls it for visitors as well. Then compare what a visitor who isn't signed in can read before and after: it must be the same. Show me the SQL.`,
        }
      : rules.any
        ? {
            why: " Your access rules for signed-in users call it too, so signed-in users have to keep it.",
            fix: "Revoke execute from anon and public, and keep it for authenticated: your access rules need it.",
            steps: `My access rules (policies) for signed-in users call it, so authenticated must keep it. Write a new migration that revokes execute on it from public and anon, grants execute to authenticated and service_role, ${path}, and keeps it SECURITY DEFINER${sqlPrompt}. ${elsewhere} Show me the SQL.`,
          }
        : null;
    if (f.cut.size) {
      const left = f.anon ? "anon" : "PUBLIC";
      const forUsers = f.given.has("authenticated");
      add({ id: `scan:definer-function:${fn}`, severity: forUsers && !f.dynamicSql ? "medium" : "high", where: f.where, title: `Anyone can still call "${fn}": the revoke missed ${left}`, why: `${f.anon ? "A migration takes the function away from PUBLIC, but Supabase also gives anon (every visitor) a permission of its own on each new function, and that one is still there." : "A migration takes the function away from anon, but PUBLIC still has it, and that includes anon."} It's SECURITY DEFINER, so it skips Row Level Security.${inRules?.why ?? ""}${sql}`, fix: rules.visitors.length ? inRules.fix : `Revoke execute from ${f.anon ? "anon by name" : "public"} too.`, first: null, prompt: `My function "${fn}" was meant to be closed to visitors, but the revoke missed ${left}: Supabase gives anon its own execute permission, separate from PUBLIC. ${inRules ? inRules.steps.replace(/ Show me the SQL\.$/, "") : `Write a new migration that revokes execute on it from public${forUsers ? " and anon, and grants it to authenticated and service_role" : ", anon and authenticated, and grants it to service_role only"}${sqlPrompt}. ${elsewhere}`} Check my other functions for the same gap: list every function in public where has_function_privilege('anon', oid, 'execute') is true. Show me the SQL.` });
      continue;
    }
    add({ id: `scan:definer-function:${fn}`, severity: f.dynamicSql ? "high" : "medium", where: f.where, title: `The function "${fn}" runs with full rights and anyone can call it`, why: `It's SECURITY DEFINER in the public schema, so it skips Row Level Security, and Supabase lets the public key call public functions unless execute is revoked (lint 0028).${inRules?.why ?? ""}${sql}`, fix: inRules?.fix ?? "Revoke execute from public, anon and authenticated, then grant it to service_role, and to authenticated only if signed-in users need it. Or make it SECURITY INVOKER.", first: null, prompt: `My function "${fn}" is SECURITY DEFINER in the public schema, so anyone with the public key can call it and it ignores Row Level Security. ${inRules?.steps ?? `Write a new migration that revokes execute on it from public, anon and authenticated, grants it to service_role so my server keeps it (and to authenticated only if signed-in users need it, to anon only if it must work without signing in), and ${path}${sqlPrompt}. If signed-in users call it, also make it return or change only what belongs to auth.uid() (being signed in is not enough: anyone can sign up) or, if it is for admins, refuse anyone who isn't an admin in a table users can't write, and let my server through with auth.role() = 'service_role', because auth.uid() is empty there. ${elsewhere} Show me the SQL.`}` });
  }
  if (inLoop.length) {
    const many = inLoop.length > 1;
    add({ id: "scan:definer-function:(locked in a loop)", severity: "low", where: inLoop[0][1].loop, title: `Check that this block locked ${many ? `${inLoop.length} functions` : `"${inLoop[0][0]}"`}`, why: `${inLoop.slice(0, 6).map(([n]) => n).join(", ")}${inLoop.length > 6 ? ` and ${inLoop.length - 6} more` : ""} ${many ? "run" : "runs"} with full rights. A block revokes functions from anon in a loop, and Greenlit can't see from the files which ones it reached.`, fix: "In the SQL editor, list the functions anon can still call.", first: null, prompt: "Write a read-only query for my Supabase SQL editor that lists every SECURITY DEFINER function in the public schema where has_function_privilege('anon', oid, 'execute') is true, leaving out trigger functions. For each one, tell me whether the public should be able to call it." });
  }

  // Firebase/Google keys in browser code that may now call Gemini.
  // Secrets the build settings copy into the website: is the name used in code the browser really loads?
  for (const { config, code: configCode } of buildConfigs) {
    if (over()) break;
    const built = builtInSecrets(config, configCode);
    if (!built.length) continue;
    const loaded = browserCode(config);
    // One key is often copied under two names: say it once, under a name the browser's code uses if there is one.
    const usedAs = (b) => b.as && [...loaded.values()].some((t) => nameIn(b.as).test(t));
    const once = new Map();
    for (const b of built) {
      const k = b.env ?? `${b.prefix}|${b.as}`;
      if (!once.has(k) || (!usedAs(once.get(k)) && usedAs(b))) once.set(k, b);
    }
    for (const b of once.values()) {
      const cLine = configCode.slice(0, b.index).split("\n").length;
      let use = null, name = b.env;
      for (const [file, text] of loaded) {
        if (b.prefix) {
          for (const m of text.matchAll(/\bimport\.meta\.env\.([A-Z0-9_]{3,80})\b/g)) if (m[1].startsWith(b.prefix) && isSentSecret(m[1])) { use = { file, at: m.index, text }; name = m[1]; break; }
        } else {
          const at = text.search(nameIn(b.as));
          if (at >= 0) use = { file, at, text };
        }
        if (use) break;
      }
      if (b.prefix && !use) continue;
      const setting = b.prefix ? "envPrefix" : /next\.config/.test(config) ? "env" : "define";
      const spot = use && `${use.file}:${use.text.slice(0, use.at).split("\n").length}`;
      const everything = !b.prefix && !b.env;
      const sure = everything || SENT_SECRET.test(name) || (use && /\bapiKey\s*[:=]|GoogleGenAI|GoogleGenerativeAI|\bopenai\b|\banthropic\b/i.test(use.text));
      const what = everything ? "every setting on the build machine" : name;
      const severity = everything ? (use ? "critical" : "high") : use && sure ? "critical" : "medium";
      add({ id: `scan:key-in-build:${config}:${b.prefix ?? b.as}`, severity, where: `${config}:${cLine}`, title: everything ? "The build settings copy every environment variable into the website" : use ? `The build settings copy ${name} into the website` : `The build settings would copy ${name} into the website`, why: `The "${setting}" setting in ${config} puts the value of ${what} into the code visitors download, though its name doesn't say so. ${use ? `${spot} uses it, so anyone who opens the app can read it.` : "Greenlit didn't find browser code that uses it. The first time some does, the value is public."}${!everything && !sure ? " If this key is made for web pages, that's fine." : ""}`, fix: `Take it out of "${setting}" and use the key only in a server function that sends back the result.`, first: use && sure ? "Treat it as leaked if the app has ever been deployed this way: make a new key for your backend, then revoke this one straight away. What uses it stops until the change below is published." : null, prompt: `${config} line ${cLine} uses "${setting}" to copy ${what} into the frontend build${use ? `, and ${spot} uses it` : ""}. Anyone who opens the app can read what is built in that way. Don't show me any value.${!everything && !sure ? " Check first whether this key is made for use in web pages; if it is, tell me and change nothing." : ""} Remove it from "${setting}".${everything ? " If the frontend needs a few harmless settings, name each one instead." : ""} Move every frontend use of the key into a server function that checks the user is signed in (or, if visitors need it without signing in, limits how often it can be called), uses the key itself and sends back only the result. Then build the app and confirm that the key's name and value appear nowhere in the output folder, without printing the value. List the files you changed.` });
    }
  }
  if (keyFiles.length) {
    const k = keyFiles.find((x) => x.client) ?? keyFiles[0];
    add({ id: `scan:google-key:${k.name}`, severity: project.gemini && k.client ? "high" : "low", where: `${k.name}:${k.line}`, title: project.gemini && k.client ? "A Google API key in browser code, in a project that uses Gemini" : "A Google API key is in the code: make sure it can't call Gemini", why: "Google API keys (AIza…) used to be safe to publish, for Firebase or Maps. Since Gemini, the same key can call the Gemini API if the Generative Language API is switched on in its project, and run up your bill. Truffle Security found 2,863 live keys like this.", fix: "Restrict the key to the APIs and websites it needs, and keep Gemini calls on a server with its own key. If it is your Firebase key, keep the Identity Toolkit API and the Token Service API allowed, or sign-in stops.", first: null, prompt: `My code has a Google API key (AIza…) at ${k.name}:${k.line}. Don't show me the value. Tell me how to check in Google Cloud whether this key can call the Generative Language (Gemini) API, how to restrict it to only the APIs and websites it needs (if it is my Firebase key, the Identity Toolkit API and Token Service API must stay allowed, or sign-in stops, and I should test signing in afterwards), and, if the app calls Gemini, move those calls into a server route with a separate key kept in a server-side secret.` });
  }

  // From the top of the repository: a .env committed above the folder being checked still ships with it.
  const gitUnavailable = !Array.isArray(tracked);
  if (!gitUnavailable) {
    const prefix = `/${String(opts.prefix ?? "").replace(/^\/+|\/+$/g, "")}`;
    const notSent = [];
    let found = false;
    // Lovable and others commit a .env that holds only browser-safe values (the Supabase URL and
    // publishable key). That is not a leak, so flag a tracked .env only when it holds a filled-in
    // value whose name says it is secret. Values are read to see whether they are empty, never shown.
    for (const env of tracked.filter(TRACKED_ENV)) {
      const shown = path.posix.relative(prefix, `/${env}`) || env;
      const raw = get(shown);
      if (raw == null) {
        notSent.push({ env, shown });
        continue;
      }
      if (found) continue;
      const secrets = envSecretNames(textOf(raw));
      if (!secrets.length) continue;
      const list = secrets.slice(0, 8).join(", ") + (secrets.length > 8 ? ` and ${secrets.length - 8} more` : "");
      add({ id: "scan:env-tracked", severity: "high", where: shown, title: `Your ${env} file is saved in version control, with secrets in it`, why: `It holds ${list}. Everyone with access to the repository, now or later, has those values. If the repository is public, so does the world.`, fix: "Remove it from git, add it to .gitignore, and replace those keys.", first: "Replace each of those keys: once committed, a key stays in the history.", prompt: `My ${env} file is tracked by git and holds secrets (${list}). First list the names my build or server needs and wait until I say each is set in my host's settings: if the host reads this file, the next build breaks without it. Then remove it from version control without deleting my local copy (git rm --cached), add it to .gitignore, and give me an .env.example with the names only. Remind me that pulling this change deletes the file from my teammates' copies, so they should save theirs first. Then tell me where to replace each of those keys.` });
      found = true;
    }
    // Only when the caller didn't send a tracked .env's values (a hosted check never fetches them).
    if (notSent.length) {
      const names = notSent.map((n) => n.env);
      const list = names.slice(0, 8).join(", ") + (names.length > 8 ? ` and ${names.length - 8} more` : "");
      const one = names.length === 1;
      add({ id: "scan:env-review", severity: "medium", where: notSent[0].shown, title: one ? `A .env file is in the repo (${names[0]}): check it holds no secret key` : `${names.length} .env files are in the repo: check they hold no secret key`, why: `${list} ${one ? "is" : "are"} saved in version control. Greenlit didn't read ${one ? "its" : "their"} values, so it can't tell whether ${one ? "it holds" : "they hold"} only values meant for the browser (the Supabase URL and publishable key are fine there) or a secret key, which everyone with access to the repository would have.`, fix: "Open it and check each value. If one is a secret key, remove the file from git, add it to .gitignore, and replace that key.", first: null, prompt: `My repository tracks ${list}. Without showing me any values, tell me for each name in ${one ? "it" : "them"} whether it is a secret (a service_role key, a payment or AI provider key, a database password) or a value meant for the browser (the Supabase URL and publishable key). If any is a secret, first list the names my build or server needs and wait until I say each is set in my host's settings. Then remove the file from version control without deleting my local copy (git rm --cached), add it to .gitignore, give me an .env.example with the names only, and tell me where to replace each secret.` });
    }
  }

  if (doPass)
    for (const [who, before] of Object.entries(doPass.publicRead)) {
      const have = new Set(publicRead[who].map((x) => x.table));
      for (const t of before) if (!have.has(t.table)) publicRead[who].push(t);
    }
  for (const [who, list] of Object.entries(publicRead)) {
    if (!list.length) continue;
    const names = list.map((t) => t.table);
    add({ id: `scan:public-read:${who === "everyone" ? "everyone" : "signed-in"}`, severity: "medium", where: list[0].where, tables: list, title: `${list.length} table${list.length > 1 ? "s" : ""} can be read in full by ${who}`, why: `${names.slice(0, 15).join(", ")}${names.length > 15 ? ` and ${names.length - 15} more` : ""}. Each has a policy whose condition is simply "true"${who === "everyone" ? "" : " or only asks whether someone is signed in"}. That is fine for a public list such as products or courses, and a leak for anything about people.`, fix: "Go through the list: keep the ones that are meant to be public, and limit the rest to the row's owner.", first: null, prompt: `These tables in my database have a read policy that lets ${who === "everyone" ? "anyone on the internet" : "any signed-in user"} read every row: ${names.join(", ")}. Go through them one by one and tell me, for each, whether it holds anything about a specific person (names, emails, messages, payments, activity). Change nothing yet. Then list the ones you would restrict to the row's owner, and wait for my OK.` });
  }

  // A lockfile only matters when there is something to lock.
  const hasDeps = Object.keys(deps).length > 0;
  if (hasDeps && !["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock"].some(exists))
    add({ id: "scan:no-lockfile", severity: "low", where: "package.json", title: "No lockfile", why: "Without a lockfile every build may install different versions of your dependencies, so the app you tested isn't the app you ship.", fix: "Commit the lockfile your package manager creates.", first: null, prompt: "My project has no lockfile. Run the install for the package manager this project uses, commit the lockfile it creates, and make the build use it." });

  // The built app (dist/, build/, out/, .next/static) is skipped above because it repeats the source. But it is what
  // ships to every visitor, and it holds values the source only names: a VITE_ or NEXT_PUBLIC_ variable is replaced by
  // its value at build time. Priberry's study found AI keys shipped this way in about 1 in 30 public Lovable apps.
  // Only key shapes and service_role tokens are looked for here, never code patterns, and values are never shown.
  const built = opts.built ?? BUILT;
  for (const out of BUILT) {
    if (!built.includes(out)) continue;
    const inside = keys.filter((k) => k.startsWith(`${out}/`) && !k.endsWith("/"));
    if (!inside.length) continue;
    // Depth first in name order, as a disk walk goes, up to BUNDLE_MAX_FILES files read.
    const stack = [treeOf(inside, out.length + 1)];
    let read = 0;
    while (stack.length && read < BUNDLE_MAX_FILES) {
      const d = stack.pop();
      for (const [entry, v] of entriesOf(d)) {
        if (typeof v !== "string") {
          stack.push(v);
          continue;
        }
        if (!BUNDLE_FILE.test(entry)) continue;
        if (over()) break;
        const raw = get(v);
        if (raw == null || sizeOf(raw) > BUNDLE_MAX_BYTES) continue;
        bytes += sizeOf(raw);
        const text = textOf(raw);
        const lineAt = linesOf(text);
        read++;
        const name = v;
        for (const [kind, re] of KEY_SHAPES) {
          for (const m of text.matchAll(re)) {
            if (PLACEHOLDER.test(m[0].slice(6)) || /^(.)\1+$/.test(m[0].slice(-12))) continue;
            add({ id: `scan:key-in-bundle:${out}:${shortHash(kind)}`, severity: "critical", where: `${name}:${lineAt(m.index)}`, title: `${kind[0].toUpperCase()}${kind.slice(1)} is in the built app that ships to visitors`, why: `The ${out}/ folder is what gets deployed, and anyone who opens the app can read this key from its JavaScript. The source may only name it (a VITE_ or NEXT_PUBLIC_ variable is swapped for its value when the app is built), so the key can be missing from the code and still be public.`, fix: "Move the call that needs this key into a server function, read the key there from a secret, and rebuild.", first: "Rotate this key now: if the app was ever deployed with it, it is already public.", prompt: `My built app in ${out}/ contains ${kind}. Don't show me the value. First tell me where to rotate it. Then find which environment variable puts it into the browser build (a VITE_ or NEXT_PUBLIC_ prefix, or a define in the build config), move the code that uses it into a server function or Supabase edge function that reads it from a secret, rebuild, and confirm the key no longer appears anywhere in ${out}/.` });
            break;
          }
        }
        for (const m of supabaseSecrets(text)) {
          add({ id: `scan:service-role-in-bundle:${out}`, severity: "critical", where: `${name}:${lineAt(m.index)}`, title: `The Supabase ${m.what} is in the built app that ships to visitors`, why: `The ${m.what} skips every Row Level Security rule. It's in the deployed JavaScript, so anyone can read, change or delete everything in the database.`, fix: "Use the publishable (anon) key in the browser and move admin work into an edge function that checks who's calling.", first: SERVICE_ROLE_STEPS, prompt: `My built app in ${out}/ contains my Supabase ${m.what}. Don't show me the value. Find what puts it into the browser build, replace it with the publishable key, move anything that needs admin rights into an edge function that checks the signed-in user, rebuild, and confirm the key no longer appears in ${out}/.` });
          break;
        }
      }
    }
  }

  const order = ["critical", "high", "medium", "low", "info"];
  findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  // Nothing taken from the project's files reaches a terminal or a prompt with control or bidi characters in it
  // (a quoted SQL snippet in a "why", a bucket id): each becomes a space.
  const safe = (v) => (typeof v === "string" ? v.replace(UNSAFE, " ") : Array.isArray(v) ? v.map(safe) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, safe(x)])) : v);
  for (let j = 0; j < findings.length; j++) findings[j] = safe(findings[j]);
  const result = { source: "your project's files", dir: opts.dir ?? null, files: list.length, findings, truncated: truncated || stopped != null, unread, gitUnavailable, nested: nested.filter((n) => reachable(n, nested)) };
  if (stopped) result.stopped = stopped;
  if (skippedPaths.length) result.skippedPaths = skippedPaths;
  return { result, hasDo, publicRead };
}

// ---------- .env files
// Names that are meant to reach the browser (and are safe there) never count as secrets.
const BROWSER_SAFE_ENV = /(^|_)(SUPABASE_(URL|ANON_KEY|PUBLISHABLE_KEY|PUBLISHABLE_DEFAULT_KEY|PROJECT_ID|PROJECT_REF)|FIREBASE_(API_KEY|AUTH_DOMAIN|PROJECT_ID|STORAGE_BUCKET|MESSAGING_SENDER_ID|APP_ID|MEASUREMENT_ID|DATABASE_URL)|PUBLISHABLE_KEY|STRIPE_PUBLISHABLE_KEY|CLERK_PUBLISHABLE_KEY|POSTHOG_KEY|SENTRY_DSN|GA_MEASUREMENT_ID|MAPBOX_TOKEN)$/i;
const SECRET_ENV = /(SECRET|PASSWORD|PASSWD|PRIVATE|CREDENTIAL|SERVICE_ROLE|SERVICE_KEY|TOKEN|API_KEY|ACCESS_KEY|_KEY$|^KEY$|DATABASE_URL|DB_URL|POSTGRES_URL|MONGODB_URI|REDIS_URL|DSN$|WEBHOOK)/i;
// The names of filled-in secret values in the text of a .env file.
export function envSecretNames(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/.exec(line);
    if (!m) continue;
    const [, name, rawValue] = m;
    const value = rawValue.replace(/\s+#.*$/, "").replace(/^(["'])(.*)\1$/, "$2").trim();
    if (!value || /^(your|xxx|changeme|replace|<|\$\{|\{\{)|fake|dummy|placeholder/i.test(value)) continue;
    if (BROWSER_SAFE_ENV.test(name) || !SECRET_ENV.test(name)) continue;
    // A name with a public prefix ships to the browser anyway; if it's a secret, the public-secret check says so.
    if (/^(VITE_|NEXT_PUBLIC_|PUBLIC_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_)/.test(name)) continue;
    // A database address with no password in it (a local SQLite file, postgres://localhost/app) is not a secret.
    if (/^(sqlite|file)[:+]/i.test(value)) continue;
    if (/^(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|redis|rediss|mssql)(\+\w+)?:\/\//i.test(value) && !/:\/\/[^/@\s]*:[^@\s]+@/.test(value) && !/[?&](password|pass|pwd|token|key|secret)=/i.test(value)) continue;
    out.push(name);
  }
  return out;
}

// ---------- Firebase rules
// The match paths that enclose a position in a rules file, outermost first (siblings closed before it don't count).
function enclosingMatches(rules, at) {
  const stack = [];
  for (const m of rules.slice(0, at).matchAll(/match\s+(\/(?:\{[^}\s]*\}|[^\s{])*)\s*\{|\{|\}/g)) {
    if (m[1] !== undefined) stack.push(m[1]);
    else if (m[0] === "{") stack.push(null);
    else stack.pop();
  }
  return stack.filter(Boolean);
}
const PERSONAL_PATH = /(^|\/)[a-z0-9_-]*(user|profile|account|customer|member|message|chat|conversation|order|payment|invoice|transaction|patient|medical|health|booking|appointment|address|contact|lead(?!er)|employee|student|applica|candidate|document|upload|private|secret|token|credential|session|wallet|notification|inbox|kyc|verif)/i;
function scanFirebase(name, text, add) {
  const lineAt = linesOf(text); // the comment-blanked rules below keep the same newlines
  if (/\.json$/.test(name)) {
    // Realtime Database: ".read": true anywhere, or "auth != null" for the whole database.
    for (const m of text.matchAll(/"\.(read|write)"\s*:\s*(?:true|"true")/g)) {
      const line = lineAt(m.index);
      add({ id: `scan:firebase-open:database:${m[1]}:${shortHash(text.slice(Math.max(0, m.index - 200), m.index))}`, severity: "critical", where: `${name}:${line}`, title: `Your Realtime Database rules let anyone ${m[1]} this data`, why: `"${m[0]}" lets anyone on the internet ${m[1]} it, signed in or not.`, fix: 'Use "auth != null && auth.uid === $uid" under a per-user path instead of true.', first: m[1] === "write" ? "Look for data you didn't put there: anyone could have changed or deleted it." : null, prompt: `My Firebase Realtime Database rules in ${name} set ".${m[1]}": true at line ${line}, so anyone can ${m[1]} the data. Rewrite them so each user reaches only their own data (for example under users/$uid with auth != null && auth.uid === $uid), keep anything truly public read-only and say which it is, and show me the new rules. ${NEW_RECORD}` });
    }
    let rules;
    try {
      rules = JSON.parse(text.replace(/\/\*[\s\S]*?\*\/|(^|[^:"])\/\/[^\n]*/g, "$1")).rules;
    } catch {}
    for (const op of ["read", "write"]) {
      const v = rules?.[`.${op}`];
      if (typeof v === "string" && /^\s*auth\s*!==?\s*null\s*$/.test(v))
        add({ id: `scan:firebase-signed-in:database:${op}`, severity: "high", where: name, title: `Any signed-in user can ${op} your whole Realtime Database`, why: `".${op}": "auth != null" at the top of the rules lets every account ${op} everything. Anyone can make an account.`, fix: "Scope rules to per-user paths: users/$uid with auth.uid === $uid.", first: null, prompt: `My Firebase Realtime Database rules give every signed-in user ".${op}" access to the whole database. Rewrite them so each user reaches only their own data under a path like users/$uid (auth.uid === $uid), with anything truly shared listed explicitly. ${NEW_RECORD} Show me the new rules.` });
    }
    return;
  }
  const rules = text.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, (m) => m.replace(/[^\n]/g, " "));
  const kind = /firebase\.storage/.test(rules) ? "Storage" : "Firestore";
  const k = kind.toLowerCase();
  // allow <ops>;  allow <ops>: if <condition>;  (the semicolon is optional before "}")
  for (const m of rules.matchAll(/\ballow\s+([a-z]+(?:\s*,\s*[a-z]+){0,8})\s*(?::\s*if\b([^;{}]{0,2000}))?\s*(?:;|(?=\}))/g)) {
    const actions = m[1].replace(/\s+/g, "").split(",").filter(Boolean);
    const cond = m[2] == null ? null : m[2].trim();
    const parts = cond == null ? ["true"] : disjuncts(cond);
    const open = parts.some((p) => /^(true|\(?\s*true\s*\)?)$/.test(unwrapParens(p)));
    const testMode = !open && parts.some((p) => /^request\.time\s*<\s*timestamp\.date\s*\(/.test(unwrapParens(p)));
    const signedIn = !open && !testMode && parts.length === 1 && /^request\.auth\s*!=\s*null$|^request\.auth\.uid\s*!=\s*null$/.test(unwrapParens(parts[0]));
    if (!open && !testMode && !signedIn) continue;
    // The match path this rule sits under: the nearest "match /…" before it.
    const before = rules.slice(0, m.index);
    const paths = [...before.matchAll(/match\s+(\/(?:\{[^}\s]*\}|[^\s{])*)\s*\{/g)];
    const matchPath = paths.length ? paths[paths.length - 1][1] : "";
    const wildcard = /^\/\{\w+=\*\*\}$/.test(matchPath); // a catch-all for everything, not "/avatars/{path=**}"
    if (signedIn && !wildcard) continue; // "signed in" on one collection is often meant; the agent reviews it
    const writes = actions.some((a) => ["write", "create", "update", "delete"].includes(a));
    // Anyone reading a collection is often meant (listings, posts, videos, images). Flag an open read only on a
    // catch-all path or where the path looks like people's data; open writes and test mode are always flagged.
    const near = enclosingMatches(rules, m.index).filter((p) => !/^\/(databases|b)\//.test(p)).join("");
    if (!writes && !testMode && !wildcard && !PERSONAL_PATH.test(near)) continue;
    const line = lineAt(m.index);
    const what = writes ? (actions.some((a) => ["read", "get", "list"].includes(a)) ? "read and change" : "change") : "read";
    const id = `scan:firebase-open:${k}:${shortHash(`${matchPath}|${actions.join(",")}|${cond ?? ""}`)}`;
    if (signedIn) {
      add({ id, severity: "high", where: `${name}:${line}`, title: `Any signed-in user can ${what} all of your ${kind} data`, why: `"allow ${actions.join(", ")}: if request.auth != null" on ${matchPath} lets every account ${what} every document, not just their own. Anyone can make an account.`, fix: "Check that the document belongs to request.auth.uid, collection by collection.", first: null, prompt: `My ${kind} rules in ${name} let any signed-in user ${what} everything under ${matchPath}. Replace that catch-all with rules per collection, so a user reaches only documents they own (request.auth.uid == resource.data.ownerId or the path's user id), with anything truly shared listed explicitly.${kind === "Storage" ? "" : ` ${NEW_DOC}`} Show me the new rules and how to test them with the emulator.` });
      continue;
    }
    add({ id, severity: writes || kind === "Firestore" ? "critical" : "high", where: `${name}:${line}`, title: `Your ${kind} rules let anyone ${what} this data${testMode ? " until a date" : ""}`, why: testMode ? "This is Firebase's test-mode rule: until that date, anyone on the internet passes it, signed in or not. Data is often left in test mode by accident." : `${cond == null ? `"allow ${actions.join(", ")}" with no condition` : `"if ${cond.replace(/\s+/g, " ").slice(0, 80)}"`} lets anyone on the internet ${what} it, signed in or not, with nothing but the project's public config.`, fix: "Allow access only when request.auth != null and the document belongs to request.auth.uid.", first: writes ? "Look for data you didn't put there: with write open, anyone could have changed or deleted it." : null, prompt: `My ${kind === "Storage" ? "Firebase Storage" : "Firestore"} security rules in ${name} at line ${line} let anyone on the internet ${what} the data under ${matchPath || "this path"}. Rewrite the rules so a signed-in user reaches only their own documents (request.auth != null && request.auth.uid == the owner field or path segment), keep anything truly public read-only and say which it is, and show me the new rules file.${kind === "Storage" ? "" : ` ${NEW_DOC}`} Then tell me how to test them with the Firebase emulator before deploying.` });
  }
}
