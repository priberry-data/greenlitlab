// greenlit <url>: checks a deployed app the way a curious stranger would, for the mistakes that
// AI app builders (Lovable, Bolt, v0, Replit, Emergent and the rest) ship most often:
//   - secret keys inside the JavaScript every visitor downloads
//   - a Supabase or Firebase database that anyone can read with the app's public key (with --mine only)
//   - source maps that hand out the whole source code
//   - a Next.js version with the critical hole of December 2025
// Every finding comes with a fix prompt to paste back into the app builder, and running the check again
// shows what got fixed. It reads only what the site serves to every visitor. The database checks ask for
// a row count (Supabase) or a single document name (Firebase), never for data, and run only when you say
// the app is yours.
// No Node-only imports here: the same code runs in the CLI and in the web check on Cloudflare.
import { SEVERITY } from "./severity.mjs";
import { appRouterVersion, isAffected, hasNextServer, hasNewerHole } from "./next-version.mjs";

// [pattern, id, what it is, what a stranger can do with it, where to revoke it]
const SECRETS = [
  // sk_live_ is used by Stripe and by other services (Clerk, Paystack); the advice is the same for all of them.
  [/\bsk_live_[0-9A-Za-z]{20,}/, "stripe", "A live secret key for payments or sign-in (Stripe, Clerk or similar)", "With Stripe, anyone can charge, refund and read your customers' payments; with Clerk, anyone can manage your users.", "the dashboard of the service it belongs to (Stripe: Developers → API keys → Roll key; Clerk: API keys → roll the secret key)", "STRIPE_SECRET_KEY (or CLERK_SECRET_KEY, if it is Clerk's)"],
  [/rk_live_[0-9A-Za-z]{20,}/, "stripe-restricted", "A live Stripe restricted key", "Anyone can do whatever this key allows on your Stripe account.", "Stripe → Developers → API keys → delete the restricted key", "STRIPE_RESTRICTED_KEY"],
  [/sk-(proj|svcacct|admin)-[0-9A-Za-z_-]{20,}|sk-[0-9A-Za-z]{48}\b/, "openai", "An OpenAI API key", "Anyone can run up your OpenAI bill.", "platform.openai.com → API keys → revoke", "OPENAI_API_KEY"],
  [/sk-ant-[0-9A-Za-z_-]{20,}/, "anthropic", "An Anthropic API key", "Anyone can run up your Anthropic bill.", "console.anthropic.com → API keys → disable", "ANTHROPIC_API_KEY"],
  [/\bAKIA[0-9A-Z]{16}\b/, "aws", "An AWS access key", "Depending on its rights: your servers, storage and bill.", "AWS console → IAM → Users → Security credentials → deactivate the key", "AWS_SECRET_ACCESS_KEY"],
  [/gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{20,}/, "github", "A GitHub token", "Access to your code, and possibly the right to change it.", "GitHub → Settings → Developer settings → tokens → delete", "GITHUB_TOKEN"],
  [/xox[bpas]-[0-9A-Za-z-]{10,}/, "slack", "A Slack token", "Anyone can read or post in your Slack.", "api.slack.com/apps → your app → reinstall to get a new token", "SLACK_TOKEN"],
  [/re_[0-9A-Za-z]{8}_[0-9A-Za-z]{20,}/, "resend", "A Resend API key", "Anyone can send email as you.", "resend.com → API Keys → delete", "RESEND_API_KEY"],
  [/SG\.[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{20,}/, "sendgrid", "A SendGrid API key", "Anyone can send email as you.", "SendGrid → Settings → API Keys → delete", "SENDGRID_API_KEY"],
  [/\bAC[0-9a-f]{32}\b[\s\S]{0,80}?\b[0-9a-f]{32}\b/, "twilio", "Twilio credentials", "Anyone can send texts and make calls on your account.", "Twilio console → Account → API keys & tokens → rotate the auth token", "TWILIO_AUTH_TOKEN"],
  [/gsk_[0-9A-Za-z]{40,}/, "groq", "A Groq API key", "Anyone can run up your Groq bill.", "console.groq.com → API Keys → delete", "GROQ_API_KEY"],
  [/\bsb_secret_[0-9A-Za-z_-]{20,}/, "supabase-secret", "A Supabase secret key", "It skips every security rule: anyone can read, change and delete all of your data and users.", "Supabase → Project Settings → API Keys → delete this secret key and create a new one", "SB_SECRET_KEY"],
  [/\bsbp_[0-9a-f]{40}\b/, "supabase-token", "A Supabase personal access token", "Anyone can manage your Supabase account: every project, database and setting.", "supabase.com → Account → Access Tokens → revoke", "SB_ACCESS_TOKEN"],
  [/\bsk-or-v1-[0-9a-f]{64}\b/, "openrouter", "An OpenRouter API key", "Anyone can run up your OpenRouter bill on any model.", "openrouter.ai → Keys → delete", "OPENROUTER_API_KEY"],
  [/\bxai-[0-9A-Za-z]{60,}/, "xai", "An xAI (Grok) API key", "Anyone can run up your xAI bill.", "console.x.ai → API Keys → delete", "XAI_API_KEY"],
  [/\bpplx-[0-9A-Za-z]{40,}/, "perplexity", "A Perplexity API key", "Anyone can run up your Perplexity bill.", "perplexity.ai → Settings → API → revoke", "PERPLEXITY_API_KEY"],
  [/\bhf_[0-9A-Za-z]{34,}/, "huggingface", "A Hugging Face token", "Anyone can use your Hugging Face account and, with a write token, change your models.", "huggingface.co → Settings → Access Tokens → delete", "HF_TOKEN"],
  [/\br8_[0-9A-Za-z]{37}\b/, "replicate", "A Replicate API token", "Anyone can run up your Replicate bill.", "replicate.com → Account → API tokens → delete", "REPLICATE_API_TOKEN"],
  [/\bpcsk_[0-9A-Za-z_]{40,}/, "pinecone", "A Pinecone API key", "Anyone can read, change and delete your vector database.", "app.pinecone.io → API Keys → delete", "PINECONE_API_KEY"],
  [/\b(?:glpat|gldt)-[0-9A-Za-z_-]{20,}/, "gitlab", "A GitLab token", "Access to your code, and possibly the right to change it.", "GitLab → Preferences → Access Tokens → revoke", "GITLAB_TOKEN"],
  [/\bnpm_[0-9A-Za-z]{36}\b/, "npm", "An npm token", "Anyone can publish packages as you, which can infect everyone who installs them.", "npmjs.com → Access Tokens → delete", "NPM_TOKEN"],
  [/\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b/, "shopify", "A Shopify access token", "Anyone can read and change your store, orders and customers.", "Shopify admin → Apps → your app → API credentials → rotate", "SHOPIFY_ACCESS_TOKEN"],
  [/\bxkeysib-[0-9a-f]{64}-[0-9A-Za-z]{16}\b/, "brevo", "A Brevo (Sendinblue) API key", "Anyone can send email as you and read your contacts.", "Brevo → SMTP & API → API Keys → delete", "BREVO_API_KEY"],
  [/\b[0-9a-f]{32}-us\d{1,2}\b/, "mailchimp", "A Mailchimp API key", "Anyone can read your mailing list and send campaigns as you.", "Mailchimp → Profile → Extras → API keys → delete", "MAILCHIMP_API_KEY"],
  [/\bkey-[0-9a-f]{32}\b/, "mailgun", "A Mailgun API key", "Anyone can send email as you.", "Mailgun → API Security → delete the key", "MAILGUN_API_KEY"],
  [/\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b/, "telegram", "A Telegram bot token", "Anyone can take over your bot and read the messages people send it.", "Telegram → @BotFather → /revoke", "TELEGRAM_BOT_TOKEN"],
  [/\bsk\.eyJ[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{20,}/, "mapbox", "A secret Mapbox token", "Anyone can use your Mapbox account and run up your bill. (Public pk. tokens are fine.)", "account.mapbox.com → Tokens → delete", "MAPBOX_SECRET_TOKEN"],
  [/-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----(?:\\n|\\r|\s)+[A-Za-z0-9+\/=]{60,}/, "private-key", "A private key", "Whatever this key signs in to or signs for, anyone can now do too.", "the service the key belongs to: replace the key pair there and delete the old one", "PRIVATE_KEY"],
  [/"type"\s*:\s*"service_account"[\s\S]{0,400}"private_key"/, "gcp-service-account", "A Google Cloud or Firebase service-account key", "It's an admin key: anyone can reach your Firebase and Google Cloud data with full rights.", "Google Cloud console → IAM → Service Accounts → Keys → delete this key", "GOOGLE_APPLICATION_CREDENTIALS"],
  [/AIza[0-9A-Za-z_-]{35}(?=[\s\S]{0,400}(generativelanguage|gemini))/, "gemini", "A Google AI (Gemini) API key", "Anyone can run up your Gemini bill. (Firebase keys are public by design; this one sits next to Gemini calls.)", "aistudio.google.com → API keys → delete. If your app uses the same key for Firebase, don't delete it: in Google Cloud → Credentials, take the Generative Language API off it", "GEMINI_API_KEY"],
  [/\bwhsec_[0-9A-Za-z]{24,}/, "stripe-webhook", "A Stripe webhook signing secret", "Anyone can fake a \"payment succeeded\" message to your app and get paid features for free.", "Stripe → Developers → Webhooks → your endpoint → roll the signing secret", "STRIPE_WEBHOOK_SECRET"],
  [/\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s:"'`\/@]{1,64}:[^\s"'`\/@]{6,}@[A-Za-z0-9.-]+\.[a-z]{2,}/, "database-url", "A database address with its password", "Anyone can connect straight to your database and read, change or delete everything in it.", "your database provider's dashboard: reset the database password, then update the apps that use it", "DATABASE_URL"],
];
// Example values in library text, documentation and input-field hints aren't leaks. What marks an example:
// a template slot, a mask or a placeholder word where the password goes; a documentation host; instruction words
// inside a key ("your-", "replace", "-here"); a key that counts upward (1234567890abcdef) or repeats one character.
// Random keys essentially never do any of these. A real password may contain any symbol, and a weak one
// ("postgres", "password123") is still a leak.
const SLOT = /^\[.*\]$|^<.*>$|^\{.*\}$|\$\{|^\$[A-Za-z_]\w*$|^%.*%$|^%s$|^[*•●·]+$|^x{3,}$|^\.{3}$|^:\w+$/i;
const HINT_WORD = /your|placeholder|change[-_]?me|replace|insert|[-_]here$|^here$|(^|[-_])example([-_]|$)/i;
const ENV_NAME = /^[A-Z][A-Z0-9_]*(PASSWORD|PASS|SECRET|PWD)[A-Z0-9_]*$/;
// How much of a key is made of runs that count upward (abc, 123, 789…): most of a typed-in fake, none of a random key.
function countsUpward(text) {
  const t = text.toLowerCase().replace(/[^a-z0-9]/g, "");
  let inRuns = 0, longest = 1, run = 1;
  for (let i = 1; i <= t.length; i++) {
    if (i < t.length && t.charCodeAt(i) === t.charCodeAt(i - 1) + 1) run++;
    else {
      if (run >= 3) inRuns += run;
      longest = Math.max(longest, run);
      run = 1;
    }
  }
  return longest >= 8 || (t.length >= 12 && inRuns / t.length >= 0.6);
}
export function looksReal(found, kind = "") {
  const url = found.match(/^[a-z+]+:\/\/([^:\/@]*):([^@]+)@([^\/\s:"'`]+)/i);
  if (url) {
    const [, user, password, host] = url;
    if (SLOT.test(user) || SLOT.test(password) || HINT_WORD.test(password) || ENV_NAME.test(password)) return false;
    if (/^(password|passwd|pass|pwd|secret|mypassword)$/i.test(password)) return false;
    return !/(^|\.)example\.(com|org|net)$|^(host|hostname|localhost)$/i.test(host);
  }
  // A Twilio match is two values with other code between them; words in that code say nothing about the values.
  if (kind !== "twilio" && (/your[-_]|example|placeholder|replace|insert|[-_]here\b|goeshere|keyhere|tokenhere|api[-_]key$/i.test(found) || /[Yy]our[A-Z]/.test(found) || countsUpward(found))) return false;
  return new Set(found.replace(/[^A-Za-z0-9]/g, "").slice(-16)).size >= 4;
}
const isTok = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 45;
const isWord = (c) => isTok(c) && c !== 45;
// JWTs (header.payload.signature, base64url), found from each ".eyJ" in one linear pass. The regex version
// backtracked on input like "-eyJ-eyJ…" (seconds per megabyte).
function findJwts(text) {
  const out = [];
  let from = 0;
  let i;
  while ((i = text.indexOf(".eyJ", from)) !== -1) {
    let a = i;
    while (a > from && i - a < 2003 && isTok(text.charCodeAt(a - 1))) a--;
    let h = text.indexOf("eyJ", a);
    while (h !== -1 && h < i && h > 0 && isWord(text.charCodeAt(h - 1))) h = text.indexOf("eyJ", h + 1);
    const p = i + 1;
    let e = p;
    while (e < text.length && e - p <= 4003 && isTok(text.charCodeAt(e))) e++;
    let s = e + 1;
    while (s < text.length && s - e - 1 < 1000 && isTok(text.charCodeAt(s))) s++;
    if (h !== -1 && h < i && i - h >= 13 && i - h <= 2003 && e - p >= 13 && e - p <= 4003 && text[e] === "." && s - e - 1 >= 10) {
      out.push(text.slice(h, s));
      from = s;
    } else from = i + 1;
  }
  return out;
}
const SUPABASE_URL = /https:\/\/([a-z0-9]{20})\.supabase\.co/g;
const FB_PROJECT = /projectId["']?\s*:\s*["']([a-z0-9-]{4,40})["']/;
const FB_DB = /["'](https:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:firebaseio\.com|firebasedatabase\.app))\/?["']/;
const FB_KEY = /apiKey["']?\s*:\s*["'](AIza[0-9A-Za-z_-]{35})["']/;
// Firestore can't list its collections without admin rights, so try the names apps use for people and money.
const FIRESTORE_GUESSES = ["users", "profiles", "customers", "accounts", "orders", "payments", "messages", "chats", "leads", "contacts", "posts"];
// Supabase stopped listing tables for the public key in 2026, so table names come from the app's own code:
// supabase.from("orders") calls and /rest/v1/orders addresses. Names that aren't tables answer "not found" and are dropped.
const TABLE_REF = /\.from\(\s*["'`]([A-Za-z_][A-Za-z0-9_]{1,62})["'`]\s*\)|\/rest\/v1\/([A-Za-z_][A-Za-z0-9_]{1,62})(?![A-Za-z0-9_])/g;
const RPC_REF = /\.rpc\(\s*["'`]([A-Za-z_][A-Za-z0-9_]{1,62})["'`]|\/rest\/v1\/rpc\/([A-Za-z_][A-Za-z0-9_]{1,62})/g;
const BUCKET_REF = /storage\s*\.from\(\s*["'`]([A-Za-z0-9_.-]{1,63})["'`]/g;
const EDGE_REF = /functions\s*\.invoke\(\s*["'`]([A-Za-z0-9_-]{1,63})["'`]|\/functions\/v1\/([A-Za-z0-9_-]{1,63})/g;
// Column names that mean a readable table holds personal or secret data. Greenlit asks only whether the column exists.
const SECRET_COLUMNS = ["password", "password_hash", "token", "access_token", "api_key", "secret", "card_number"];
const CONTACT_COLUMNS = ["email", "phone", "address", "date_of_birth"];
// Addresses the builder or host owns. The owner can't change DNS, email records or most headers there, and
// other apps on the same suffix belong to other people.
const BUILDER_HOST = /\.(lovable\.app|lovableproject\.com|bolt\.host|bolt\.new|replit\.app|repl\.co|replit\.dev|vercel\.app|v0\.app|netlify\.app|pages\.dev|workers\.dev|emergent\.host|emergentagent\.com|base44\.app|web\.app|firebaseapp\.com|appspot\.com|run\.app|github\.io|gitlab\.io|onrender\.com|fly\.dev|railway\.app|herokuapp\.com|azurewebsites\.net|azurestaticapps\.net|amplifyapp\.com|ondigitalocean\.app|deno\.dev|glitch\.me|streamlit\.app|hf\.space|webflow\.io|framer\.app|framer\.website|wixsite\.com|bubbleapps\.io|softr\.app|glide\.page|surge\.sh|netlify\.com|cloudfront\.net|ngrok\.io|ngrok-free\.app)$/i;
// Cookies set by the host or CDN, not by the app.
const PLATFORM_COOKIE = /^(__cf|cf_|_cf|__vercel|_vercel|nf_|__Host-next|__Secure-next|AWSALB|ARRAffinity)/i;
const DEFAULT_TITLE = /^\s*(Lovable App|Lovable Generated Project|Vite \+ React(?: \+ TS)?|Create Next App|v0 App|React App|New Project|My App|Bolt)\s*$/i;
const AI_DIRECT = /https:\/\/(api\.openai\.com\/v1|api\.anthropic\.com\/v1|generativelanguage\.googleapis\.com\/v1|api\.groq\.com\/openai|openrouter\.ai\/api\/v1|api\.x\.ai\/v1|api\.mistral\.ai\/v1)/;
// A table or collection about people or money, judged by whole words in its name: "orders" and "user_profiles" are,
// "leaderboard", "border_styles" and "subscription_plans" are not.
const PERSONAL_WORD = /^(users?|profiles?|customers?|clients?|accounts?|orders?|payments?|messages?|chats?|contacts?|leads?|emails?|subscribers?|subscriptions?|invoices?|members?|patients?|employees?|applicants?|waitlist|signups?)$/;
// A list of kinds, shared by everyone ("subscription_plans", "order_types"). Per-user tables such as "user_settings" stay personal.
const LOOKUP_WORD = /^(plans?|types?|tiers?|styles?|categories|category|templates?|options?|levels?|kinds?|tags?)$/;
const isPersonal = (name) => {
  const words = String(name).replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return words.some((w) => PERSONAL_WORD.test(w)) && !LOOKUP_WORD.test(words.at(-1));
};

// Which app builder made this, so the fix prompt can say where to paste it.
export function detectBuilder(host, html = "") {
  const h = host.toLowerCase();
  if (/\.lovable\.app$|\.lovableproject\.com$/.test(h) || /lovable-tagger|content=["']Lovable/i.test(html)) return "Lovable";
  if (/\.bolt\.host$|\.bolt\.new$/.test(h)) return "Bolt";
  if (/\.replit\.app$|\.repl\.co$|\.replit\.dev$/.test(h)) return "Replit";
  if (/\.emergent\.host$|\.emergentagent\.com$|\.preview\.emergentagent\.com$/.test(h)) return "Emergent";
  if (/\.base44\.app$/.test(h)) return "Base44";
  if (/(^|\.)v0\.(dev|app)$/.test(h) || /generated by v0/i.test(html)) return "v0";
  return null;
}

const decodeJwt = (t) => {
  try {
    const b = t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b + "=".repeat((4 - (b.length % 4)) % 4)), (c) => c.charCodeAt(0))));
  } catch {
    return null;
  }
};

// Reads at most `max` bytes, so a huge file can't use up the memory of the machine doing the check.
async function readCapped(r, max) {
  if (!r.body?.getReader) return (await r.text()).slice(0, max);
  const reader = r.body.getReader();
  const parts = [];
  let size = 0;
  while (size < max) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
    size += value.byteLength;
  }
  reader.cancel().catch(() => {});
  const all = new Uint8Array(Math.min(size, max));
  let at = 0;
  for (const p of parts) {
    const take = Math.min(p.byteLength, all.length - at);
    all.set(p.subarray(0, take), at);
    at += take;
    if (at >= all.length) break;
  }
  return new TextDecoder().decode(all);
}

const safeUrl = (u, base) => {
  try {
    return new URL(u, base);
  } catch {
    return null;
  }
};

// With `allowUrl` (the website passes its address rules), every address is checked first, and redirects are followed
// one hop at a time so each hop is checked too: a public page can't redirect the check to a private address.
async function get(url, { timeout = 15000, headers = {}, method = "GET", body = null, max = 8 * 1024 * 1024, fetcher = fetch, allowUrl = null } = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeout);
  try {
    let at = url;
    let r;
    for (let hop = 0; ; hop++) {
      if (allowUrl && !allowUrl(at)) return { status: 0, error: "blocked address", text: "" };
      r = await fetcher(at, { method, headers: { "user-agent": "greenlit (+https://greenlit.priberry.com)", ...headers }, ...(body != null && { body }), signal: ctl.signal, redirect: allowUrl ? "manual" : "follow" });
      const loc = allowUrl && r.status >= 300 && r.status < 400 ? r.headers?.get("location") : null;
      if (!loc) break;
      if (hop >= 5) return { status: 0, error: "too many redirects", text: "" };
      at = new URL(loc, at).href;
    }
    const text = method === "HEAD" ? "" : await readCapped(r, max);
    return { status: r.status, headers: r.headers, text, url: allowUrl ? at : r.url };
  } catch (e) {
    return { status: 0, error: e.name === "AbortError" ? "timed out" : e.message, text: "" };
  } finally {
    clearTimeout(t);
  }
}

// People often paste the link to their builder's editor or private preview, not the live app.
// Those pages are the builder's own (often a sign-in or upgrade screen), so say what to paste instead.
export function editorLink(u) {
  const h = u.hostname.toLowerCase();
  if (h === "lovable.dev" || h.endsWith(".lovable.dev")) return "That's your Lovable editor, not your app. In Lovable, click Publish (top right) and paste the address it gives you, like myapp.lovable.app.";
  if (/^(id-)?preview--/.test(h) || h.endsWith(".lovableproject.com")) return "That's a private preview link, which only you can open. In Lovable, click Publish and paste the published address, like myapp.lovable.app.";
  if (h === "bolt.new" || h.endsWith("stackblitz.com") || h.endsWith(".webcontainer.io") || h.endsWith(".webcontainer-api.io")) return "That's your Bolt editor, not your app. In Bolt, click Deploy and paste the address it gives you (it usually ends in .bolt.host or .netlify.app).";
  if (h === "v0.dev" || h === "v0.app" || h === "www.v0.dev" || h === "www.v0.app") return "That's your v0 chat, not your app. In v0, click Publish and paste the address it gives you (it ends in .vercel.app).";
  if (h === "replit.com" || h.endsWith(".replit.dev") || h.endsWith(".repl.co")) return "That's the Replit editor or a development link. In Replit, click Deploy and paste the address it gives you (it ends in .replit.app).";
  return null;
}

// What went wrong, in words a non-developer can act on. Shared by the web check and the CLI.
export function explainError(message) {
  const m = String(message);
  if (m.startsWith("editor link: ")) return m.slice(13);
  const code = Number((m.match(/\((\d{3})\)$/) || [])[1]);
  if (/^"(https?:\/\/)?(localhost(?=[:\/"])|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[::1\]|[\w-]+\.local\b)/i.test(m)) return "That address works only on your own computer or network. Greenlit grades the published app. To check before you publish, run npx greenlitlab scan in your project folder.";
  if (/look like a web address/.test(m)) return "That doesn't look like a web address. Try something like myapp.lovable.app.";
  if (/isn't a web page/.test(m)) return "That address isn't a web page. Enter the address people open to use your app.";
  if (code === 404) return "That address answered \"not found\". Check it's the live address of your app (open it in your browser first).";
  if (code === 530) return "Nothing answers at that address. Check the spelling, and that the app is published.";
  if (code === 401 || code === 403 || code === 429) return "That site turned the check away. It may be private, password-protected, or blocking automated visitors, so Greenlit can't grade it from here.";
  if (code >= 500) return `That site had an error of its own (${code}). Open it in your browser to see if it's up, then try again.`;
  if (/timed out/.test(m)) return "That site took too long to answer. Try again in a minute.";
  return "Couldn't reach that site. Check the spelling, and that the app is published.";
}

// A script belongs to the app if it's on the same site (static.myapp.com for myapp.com) or on a hosting CDN.
// Scripts on anyone else's site (Stripe, analytics) are that company's code, not the app's.
// Country domains with a second level (shop.co.uk, shop.ne.jp, shop.com.au): the owner's domain is three labels there.
// Listed per country, because "web" is a suffix in South Africa and an ordinary name in Germany (web.de).
const SECOND_LEVEL = {
  at: "co or ac gv", uk: "co org me ltd plc net sch ac gov nhs", jp: "co ne or go ac ad ed gr lg", au: "com net org edu gov asn id", nz: "co net org govt ac school geek gen kiwi maori",
  in: "co net org gen firm ind ac edu res gov nic", br: "com net org gov edu art", za: "co org net gov ac web", kr: "co ne or go re pe ac", cn: "com net org gov edu ac",
  tw: "com net org gov edu idv", hk: "com net org gov edu idv", sg: "com net org gov edu per", my: "com net org gov edu", id: "co or web ac go sch my net", th: "co or ac go in net",
  ph: "com net org gov edu", pk: "com net org gov edu", bd: "com net org gov edu ac", lk: "com net org gov edu", np: "com net org gov edu", il: "co org net ac gov muni",
  tr: "com net org gov edu gen web info biz", mx: "com net org gob edu", ar: "com net org gob edu", co: "com net org gov edu nom", pe: "com net org gob edu nom",
  ve: "com net org co gob edu web info", ec: "com net org gob edu fin info", uy: "com net org gub edu", ng: "com net org gov edu", ke: "co or ne go ac info me", gh: "com org gov edu",
  eg: "com net org gov edu", sa: "com net org gov edu med", ae: "co net org gov ac sch", ua: "com net org gov edu in co", pl: "com net org gov edu info biz waw", es: "com org nom gob edu",
  pt: "com org gov edu nome", gr: "com net org gov edu", cy: "com net org gov ac ltd biz", vn: "com net org gov edu info biz", fr: "gouv asso com", it: "gov edu",
};
const isSecondLevel = (label, tld) => (SECOND_LEVEL[tld] ? SECOND_LEVEL[tld].split(" ").includes(label) : tld.length === 2 && /^(co|com|org|net|gov|edu|ac)$/.test(label));
const siteKey = (host) => {
  const h = host.toLowerCase();
  // On a builder's shared address, each full name is a different owner.
  if (BUILDER_HOST.test(h)) return h;
  const parts = h.split(".");
  const short = parts.length > 2 && isSecondLevel(parts.at(-2), parts.at(-1));
  // www.gov.uk is the site of gov.uk itself, not a domain registered under it.
  if (short && parts.length === 3 && parts[0] === "www") return parts.slice(-2).join(".");
  return parts.slice(short ? -3 : -2).join(".");
};
const HOSTING_CDN = /(^|\.)(cloudfront\.net|azureedge\.net|b-cdn\.net|r2\.dev|fastly\.net|akamaized\.net|storage\.googleapis\.com)$|(^|\.)s3[.-][a-z0-9.-]*amazonaws\.com$/i;

// Paths to other scripts mentioned inside a script or page: imports of every form, and the lists of lazy-loaded
// pages that Vite and Next.js keep ("assets/Page-abc.js", "static/chunks/abc.js"). This is where most of an app's code is.
const SCRIPT_REF = /["'`]((?:\.{0,2}\/|assets\/|_next\/|static\/chunks\/)[\w@.~\/-]+\.m?js(?:\?[^"'`\s]*)?)["'`]/g;
const resolveRef = (ref, from, origin) => (/^(assets|_next)\//.test(ref) ? safeUrl(ref, `${origin}/`) : ref.startsWith("static/chunks/") ? safeUrl(`/_next/${ref}`, origin) : safeUrl(ref, from));

// Builders and hosts often answer an address with nothing on it with a normal-looking page and status 200.
const DEAD_PAGE = /<title[^>]*>[^<]*(?:(?:website|site|page|project|app|application|deployment)\s+(?:was\s+|is\s+)?not\s+found|\b404\b)[^<]*<\/title>/i;

// --- fix prompts ---------------------------------------------------------------------------------
// Written for someone who can't read the code: what to do by hand first (revoking a key is something
// no AI builder can do for you), then one prompt to paste into the builder's chat.
// The same words as scan-files.mjs; this file also runs on our site, so it doesn't import the scanner.
export const SERVICE_ROLE_STEPS =
  "In Supabase → Project Settings → API Keys, today: 1) create a new secret key and a publishable key; 2) put the secret key in your server's secrets, never in the code, and the publishable key in the app, and publish; 3) check that the app works; 4) switch off the old key. For an old-style key (it starts with eyJ) that means disabling the legacy keys, which turns off the old anon key too, so do steps 2 and 3 first; 5) for an old-style key, also open the JWT signing keys page: Migrate JWT secret, then Rotate keys, wait 1 hour 15 minutes so nobody is signed out, then revoke the old secret under Previously used, because anything that still trusts that secret can accept the leaked key. The leaked key works until these steps are done. If someone is using it now, do steps 4 and 5 at once, without the wait: your app is then down until step 2 is done, and everyone has to sign in again.";
const P = {
  secret: (label, revoke, env) => ({
    first: `Replace the leaked key today, because it is already public. Make a new one and give it only to your backend (in Supabase: Edge Functions → Secrets, named ${env}). Then revoke the old one straight away: ${revoke}. Whatever still uses the old one, your server included, stops until the change below is published. For a key anyone can copy, that is better than waiting.`,
    prompt: `My app has ${label.replace(/^A |^An /, "a ")} in its frontend code, so every visitor can download it. Remove that key from every frontend file. Move every call that uses it into a backend function (a Supabase Edge Function, or a server route if this app has a server) that reads the key from the secret ${env}, and have the frontend call that function instead. The function must check that the user is signed in before it does anything, and must never send the key back to the browser. If visitors who aren't signed in need it (a contact form, guest checkout, a public chat), don't ask for a sign-in: limit how often it can be called, check every input, and let it do only that one thing. When you're done, list every file you changed and confirm the key appears nowhere in the frontend.`,
  }),
  serviceRole: () => ({
    first: SERVICE_ROLE_STEPS,
    prompt: "My app has the Supabase service_role key in its frontend code. That key skips every security rule. Remove it from every frontend file; the browser must only ever use the publishable key (sb_publishable_…), read from an environment variable. Anything that really needs admin access goes into a Supabase Edge Function that reads the new secret key from its own secret and checks the signed-in user before acting. Also change every function that still reads SUPABASE_SERVICE_ROLE_KEY or SUPABASE_ANON_KEY: those hold the old keys, which I am about to switch off. Then list every table and its policies, tell me which tables are meant to be public or shared, and make sure Row Level Security is on for the rest, with policies so users reach only their own rows. List what you changed.",
  }),
  // A stranger can read a name for one of three reasons, and from outside they look the same: Row Level Security is off, a
  // policy lets everyone in, or it is a view, which has no policies of its own. Policies add up, so a new one closes nothing
  // while an old open one stays: list them first.
  rls: (table, personal) => {
    const id = `public."${String(table).replaceAll('"', '""')}"`;
    const name = String(table).replaceAll("'", "''");
    const step1 = `-- Step 1, on its own: list the policies it has. Drop each one that lets in more people than it should
-- (drop policy "its name" on the table), or it stays open after step 2. Keep any marked RESTRICTIVE: they only tighten access.
select policyname, permissive, cmd, roles, qual, with_check from pg_policies where schemaname = 'public' and tablename = '${name}';

-- Step 2. If you see an error, nothing in this step was changed. An error that says it is not a table means it is a view:
-- a view has no policies, so recreate it with (security_invoker = true), or revoke select on it from anon and authenticated.
alter table ${id} enable row level security;`;
    const start = `In my Supabase database, anyone on the internet can read "${table}" using the public anon key.`;
    const list = `Before you change anything, list the screens and forms that read or write "${table}", including sign-up and admin, and keep them working. Check whether it is a table or a view. If it is a view, it has no policies of its own: recreate it with (security_invoker = true) so its tables' policies apply, or take select on it away from anon and authenticated. If it is a table, list every policy it already has and show me the list, because a new policy closes nothing while an old open one stays.`;
    const drop = `drop or rewrite each policy that lets strangers, or every signed-in user, reach rows that aren't theirs. Keep those limited to the row's owner or an admin, and any marked restrictive, which only tighten access`;
    const end = `Look for views that read from "${table}" too, because an ordinary view skips its policies. Never turn Row Level Security off. Don't let users set their own role, plan, credits, balance or payments, when they add a row or change one: only the server should write those. When you're done, check what "${table}" returns without signing in, and signed in as a second test user, tell me both, and show me the SQL you ran.`;
    return {
      first: null,
      prompt: personal
        ? `${start} ${list} Then ${drop}. Turn on Row Level Security for "${table}" if it is off, and add policies so a signed-in user can read and change only their own rows: compare auth.uid() with the column that stores the owner's user id (if there is no such column, add user_id uuid references auth.users default auth.uid(), and fill it for existing rows). If a form adds rows without signing in, make sure one policy allows only adding them, and that the form doesn't read the new row back. If some rows really must be public, add a separate read-only policy for just those rows and tell me which. ${end}`
        : `${start} First tell me in one sentence whether this app needs strangers to read "${table}" (a public product list or blog does; anything about specific users doesn't). ${list} If it should be public: turn on Row Level Security for "${table}" if it is off, keep one policy that lets everyone read it, and drop or rewrite each one that lets anyone but a signed-in admin or the row's owner insert, update or delete, so strangers can look but never change it. If it shouldn't be public: ${drop}, turn on Row Level Security if it is off, and let a signed-in user reach only their own rows (auth.uid() = the owner column). ${end}`,
      sql: personal
        ? `${step1}
-- This stops with an error, and changes nothing, while a policy still lets everyone read the table.
do $$ begin if exists (select from pg_policies where schemaname = 'public' and tablename = '${name}' and permissive = 'PERMISSIVE'
  and cmd in ('SELECT', 'ALL') and qual = 'true' and roles && '{public,anon,authenticated}') then
  raise exception 'A policy still lets everyone read this table. Do step 1 first.'; end if; end $$;
-- Change user_id to the column that holds the owner's id.
create policy "Read own rows" on ${id} for select to authenticated using ((select auth.uid()) = user_id);
-- Leave the next line out if the table holds a role, plan, credits, balance or payments: only your server should add those.
create policy "Add own rows" on ${id} for insert to authenticated with check ((select auth.uid()) = user_id);
-- Nobody can edit or delete rows yet, except your server. Add policies for that only if the app needs them.`
        : `${step1}
-- Only if everyone should be able to read it, and it has no such policy yet:
create policy "Anyone can read" on ${id} for select using (true);`,
    };
  },
  rtdb: () => ({
    first: null,
    prompt: 'Anyone on the internet can read my Firebase Realtime Database. Rewrite the database rules so nothing is readable or writable without signing in, and each user can only reach their own data, for example under /users/$uid with ".read": "auth.uid === $uid" and ".write": "auth.uid === $uid". Remove any ".read" or ".write" higher up that lets more people in, because a rule further down can\'t take that back. If records aren\'t stored under the user\'s id, check newData when one is created and don\'t let its owner change. Where the app lists such records, allow only a query for the user\'s own and change the app to ask that way. If several people share a record (a chat, a team), check its list of members instead of one owner. Don\'t let users write their own role, plan, credits or balance: keep those in a separate path users can\'t write and change the app to read them there, because a ".write" of false under /users/$uid does nothing. Keep public only what truly must be public, and tell me which paths those are. Show me the final rules.',
  }),
  firestore: (coll) => ({
    first: null,
    prompt: `Anyone on the internet can read the Firestore collection "${coll}". Rewrite my Firestore security rules so "${coll}" (and every other collection) is closed by default, and a signed-in user can only read and write documents they own, for example match /${coll}/{id} { allow read, delete: if request.auth != null && request.auth.uid == resource.data.userId; allow create: if request.auth != null && request.auth.uid == request.resource.data.userId; allow update: if request.auth != null && request.auth.uid == resource.data.userId && request.resource.data.userId == resource.data.userId; }. Adjust the owner field to whatever this app uses. Where the document's id is the user's id, compare request.auth.uid == id instead of a field. If several people share a document (a chat, a team), check its list of members instead of one owner, and write rules for its subcollections too: a rule for a document doesn't cover them. Tell me about documents with no owner field: nobody could reach them. Keep collections that visitors must see readable, and tell me which. Remove any other rule that also matches these documents and lets more people in: one rule that allows is enough. Where the app lists documents, it must ask only for the ones the user may read, for example where("userId", "==", their id), or where("members", "array-contains", their id) for shared ones, or the list is refused. Don't let users set their own role, plan, credits or balance. Show me the final rules.`,
  }),
  signup: () => ({
    first: "First connect your own email service (SMTP) in Supabase's Authentication settings and send yourself a test. Without one, Supabase only delivers confirmation emails to people in your own team, so nobody else could finish signing up. Then, in Supabase → Authentication → Sign In / Providers → Email: turn on \"Confirm email\". If only people you invite should get in, turn off \"Allow new users to sign up\" too.",
    prompt: "In my Supabase project, anyone can create an account with any email address without confirming it. Find every Row Level Security policy that only checks that a user is signed in (for example `to authenticated using (true)`, or `auth.role() = 'authenticated'`), because to a stranger those are open. Rewrite each one that covers people's data, so a user reaches only their own rows (auth.uid() = user_id), or only rows they were given access to. Leave tables that every member is meant to read, such as a list of courses, and list those for me. List each policy you changed, and show me the SQL.",
  }),
  storage: (bucket) => ({
    first: null,
    prompt: `In my Supabase project, anyone on the internet can list the files in the storage bucket "${bucket}". First tell me what the bucket holds. If everything in it is meant for everyone (product photos, avatars), leave it public, only remove the policies that let strangers list it, and stop there. If it holds anything private and is public, make it private (public = false) and use createSignedUrl with a short expiry in the app: policies alone don't stop downloads by link. If the app saved public links in the database, save the file's path instead and make the link when it is shown. Drop each storage.objects policy that lets everyone, or every signed-in user, reach its files (while one is there, a new one closes nothing; if it also serves other buckets, narrow it to those instead, or their files disappear too). Then add policies so users read, and where the app needs it upload, replace and delete, only their own files (for example, store files under a folder named after auth.uid() and check (storage.foldername(name))[1] = auth.uid()::text). First look at the paths my app uploads to: a rule for each user's own folder hides every file stored under any other path, old ones included. If the paths are different, write the rule to fit them, or plan how to move the files. If some files must be public, keep them in a separate public bucket and tell me which. Show me the SQL and the changes to the app.`,
  }),
  envFile: (path) => ({
    first: `Assume every key in ${path} is public: revoke and replace each one in the dashboard of the service it belongs to.`,
    prompt: `My live site serves the file ${path} to anyone who asks for it. Make sure ${path} is never deployed: add it to .gitignore and to the host's ignore settings, move its values into the host's environment variable settings, redeploy, and confirm that opening ${path} on the live site now returns "not found".`,
  }),
  gitDir: () => ({
    first: "Assume anyone can now download your whole code history, including any key ever committed: revoke and replace those keys.",
    prompt: "My live site serves its .git folder, so anyone can download my whole code history. Change the deployment so the .git folder is never uploaded or served (deploy only the build output folder), redeploy, and confirm that opening /.git/config on the live site returns \"not found\".",
  }),
  nextHole: (major) => ({
    first: null,
    prompt: `My live app runs a version of Next.js with a critical security hole (CVE-2025-55182, also called React2Shell). Update Next.js to the newest ${major} version (for example: npm install next@${major}), update eslint-config-next to the same version if I use it, and keep only one lockfile. Run the build and fix anything that breaks, then show me the version it now uses. Remind me to publish the new version, and then to replace every secret key this app uses, because a stranger could have read them before the update. Don't print any key.`,
  }),
  nextNewer: (major, old) => ({
    first: null,
    prompt: `My live app runs a version of Next.js that is missing critical security fixes (https://greenlit.priberry.com/guides/vulnerable-nextjs/). ${old ? "Move it to the newest Next.js 15, following the official upgrade guide on nextjs.org, one major version at a time" : `Update Next.js to the newest ${major} version (for example: npm install next@${major})`}, and update eslint-config-next to the same version if I use it. Run the build and fix anything that breaks, then show me the version it now uses: it has to be at least 15.5.28 or 16.4.1. Remind me to publish the new version.`,
  }),
  framing: () => ({
    first: null,
    prompt: "Any other website can show my app inside a hidden frame and trick my users into clicking things (clickjacking). Add the response header `Content-Security-Policy: frame-ancestors 'self'` (or `X-Frame-Options: DENY`) in my host's header settings, redeploy, and confirm the header is there. If this host doesn't let me set response headers, say so plainly instead of adding a meta tag, because a meta tag can't do this. Then tell me what my options are.",
  }),
  dbCheck: (db) =>
    db === "Supabase"
      ? "Check my Supabase database and change nothing yet. For every table, tell me whether Row Level Security is on, and which policies let someone read or change rows without signing in, or read rows that aren't theirs. Do the same for my storage buckets. Also tell me whether anyone can sign up without confirming their email. End with a plain list of what is open to strangers, worst first."
      : "Check my Firebase security rules and change nothing yet. For Firestore, Realtime Database and Storage, tell me which paths someone can read or change without signing in, or read when the data isn't theirs. End with a plain list of what is open to strangers, worst first.",
  fnCheck: (names) => `My app calls these backend functions: ${names.join(", ")}. Check each one and change nothing yet. For every function tell me: does it check that the caller is signed in, does it check that the caller is allowed to act on the record it touches, and could a stranger call it directly and cost me money or change data? Then fix every function that fails, and show me what you changed.`,
  localhost: (u) => ({ first: null, prompt: `My live app still points at ${u}, which only exists on a developer's computer, so that part can't work for real visitors. Find every place the app uses a localhost or 127.0.0.1 address and replace it with the live address, read from an environment variable. Then tell me each file you changed.` }),
  mixed: () => ({ first: null, prompt: "My live app loads a script, style or frame over plain http:// from a page served over https://. Browsers block that. Change every such address to https://, or host the file with the app, and tell me what you changed." }),
  testPayments: () => ({ first: "In Stripe, switch to live mode and copy your live publishable key (pk_live_…). Add your live secret key and webhook secret to your backend's secrets, never to the frontend.", prompt: "My live app uses a Stripe test key (pk_test_), so real customers can't pay. Switch the frontend to read the live publishable key from an environment variable, make sure the backend uses the live secret key and the live webhook signing secret from its secrets, and check that the webhook is registered for the live address. Find every Stripe price, product and coupon id in the code and every saved customer id in the database: ones made in test mode don't exist in live mode, so list which I must create again, and don't reuse test customer ids. Tell me what you changed and what I still need to do in the Stripe dashboard." }),
  title: (t) => ({ first: null, prompt: `My app's page title is still the default "${t}". Set a real title and description for the app in index.html (or the page metadata), plus the Open Graph title, description and image, so shared links look right.` }),
  noindex: () => ({ first: null, prompt: "My live app tells search engines not to list it (a robots noindex tag or header). If this app should be found on Google, remove that tag from the live build only. If it's meant to stay private, leave it and tell me." }),
  aiDirect: () => ({ first: null, prompt: "My app's browser code calls an AI provider's API directly. That only works if the secret key is in the browser, where anyone can copy it and spend my money. Move every AI call into a backend function that reads the key from a secret, checks the user is signed in, and limits how many calls each user can make per day. If visitors who aren't signed in need it (a public chat), skip the sign-in, and limit how many calls one address and the whole app can make per day. Remove the provider's key from the frontend. List what you changed." }),
  testSender: () => ({ first: "In your email provider (for example Resend), add and verify your own domain, then choose a sender such as hello@yourdomain.", prompt: "My app sends email from a test address (onboarding@resend.dev), which only delivers to my own inbox. Change the sender to an address on my verified domain, read from an environment variable, and tell me which DNS records I must add for that domain." }),
  cookie: (name) => ({ first: null, prompt: `My app sets the cookie "${name}" without the Secure and HttpOnly flags, so it can leak over plain http or be read by any script on the page. Set Secure, HttpOnly and SameSite=Lax on every sign-in or session cookie my server sets, and tell me where you changed it. Leave cookies that the page's own sign-in code has to read, such as Supabase's (sb-…-auth-token), without HttpOnly, or people are signed out.` }),
  httpsRedirect: () => ({ first: null, prompt: "My app answers on plain http:// without sending visitors to https://. Turn on \"always use HTTPS\" (a permanent redirect from http to https) in my host's settings, and add the header Strict-Transport-Security: max-age=31536000. Tell me exactly where that setting is for my host." }),
  cors: () => ({ first: null, prompt: "My app tells browsers that any website may read its responses with the visitor's login attached (it repeats back whatever Origin it is sent and allows credentials). Change the CORS settings to allow only my own site's address, never a repeated-back origin together with credentials, and show me the new settings." }),
  dmarc: (domain) => ({ first: `Add a TXT record at _dmarc.${domain} with the value: v=DMARC1; p=none; rua=mailto:you@${domain} (use an inbox you read). Your domain provider's DNS page is where this goes.`, prompt: `My domain ${domain} has no DMARC record, so anyone can send email pretending to be me, and Gmail and Outlook trust my real emails less. Tell me, step by step for my DNS provider, how to add a DMARC record starting with p=none, and how to check that my sign-up and password-reset emails pass SPF and DKIM before I tighten it to p=quarantine.` }),
  spf: (domain) => ({ first: null, prompt: `The SPF record for my domain ${domain} is broken (there must be exactly one, and it must not end in +all). Tell me which services send email for my app, write one correct SPF record that covers them and ends in ~all, and tell me exactly what to change at my DNS provider.` }),
  sourceMaps: () => ({
    first: null,
    prompt: "My production build publishes source maps, so anyone can read my app's original source code. Turn them off for production builds only (for Vite: build.sourcemap = false in vite.config), rebuild and redeploy. Don't change anything else.",
  }),
  csp: (origins) => ({
    first: null,
    prompt: `My app has no Content-Security-Policy. Add one as a <meta http-equiv="Content-Security-Policy"> tag in index.html (or as a response header if this host supports headers). Allow scripts, styles and fonts only from my own site and the services this app really uses${origins.length ? `, including ${origins.join(", ")}` : ""}, and allow connect-src for my backend and APIs. Then test every page and fix anything the policy blocks, without loosening it to allow everything.`,
  }),
};

// --- the check -----------------------------------------------------------------------------------
export async function siteScan(target, { mine = false, fetcher = fetch, allowUrl = null, maxScripts = 400, maxBytes = 8 * 1024 * 1024, maxTotalBytes = 200 * 1024 * 1024, deadlineMs = 120000, scriptTimeoutMs = 15000, pageTimeoutMs = 15000, tailMs = 20000, httpProbe = null, wantPage = false, wantPlan = false } = {}) {
  const deadline = Date.now() + deadlineMs;
  const fetchOpts = (o = {}) => ({ max: maxBytes, ...o, fetcher, allowUrl });
  const url = safeUrl(/^https?:\/\//i.test(String(target).trim()) ? String(target).trim() : `https://${String(target).trim()}`);
  if (!url || !/^https?:$/.test(url.protocol) || !url.hostname.includes(".")) throw new Error(`"${target}" doesn't look like a web address`);
  const editor = editorLink(url);
  if (editor) throw new Error(`editor link: ${editor}`);
  const findings = [];
  const add = (f) => findings.push(f);

  const page = await get(url.href, fetchOpts({ timeout: pageTimeoutMs }));
  if (!page.status || page.status >= 400) throw new Error(`could not load ${url.href} (${page.error || page.status})`);
  const pageType = page.headers?.get("content-type") || "";
  if (pageType && !/html/i.test(pageType)) throw new Error(`${url.href} isn't a web page`);
  if (DEAD_PAGE.test(page.text)) throw new Error(`could not load ${url.href} (404)`);
  const pageUrl = page.url || url.href;
  const origin = new URL(pageUrl).origin;
  const site = siteKey(new URL(origin).hostname);
  const builder = detectBuilder(new URL(origin).host, page.text);
  const isOwn = (href) => {
    const u = new URL(href);
    // Only the usual web ports: a page must not be able to point the check at another service on its domain.
    if (u.port && u.port !== new URL(origin).port) return false;
    return siteKey(u.hostname) === site || HOSTING_CDN.test(u.hostname);
  };

  // Every script that belongs to the app: the ones the page loads, then whatever those mention, until none are left.
  const srcs = new Set();
  const collect = (text, base) => {
    for (const m of text.matchAll(SCRIPT_REF)) {
      const u = resolveRef(m[1], base, origin);
      if (u && /^https?:$/.test(u.protocol)) srcs.add(u.href);
    }
  };
  for (const m of page.text.matchAll(/<script[^<>]+src=["']([^"']+)["']/gi)) safeUrl(m[1], pageUrl) && srcs.add(safeUrl(m[1], pageUrl).href);
  for (const m of page.text.matchAll(/<link[^<>]+href=["']([^"']+\.m?js(?:\?[^"']*)?)["']/gi)) safeUrl(m[1], pageUrl) && srcs.add(safeUrl(m[1], pageUrl).href);
  collect(page.text, pageUrl);

  const bundles = [{ where: "the page itself", text: page.text }];
  const seen = new Set();
  let total = page.text.length;
  let stopped = false;
  let cut = 0;
  let fetched = 0;
  const retried = new Set();
  const failed = new Set();
  for (;;) {
    const waiting = [...srcs].filter((src) => !seen.has(src) && isOwn(src));
    if (!waiting.length) break;
    const room = maxScripts - fetched;
    if (room <= 0 || total >= maxTotalBytes || Date.now() > deadline) {
      stopped = true;
      break;
    }
    // Six at a time.
    const batch = waiting.slice(0, Math.min(6, room));
    for (const src of batch) seen.add(src);
    fetched += batch.length;
    const got = await Promise.all(batch.map((src) => get(src, fetchOpts({ timeout: scriptTimeoutMs })).then((r) => ({ src, r }))));
    for (const { src, r } of got) {
      // A file that wouldn't load isn't the same as a file that doesn't exist: try once more, then count it as unread.
      if (r.status === 0 || r.status === 429 || r.status >= 500) {
        if (retried.has(src)) failed.add(src);
        else {
          retried.add(src);
          seen.delete(src);
        }
        continue;
      }
      // Many hosts answer a missing file with the home page; that isn't a script.
      if (r.status !== 200 || /text\/html/i.test(r.headers?.get("content-type") || "")) continue;
      if (r.text.length >= maxBytes) cut++;
      total += r.text.length;
      bundles.push({ where: new URL(src).pathname, text: r.text, url: src });
      collect(r.text, src);
    }
  }
  const unread = [...srcs].filter((src) => !seen.has(src) && isOwn(src)).length + failed.size;
  const scriptTags = [...page.text.matchAll(/<script[^<>]+src=["']([^"']+)["']/gi)].map((m) => safeUrl(m[1], pageUrl)).filter((u) => u && /^https?:$/.test(u.protocol));
  const elsewhere = scriptTags.filter((u) => !isOwn(u.href)).length;
  // The page has scripts, but all of them live on another site, so its real code was never read.
  const noCodeRead = bundles.length === 1 && elsewhere > 0;

  let mapTries = 0;
  const supabaseUrls = new Map();
  const supabaseRefs = new Set();
  let supabase = null;
  let firebase = null;
  const keysSeen = new Set();
  const thirdParty = new Set();
  for (const b of bundles) {
    for (const m of b.text.matchAll(/https:\/\/([a-z0-9-]+\.)+[a-z]{2,}/gi)) {
      const o = safeUrl(m[0])?.origin;
      if (!o) continue;
      if (o !== origin && /supabase\.co|firebase|googleapis|stripe\.com|clerk|posthog|sentry|vercel/.test(o)) thirdParty.add(o.replace(/^https:\/\/[a-z0-9]{20}\.supabase\.co$/, "https://*.supabase.co"));
    }
    for (const [re, id, title, why, revoke, env] of SECRETS) {
      // The first match that isn't an example value.
      const m = [...b.text.matchAll(new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`))].find((x) => looksReal(x[0], id));
      if (m && !keysSeen.has(m[0])) {
        keysSeen.add(m[0]);
        add({ id: `secret:${id}`, severity: "critical", where: b.where, title: `${title} is in code every visitor downloads`, why: `${why} Found: ${m[0].slice(0, 8)}…`, fix: "Revoke this key now, make a new one, and call that service only from your backend (an edge function or server route), never from the browser.", ...P.secret(title, revoke, env) });
      }
    }
    for (const t of findJwts(b.text)) {
      const p = decodeJwt(t);
      if (!p) continue;
      if (p.role === "service_role" && !keysSeen.has(t)) {
        keysSeen.add(t);
        add({ id: "supabase:service_role", severity: "critical", where: b.where, title: "Your Supabase service_role key is in the browser code", why: "This key skips every security rule: anyone can read, change and delete all of your data and users.", fix: "Replace it in Supabase (Project Settings → API Keys) and use the new one only on a server. The browser should only ever have the publishable key.", ...P.serviceRole() });
      }
      if (p.role === "anon" && p.iss === "supabase") {
        if (p.ref) supabaseRefs.add(p.ref);
        // The first key found is the app's own: the page and its main script come first. Later ones are leftovers.
        if (!supabase?.anon) supabase = { ...(supabase || {}), anon: t, ref: p.ref };
      }
    }
    const pk = b.text.match(/sb_publishable_[0-9A-Za-z_-]{20,}/);
    if (pk) supabase = { ...(supabase || {}), anon: supabase?.anon || pk[0] };
    for (const m of b.text.matchAll(SUPABASE_URL)) supabaseUrls.set(m[1], m[0]);
    const fp = b.text.match(FB_PROJECT);
    if (fp && /firebase/i.test(b.text)) {
      firebase = { ...(firebase || {}), project: fp[1] };
      const db = b.text.match(FB_DB);
      if (db) firebase.db = db[1];
      const k = b.text.match(FB_KEY);
      if (k) firebase.key = k[1];
    }
    const sm = b.url && b.text.match(/sourceMappingURL=([^\s'"]+\.map)/);
    const mapUrl = sm && safeUrl(sm[1], b.url)?.href;
    // A few tries are enough: an app either publishes its maps or it doesn't.
    if (mapUrl && isOwn(mapUrl) && mapTries < 3 && !findings.some((f) => f.id === "sourcemaps")) {
      mapTries++;
      // Check what comes back: hosts that answer every missing file with the home page would look "public" otherwise.
      const r = await get(mapUrl, fetchOpts({ max: 4096, timeout: 3000 }));
      if (r.status === 200 && /^\s*\{[\s\S]*"(version|mappings|sources)"/.test(r.text))
        add({ id: "sourcemaps", severity: "medium", where: new URL(mapUrl).pathname, title: "Source maps are public", why: "Anyone can read your app's original source code, including comments and any logic you assumed was hidden.", fix: "Turn off source maps in production builds (for Vite: build.sourcemap = false).", ...P.sourceMaps() });
    }
  }

  // The version itself isn't shown: the owner doesn't need it for the fix, and nobody else should get it from us.
  const nextBundle = bundles.find((b) => isAffected(appRouterVersion(b.text)));
  if (nextBundle) {
    const major = appRouterVersion(nextBundle.text).split(".")[0];
    const server = hasNextServer(page.headers);
    const hole = "The hole was made public on 3 December 2025 (CVE-2025-55182, also called React2Shell). Attackers have used it widely.";
    add({
      id: "next:critical-hole",
      severity: server ? "critical" : "medium",
      where: nextBundle.where,
      title: server ? "Your Next.js version has a critical security hole" : "Your app was built with a Next.js version that has a critical security hole",
      why: server
        ? `With one request and no login, a stranger may be able to run their own code on your server and read your secret keys and data. ${hole} Some hosts block the known attacks, but only an update closes the hole. Greenlit read the version your app states; it didn't try the hole.`
        : `${hole} It lets a stranger run code on a Next.js server. Greenlit couldn't tell whether your app has one, or is only plain files, which this hole doesn't affect. Update either way.`,
      fix: `Update Next.js to the newest ${major} version, publish, then replace your secret keys.`,
      ...P.nextHole(major),
    });
  } else if (hasNextServer(page.headers) && /["'\s,(]\/_next\/image\?url=/.test(page.text)) {
    // Only with an image on the page that Next.js resizes: 511 of 558 AI-built apps we read have that turned off.
    const behind = bundles.find((b) => hasNewerHole(appRouterVersion(b.text)));
    if (behind) {
      const old = /^1[0-4]\./.test(appRouterVersion(behind.text));
      const major = old ? "15" : appRouterVersion(behind.text).split(".")[0];
      add({
        id: "next:newer-holes",
        severity: "low",
        where: behind.where,
        title: "Your Next.js version is missing critical security fixes",
        why: "Critical holes fixed in 2026 can let a stranger run code on a server that resizes images for Next.js, and your page uses that feature. Whether they reach your app depends on where it's hosted, which Greenlit can't judge. It read the version your app states; it didn't try anything.",
        fix: old ? "Move to Next.js 15, test your app, then publish. Older versions had no release with all the fixes on 26 December 2026." : `Update Next.js to the newest ${major} version, then publish.`,
        ...P.nextNewer(major, old),
      });
    }
  }

  // Code can mention more than one Supabase project (an old one, a demo). The public key names the real one.
  if (supabaseUrls.size) {
    supabase = supabase || {};
    const ref = supabase.ref && (supabaseUrls.has(supabase.ref) || supabase.anon?.startsWith("eyJ")) ? supabase.ref : [...supabaseUrls.keys()][0];
    supabase.url = supabaseUrls.get(ref) || `https://${ref}.supabase.co`;
    supabase.ref = ref;
  }
  for (const ref of supabaseUrls.keys()) supabaseRefs.add(ref);
  if (supabase?.url && supabaseRefs.size > 1)
    add({ id: "db:several-projects", severity: "info", where: "Supabase", title: `Your code mentions ${supabaseRefs.size} Supabase projects`, why: `Greenlit looked at the one whose key comes first in your code (${supabase.ref}). The others (${[...supabaseRefs].filter((r) => r !== supabase.ref).slice(0, 4).join(", ")}) weren't checked. If one of them is the live database, this result doesn't cover it.`, fix: "Remove old project addresses and keys from the app, then check again.", first: null, prompt: null });
  const database = supabase?.url && supabase.anon ? "Supabase" : firebase?.project ? "Firebase" : null;
  if (database && !mine)
    add({ id: "db:skipped", severity: "info", where: database, title: `Your ${database} database wasn't checked`, why: `This app uses ${database}. Greenlit can check which of its data anyone on the internet can read, but only for an app you own: on greenlit.priberry.com after adding a tag, or on your own computer, for an app you own.`, fix: `Run \`npx greenlitlab ${url.host} --mine\` if this is your app.`, first: null, prompt: null, checkPrompt: P.dbCheck(database) });
  if (unread || cut)
    add({ id: "coverage:partial", severity: "info", where: "your app's scripts", title: unread ? `${unread} of this app's scripts weren't read` : "Some of this app's scripts were too big to read to the end", why: `Greenlit read ${bundles.length - 1} scripts, but couldn't get through the rest in one check. A problem in those wouldn't show up here.`, fix: `Run \`npx greenlitlab ${url.host}\` on your computer, which reads them all.`, first: null, prompt: null });
  if (noCodeRead)
    add({ id: "coverage:none", severity: "info", where: "your app's scripts", title: "This app's code wasn't read", why: `All ${elsewhere} of its scripts load from other sites, and Greenlit can't tell which of them are yours. Only the page itself and its settings were checked.`, fix: "If your app loads its code from a site of its own, check that site's address too.", first: null, prompt: null });

  // Supabase: with the public anon key, which tables can anyone read?
  let tables = null;
  // The owner asked for the database checks: say so when there was nothing to run them on, or an A reads as "database fine".
  if (mine && !supabase && !firebase && !noCodeRead)
    add({ id: "coverage:no-database", severity: "info", where: "your app's scripts", title: "No database was checked", why: "The code your app sends to visitors names no Supabase or Firebase project, so there was nothing to test. That's normal when only your server talks to the database, or when it's another kind of database.", fix: "If your app keeps data, run npx greenlitlab scan in its project folder: it reads the database rules in your files." });
  let tablesTested = 0;
  let dbBlind = false;
  let tablesListed = false;
  let tablesUntested = 0;
  let keyRejected = false;
  // Database functions the app calls. Listed for the owner, never called: calling one runs it.
  const functions = new Set();
  const bucketsInCode = new Set();
  if (supabase)
    for (const b of bundles) {
      for (const m of b.text.matchAll(RPC_REF)) functions.add(m[1] || m[2]);
      for (const m of b.text.matchAll(BUCKET_REF)) bucketsInCode.add(m[1]);
    }
  const edge = new Set();
  if (supabase) for (const b of bundles) for (const m of b.text.matchAll(EDGE_REF)) edge.add(m[1] || m[2]);
  const called = [...new Set([...edge, ...functions])];
  if (called.length)
    add({ id: "supabase:functions", severity: "info", where: "Supabase functions", title: `Your app calls ${called.length} backend function${called.length > 1 ? "s" : ""} that Greenlit can't test`, why: `${called.slice(0, 12).join(", ")}${called.length > 12 ? " and more" : ""}. A function that doesn't check who is calling it is open to everyone, and that is how some of the largest leaks from AI-built apps happened. Greenlit lists them and never calls them, because calling one runs it.`, fix: "Have your builder check each function (the prompt below), or open Supabase → Advisors → Security Advisor.", first: null, prompt: null, checkPrompt: P.fnCheck(called.slice(0, 30)) });
  // Signs of Supabase, but not both its address and its public key: nothing can be tested.
  const supabasePartial = Boolean(supabase && !(supabase.url && supabase.anon) && !firebase?.project);
  if (supabasePartial)
    add({ id: "db:not-found", severity: "info", where: "Supabase", title: "This app seems to use Supabase, but its database wasn't checked", why: "Greenlit found signs of Supabase but not both its address and its public key in the code it read, so it couldn't test anything. The app may reach its database through its own server, which is the safer design, or the key may be in code that wasn't read.", fix: "Open Supabase → Advisors → Security Advisor: it lists every table and function that strangers can reach.", first: null, prompt: null, checkPrompt: P.dbCheck("Supabase") });
  // The database checks live in dbScan below, so the website can run them in rounds (see functions/api/owner.js).
  let firebaseOpen = null;
  const plan = dbPlan({ origin, supabase, firebase, bundles, bucketsInCode });
  if (mine) {
    const d = await dbScan(plan, { fetcher, maxBytes });
    for (const f of d.findings) add(f);
    ({ tables, tablesTested, dbBlind, tablesListed, tablesUntested, keyRejected, firebaseOpen } = d.stats);
  }

  // --- launch basics: things that stop a live app working, read from what was already downloaded ---
  const hostName = new URL(origin).hostname;
  const isLocal = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(hostName);
  const secure = origin.startsWith("https:");
  const scripts = bundles.slice(1);
  const inScripts = (re) => scripts.map((b) => b.text.match(re)).find(Boolean);
  // Only what the page loads or submits to: scripts, styles, frames, images and forms. A plain link loads nothing.
  const loaded = [...page.text.matchAll(/<(?:script|img|iframe|source|embed)\b[^<>]*?\bsrc=["']([^"']+)["']|<form\b[^<>]*?\baction=["']([^"']+)["']|<link\b(?=[^<>]*\brel=["']?(?:stylesheet|preload|modulepreload|icon|manifest)\b)[^<>]*?\bhref=["']([^"']+)["']/gi)].map((m) => m[1] || m[2] || m[3]);
  if (!isLocal) {
    const inPage = loaded.find((u) => /^https?:\/\/(?:localhost|127\.0\.0\.1)(?=[:\/]|$)/i.test(u));
    // A bare http://localhost:3000 in a list is usually an allow-list (Lovable's own preview code has one), so only an address
    // with a path, or one used as a fallback or an API base, counts.
    const inCode = scripts
      .flatMap((b) => [...b.text.matchAll(/["'`](https?:\/\/(?:localhost|127\.0\.0\.1):(\d{2,5})(\/[A-Za-z0-9_][^"'`\s]{0,80})?)["'`]/g)].map((m) => ({ m, before: b.text.slice(Math.max(0, m.index - 40), m.index) })))
      .find(({ m, before }) => !["9999", "4317", "4318", "8969"].includes(m[2]) && (m[3] || /(?:fetch\(|axios\.\w+\(|baseURL\s*:|(?:api|base|server|backend)\w*\s*[:=]|\|\||\?\?)\s*$/i.test(before)))?.m;
    if (inPage) add({ id: "launch:localhost", severity: "high", where: "the page itself", title: "Your live app loads from an address that only works on a developer's computer", why: `The page points at ${inPage.slice(0, 80)}. Visitors' browsers can't reach that, so this part of the app is broken for everyone but its builder.`, fix: "Replace localhost addresses with the live address.", ...P.localhost(inPage.slice(0, 80)) });
    else if (inCode) add({ id: "launch:localhost", severity: "low", where: "your app's scripts", title: "Your app's code mentions a developer-only address", why: `The code contains ${inCode[1].slice(0, 80)}. If the live app ever uses it, that part won't work for visitors. It may only be a fallback, so check it.`, fix: "Make sure the live app never falls back to a localhost address.", ...P.localhost(inCode[1].slice(0, 80)) });
  }
  if (secure && loaded.some((u) => /^http:\/\/(?!localhost|127\.)/i.test(u)))
    add({ id: "launch:mixed", severity: "medium", where: "the page itself", title: "The page loads something over plain http", why: "Browsers block scripts, styles and frames loaded over http:// on an https:// page, so part of your app may silently not load.", fix: "Change the address to https://.", ...P.mixed() });
  const allCode = [page.text, ...scripts.map((b) => b.text)];
  if (allCode.some((t) => /\bpk_test_[0-9A-Za-z]{20,}/.test(t)) && !allCode.some((t) => /\bpk_live_[0-9A-Za-z]{20,}/.test(t)))
    add({ id: "launch:test-payments", severity: "medium", where: "your app's scripts", title: "Payments are still in test mode", why: "The app ships a Stripe test key (pk_test_) and no live key. Real customers can't pay you until it uses live keys.", fix: "Switch to your live Stripe keys.", ...P.testPayments() });
  const title = (page.text.match(/<title[^>]*>([^<]{0,120})<\/title>/i) || [])[1];
  if (title && DEFAULT_TITLE.test(title))
    add({ id: "launch:default-title", severity: "low", where: "the page itself", title: `Your app still has its default title, "${title.trim()}"`, why: "This is what shows in the browser tab, in Google and when someone shares your link.", fix: "Give the app a real title and description.", ...P.title(title.trim()) });
  if (/<meta[^<>]+name=["']robots["'][^<>]+content=["'][^"']*noindex/i.test(page.text) || /noindex/i.test(page.headers?.get("x-robots-tag") || ""))
    add({ id: "launch:noindex", severity: "low", where: "the page itself", title: "Your app tells Google not to list it", why: "A \"noindex\" setting is on. That's right for a private tool, and a problem if you want people to find the app by searching.", fix: "Remove the noindex setting if the app should be found.", ...P.noindex() });
  if (inScripts(AI_DIRECT))
    add({ id: "launch:ai-direct", severity: "low", where: "your app's scripts", title: "Your app seems to call an AI provider straight from the browser", why: "Calls made from the browser need the secret key in the browser, where anyone can copy it and run up your bill. If these calls really go through your own backend, this is fine.", fix: "Send AI calls through a backend function that checks the user and limits use.", ...P.aiDirect() });
  if (allCode.some((t) => /onboarding@resend\.dev/i.test(t)))
    add({ id: "launch:test-sender", severity: "low", where: "your app's scripts", title: "Your app's email still uses a test sender", why: "The code mentions onboarding@resend.dev, Resend's test address. Email from it reaches only your own inbox, so real users won't get sign-up or reset emails.", fix: "Send from an address on your own verified domain.", ...P.testSender() });
  for (const c of page.headers?.getSetCookie?.() || []) {
    // The name comes from the scanned site and can end up in a public report title: keep it short and plain.
    const name = c.split("=")[0].trim().replace(/[^\w.-]/g, "").slice(0, 40);
    // Sign-in cookies only. Anti-forgery cookies (csrf, xsrf) and Supabase's own (sb-) must stay readable by the page's script.
    if (!secure || PLATFORM_COOKIE.test(name) || /^sb-/i.test(name) || /csrf|xsrf/i.test(name) || !/(^|[_.-])(session|sess|sid|auth|token|jwt|login)([_.-]|$)/i.test(name)) continue;
    if (/;\s*secure/i.test(c) && /;\s*httponly/i.test(c)) continue;
    add({ id: `launch:cookie:${name}`, severity: "medium", where: "response headers", title: `The sign-in cookie "${name}" isn't locked down`, why: "Without the Secure and HttpOnly flags, the cookie can travel over plain http or be read by any script on the page, which is how sessions get stolen.", fix: "Set Secure, HttpOnly and SameSite on session cookies.", ...P.cookie(name) });
    break;
  }
  if (bundles.length > 1 && !unread && !cut && !allCode.some((t) => /privacy/i.test(t)))
    add({ id: "launch:no-privacy", severity: "info", where: "the page and its scripts", title: "Greenlit couldn't see a privacy policy", why: "Nothing in the page or its code mentions one. If your app collects emails, names or payments, most countries expect a privacy policy that visitors can open.", fix: "Add a privacy policy page and link it from the footer and the sign-up form.", first: null, prompt: null, checkPrompt: "Add a privacy policy page and a terms page to my app, linked from the footer and from the sign-up form. Draft them from what the app actually collects and which services it sends data to, list those for me, and mark anything a lawyer should check." });

  // Two single requests: does plain http send visitors to https, and will the app hand a signed-in visitor's data to any site?
  const unchecked = [];
  const tailEnd = Date.now() + tailMs;
  const left = () => Math.min(6000, tailEnd - Date.now());
  if (!secure && !isLocal) {
    // The address was given as http and stayed there. If https also answers, the gap is the missing redirect.
    const https = left() < 500 ? { status: 0 } : await get(`https://${new URL(origin).host}/`, fetchOpts({ max: 2048, timeout: left() }));
    // Any answer over https that stays on https means https exists (a 403 is still an answer).
    if (https.status >= 200 && https.status < 500 && /^https:/i.test(https.url || ""))
      add({ id: "launch:no-https-redirect", severity: "medium", where: "your host", title: "The plain http address doesn't send visitors to https", why: "Someone who types your address without https gets an unprotected page, where passwords can be read on shared Wi-Fi.", fix: "Turn on \"always use HTTPS\" in your host's settings.", ...P.httpsRedirect() });
    else if (!https.status) unchecked.push("whether this app also answers on https");
    else add({ id: "launch:no-https", severity: "high", where: "your host", title: "This app is served over plain http, with no encryption", why: "Anything typed into it, passwords included, can be read by others on the same network, and browsers mark the page \"Not secure\".", fix: "Turn on https for the app, and send every http visit to https.", ...P.httpsRedirect() });
  }
  if (secure && !isLocal) {
    // The CLI passes its own probe (see node-probe.mjs); on the web, fetch follows the redirect and reports where it ended.
    const plainUrl = `http://${new URL(origin).host}/`;
    const plain = left() < 500 ? { status: 0 } : httpProbe ? await httpProbe(plainUrl) : await get(plainUrl, fetchOpts({ max: 2048, timeout: left() }));
    // -1: nothing listens on plain http at all, which is fine.
    if (plain.status === -1) {
    } else if (!plain.status) unchecked.push("whether the plain http address sends visitors to https");
    else if (httpProbe ? plain.status === 200 : plain.status === 200 && /^http:/i.test(plain.url || ""))
      add({ id: "launch:no-https-redirect", severity: "medium", where: "your host", title: "The plain http address doesn't send visitors to https", why: "Someone who types your address without https gets an unprotected page, where passwords can be read on shared Wi-Fi.", fix: "Turn on \"always use HTTPS\" in your host's settings.", ...P.httpsRedirect() });
    const probe = "https://greenlit-origin-check.example";
    const cors = left() < 500 ? { status: 0 } : await get(pageUrl, fetchOpts({ max: 2048, timeout: left(), headers: { origin: probe } }));
    if (!cors.status) unchecked.push("whether other websites can read this app's responses");
    else if (cors.headers?.get("access-control-allow-origin") === probe && /true/i.test(cors.headers?.get("access-control-allow-credentials") || ""))
      add({ id: "launch:cors", severity: "high", where: "response headers", title: "Any website can read your app's responses as a signed-in visitor", why: "The app repeats back whatever site asks and allows logins to be attached. A malicious page your user visits could read their data from your app.", fix: "Allow only your own site's address in the CORS settings.", ...P.cors() });
  }

  // Lovable's own hosting sets the response headers, and this protection can't be added from inside an app
  // (a meta tag can't do it). What the owner can't change is shown, and costs no points.
  const hostSetsHeaders = /\.lovable\.app$/i.test(new URL(origin).hostname);
  // --- your own domain: can your email be trusted? Looked up in public DNS; skipped on a builder's address. ---
  const onBuilderHost = BUILDER_HOST.test(hostName);
  if (onBuilderHost)
    add({ id: "domain:builder", severity: "info", where: "your address", title: "You're still on the builder's address", why: `${hostName} belongs to your builder or host. Until the app is on a domain you own, you can't send email in your own name, and the host decides its security settings${hostSetsHeaders && !page.headers?.get("x-frame-options") && !/frame-ancestors/i.test(page.headers?.get("content-security-policy") || "") ? " (for example, other sites can show this app in a frame, and only the host can change that, so it costs you no points)" : ""}.`, fix: "Connect your own domain before you launch widely. Then check again here: Greenlit will also check the domain's email records.", first: null, prompt: null });
  else if (!isLocal && hostName.includes(".")) {
    const apex = siteKey(hostName);
    const txt = async (name) => {
      if (left() < 500) return null;
      const r = await get(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`, fetchOpts({ max: 65536, timeout: left(), headers: { accept: "application/dns-json" } }));
      try {
        const j = JSON.parse(r.text);
        if (j.Status !== 0 && j.Status !== 3) return null;
        return (j.Answer || []).filter((a) => a.type === 16).map((a) => String(a.data).replace(/^"|"$/g, "").replace(/"\s+"/g, ""));
      } catch {
        return null; // the lookup didn't work, which is not the same as "no record"
      }
    };
    const dmarc = await txt(`_dmarc.${apex}`);
    if (dmarc && !dmarc.some((t) => /^v=DMARC1/i.test(t)))
      add({ id: "email:no-dmarc", severity: "medium", where: `DNS for ${apex}`, title: `Anyone can send email pretending to be ${apex}`, why: "The domain has no DMARC record, the setting that tells Gmail and Outlook what to do with fakes. Without it, your real sign-up and reset emails are also more likely to land in spam.", fix: `Add a DMARC record at _dmarc.${apex}.`, ...P.dmarc(apex) });
    const spfAll = await txt(apex);
    if (!dmarc || !spfAll) unchecked.push(`the email records for ${apex}`);
    const spf = spfAll?.filter((t) => /^v=spf1/i.test(t));
    if (spf && (spf.length > 1 || spf.some((t) => /\+all\b/i.test(t))))
      add({ id: "email:spf-broken", severity: "medium", where: `DNS for ${apex}`, title: `The email sender record for ${apex} is broken`, why: spf.length > 1 ? "The domain has more than one SPF record. Mail servers treat that as an error, so your emails can fail their checks." : "The SPF record ends in +all, which tells the world that anyone may send email as you.", fix: "Keep exactly one SPF record, ending in ~all or -all.", ...P.spf(apex) });
  }

  if (unchecked.length)
    add({ id: "launch:unchecked", severity: "info", where: "this check", title: "A few things couldn't be checked this time", why: `Greenlit didn't get an answer about ${unchecked.join("; ")}. That is not the same as passing.`, fix: "Run the check again in a few minutes.", first: null, prompt: null });

  if (!page.headers?.get("content-security-policy") && !/http-equiv=["']Content-Security-Policy/i.test(page.text))
    add({ id: "csp", severity: "low", where: "response headers", title: "No Content-Security-Policy", why: "If an attacker gets a script into the page (through a comment, a profile field or a dependency), nothing stops it from sending your users' data out.", fix: "Add a Content-Security-Policy header in your host's settings.", ...P.csp([...thirdParty].slice(0, 6)) });

  const csp = page.headers?.get("content-security-policy") || "";
  if (!page.headers?.get("x-frame-options") && !/frame-ancestors/i.test(csp)) {
    if (!hostSetsHeaders)
      add({ id: "framing", severity: "low", where: "response headers", title: "Other sites can put your app in a frame", why: "A malicious page can show your app inside an invisible frame and trick your users into clicking buttons they can't see (clickjacking).", fix: "Add the header Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY).", ...P.framing() });
  }

  const flags = { noCodeRead, unread, cut, tablesUntested, dbBlind, supabasePartial, database, mine };
  const { score, grade, verdict } = gradeOf(findings, flags);
  return {
    url: origin,
    builder,
    score,
    grade,
    verdict,
    mine,
    scripts: bundles.length - 1,
    scriptsUnread: unread,
    supabase: supabase ? { project: supabase.ref, checked: Boolean(mine && tables && !dbBlind && !keyRejected), tablesTested, tablesUntested, tablesListed, readable: tables, functions: [...functions].slice(0, 50), edgeFunctions: [...edge].slice(0, 50) } : null,
    firebase: firebase ? { project: firebase.project, checked: mine, readable: firebaseOpen } : null,
    findings,
    pasteInto: builder || "your AI app builder or coding agent",
    // Only for the web endpoints, which look for the owner's tag in the page and run the database checks in rounds.
    ...(wantPage && { page: page.text.slice(0, 200000) }),
    ...(wantPlan && { plan, flags }),
  };
}

// --- the grade -------------------------------------------------------------------------------------
// Shared by siteScan and the website's owner check, which adds database findings to a public result and grades again.
// Sorts `findings` worst first, in place.
export function gradeOf(findings, { noCodeRead = false, unread = 0, cut = 0, tablesUntested = 0, dbBlind = false, supabasePartial = false, database = null, mine = false } = {}) {
  // Small things add up to 20 points at most, so missing headers alone can never fail an app.
  // One critical problem is an F whatever else is right: it can't be averaged away.
  const sum = (kinds) => findings.reduce((a, f) => a + (kinds.includes(f.severity) ? SEVERITY[f.severity] : 0), 0);
  const penalty = sum(["critical", "high"]) + Math.min(20, sum(["medium", "low"]));
  const blocker = findings.some((f) => f.severity === "critical");
  const score = Math.min(Math.max(0, 100 - penalty), blocker ? 39 : 100);
  // With none of the app's code read and nothing serious seen, there's no honest grade to give.
  const ungraded = noCodeRead && penalty < SEVERITY.high;
  const grade = ungraded ? "?" : blocker ? "F" : score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  // A good grade says only what was looked at, so it can't be read as "the database is safe too".
  const good = grade === "A" || grade === "B";
  const incomplete = unread > 0 || cut > 0;
  const verdict = ungraded
    ? "Not graded: Greenlit couldn't read this app's code."
    : good && tablesUntested && !dbBlind
      ? `Nothing serious in the ${incomplete ? "code Greenlit read" : "code"}. Some database tables couldn't be checked.`
      : good && (dbBlind || supabasePartial)
      ? `Nothing serious in the ${incomplete ? "code Greenlit read" : "code"}. Your database tables weren't checked.`
      : good && database && !mine
        ? `Nothing serious in the ${incomplete ? "code Greenlit read" : "code"}. Your database still needs checking.`
      : good && incomplete
        ? "Nothing serious in the code Greenlit read. Some of it wasn't read."
        : VERDICT[grade];
  const order = ["critical", "high", "medium", "low", "info"];
  findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  return { score: ungraded ? null : score, grade, verdict };
}

// --- the database checks, for an app's owner ----------------------------------------------------------
// What the database checks need, taken from the app's own code. Plain data, so the website can keep it between rounds.
export function dbPlan({ origin, supabase, firebase, bundles = [], bucketsInCode = new Set() }) {
  const codeNames = new Set();
  if (supabase?.url && supabase.anon) for (const b of bundles) for (const m of b.text.matchAll(TABLE_REF)) (m[1] || m[2]) !== "rpc" && codeNames.add(m[1] || m[2]);
  return {
    origin,
    supabase: supabase?.url && supabase.anon ? { url: supabase.url, anon: supabase.anon } : null,
    firebase: firebase?.project ? { project: firebase.project, db: firebase.db || null, key: firebase.key || null } : null,
    codeNames: [...codeNames],
    buckets: [...new Set(["avatars", "uploads", "files", "documents", "images", "attachments", "receipts", "invoices", "private", ...bucketsInCode])].slice(0, 24),
  };
}

// Which of the owner's data anyone on the internet can read with the app's public key, plus files that should never be
// online. Counts and names only, never data. `maxFetches` stops a round early; pass the returned `state` back to carry on
// (the website does this, because one request there may make only about 50 fetches). With no limit it runs to the end.
export async function dbScan(plan, { fetcher = fetch, maxBytes = 8 * 1024 * 1024, maxFetches = Infinity, state = null } = {}) {
  const fetchOpts = (o = {}) => ({ max: maxBytes, ...o, fetcher });
  const s = state || { step: 0, i: 0, names: null, listed: false, keyRejected: false, auth: null, tables: [], tested: 0, untested: [], open: [], findings: [], firebaseOpen: null };
  const add = (f) => s.findings.push(f);
  let used = 0;
  // Each step starts only when its fetches fit in this round; a step never runs twice.
  const room = (n) => used + n <= maxFetches;
  const get2 = (url, o) => {
    used++;
    return get(url, fetchOpts(o));
  };
  const sb = plan.supabase;
  const h = sb ? { apikey: sb.anon, ...(sb.anon.startsWith("eyJ") && { authorization: `Bearer ${sb.anon}` }) } : null;
  const pause = () => ({ done: false, state: s, findings: s.findings, stats: null });

  // 0: the table list (older projects still give it to the public key; newer ones refuse) and whether the key works at all.
  if (s.step === 0) {
    if (sb) {
      if (!room(2)) return pause();
      const names = new Set();
      const api = await get2(`${sb.url}/rest/v1/`, { headers: h });
      try {
        for (const p of Object.keys(JSON.parse(api.text).paths || {})) if (p.slice(1) && !p.startsWith("/rpc/")) names.add(p.slice(1));
      } catch {}
      s.listed = names.size > 0;
      for (const n of plan.codeNames) names.add(n);
      s.names = [...names];
      // Does Supabase accept this key at all? If not, every table would answer "no access" and look tested.
      const auth = await get2(`${sb.url}/auth/v1/settings`, { headers: h, max: 65536 });
      s.keyRejected = auth.status === 401 || auth.status === 403;
      try {
        const cfg = JSON.parse(auth.text);
        s.auth = { ok: auth.status === 200, disable_signup: cfg.disable_signup, mailer_autoconfirm: cfg.mailer_autoconfirm };
      } catch {
        s.auth = { ok: false };
      }
    }
    s.step = 1;
    s.i = 0;
  }

  // 1: a HEAD request with a count for each table: how many rows a stranger sees, and no rows.
  if (s.step === 1) {
    const list = sb && !s.keyRejected ? s.names.slice(0, 120) : [];
    const head = (t, prefer) => get2(`${sb.url}/rest/v1/${encodeURIComponent(t)}?select=*`, { method: "HEAD", headers: { ...h, range: "0-0", ...(prefer && { prefer }) } });
    while (s.i < list.length) {
      if (!room(2)) return pause();
      const t = list[s.i++];
      // An exact count can time out on a big table, so an estimate is asked for next: the biggest tables matter most.
      let r = await head(t, "count=exact");
      const estimated = !r.status || r.status >= 500;
      if (estimated) r = await head(t, "count=planned");
      // "Not found" means the name wasn't a table. No answer means it wasn't tested, and is said so below.
      if (r.status === 404) continue;
      if (!r.status || r.status >= 500) {
        s.untested.push(t);
        continue;
      }
      s.tested++;
      const range = r.headers?.get("content-range") || "";
      const n = Number(range.split("/")[1]);
      // An exact count above zero means rows are visible. An estimate is only the database's guess at the table's size,
      // so there the proof is a returned row: a range like "0-0/…", not "*/…".
      const rowCame = /^\d+-\d+\//.test(range);
      if (r.status < 300 && (estimated ? rowCame : n > 0 || rowCame)) s.tables.push({ table: t, rows: !estimated && n > 0 ? n : null, sensitive: [] });
    }
    if (sb && !s.keyRejected && s.names.length > 120) s.untested.push(`${s.names.length - 120} more names`);
    if (sb) {
      const blind = s.tested === 0;
      if (s.keyRejected)
        add({ id: "db:key-rejected", severity: "info", where: "Supabase", title: "Supabase turned down the public key Greenlit found, so the database wasn't checked", why: "The key in your app's code was refused. It may be an old key, or belong to a different project than the address next to it. Nothing about your tables, storage or sign-up could be tested.", fix: "Check that the live app uses your current Supabase address and publishable key, then run this again.", first: null, prompt: null, checkPrompt: P.dbCheck("Supabase") });
      else if (blind && !s.untested.length)
        add({ id: "db:no-tables", severity: "info", where: "Supabase", title: "Your database tables weren't checked", why: "Greenlit couldn't find any of your table names in the code it read, and Supabase no longer lists them for the public key. So it couldn't test which tables strangers can read. Storage and sign-up settings were still checked.", fix: "Open Supabase → Advisors → Security Advisor: it lists every table that strangers can reach.", first: null, prompt: null, checkPrompt: P.dbCheck("Supabase") });
      if (s.untested.length)
        add({ id: "db:tables-untested", severity: "info", where: "Supabase", title: `${s.untested.length} table${s.untested.length > 1 ? "s" : ""} couldn't be tested`, why: `Supabase didn't answer for: ${s.untested.slice(0, 12).join(", ")}${s.untested.length > 12 ? " and more" : ""}. A very large table can time out when counted, and those are the ones that matter most, so don't read this as "closed".`, fix: "Open Supabase → Advisors → Security Advisor to see whether these tables are protected.", first: null, prompt: null, checkPrompt: P.dbCheck("Supabase") });
    }
    s.step = 2;
    s.i = 0;
  }

  // 2: for tables strangers can read, which hold personal or secret data? Asks whether a column exists, never for its values.
  if (s.step === 2) {
    const cols = [...SECRET_COLUMNS, ...CONTACT_COLUMNS];
    const jobs = s.tables.slice(0, 40).length * cols.length;
    while (s.i < jobs) {
      if (!room(1)) return pause();
      const t = s.tables[Math.floor(s.i / cols.length)];
      const c = cols[s.i++ % cols.length];
      const r = await get2(`${sb.url}/rest/v1/${encodeURIComponent(t.table)}?select=${c}`, { method: "HEAD", headers: { ...h, range: "0-0" } });
      if (r.status === 200 || r.status === 206) t.sensitive.push(c);
    }
    for (const { table, rows, sensitive = [] } of s.tables) {
      // Critical when the name or a secret column says it's about people or credentials; an email column alone is serious
      // but can be a public directory; anything else may be meant to be public.
      const personal = isPersonal(table) || sensitive.some((c) => SECRET_COLUMNS.includes(c));
      const level = personal ? "critical" : sensitive.includes("email") ? "high" : "medium";
      const count = rows ? `${rows.toLocaleString("en-US")} row${rows > 1 ? "s" : ""}` : "rows";
      const why = personal
        ? "The anon key is public (it ships in your app), so a table is readable by everyone when Row Level Security is off, or when one of its policies lets everyone in. This is how most vibe-coded apps have leaked data."
        : "The anon key is public (it ships in your app). If this table is meant to be public, like a product list, reading it is fine, but make sure strangers can't change it. If it isn't, it's leaking.";
      add({ id: `supabase:table:${table}`, severity: level, where: `Supabase table "${table}"`, title: `Anyone on the internet can read ${count} of "${table}"${sensitive.length ? `, including ${sensitive.slice(0, 4).join(", ")}` : ""}`, why, fix: personal ? `In Supabase, open Table Editor → ${table}. Turn on RLS if it is off, remove each policy that lets everyone read, then add one so people read only their own rows (for example: auth.uid() = user_id).` : `If everyone should be able to read it, keep one read-only policy and make sure strangers can't change it. If not, open Table Editor → ${table} in Supabase, turn on RLS if it is off, remove each policy that lets everyone read, then add one so people read only their own rows (for example: auth.uid() = user_id).`, ...P.rls(table, personal) });
    }
    s.step = 3;
    s.i = 0;
  }

  // 3: files that should never be on a live site. A real .env has KEY=value lines; a real .git folder has a config file
  // with [core]. Anything else (often the home page served for every path) doesn't count.
  if (s.step === 3) {
    const envs = ["/.env", "/.env.local", "/.env.production"];
    while (s.i < envs.length) {
      if (!room(1)) return pause();
      const path = envs[s.i++];
      const r = await get2(new URL(path, plan.origin).href, { max: 4096 });
      if (r.status === 200 && !/^\s*</.test(r.text) && /^[A-Z][A-Z0-9_]*=/m.test(r.text)) {
        add({ id: `exposed:${path}`, severity: "critical", where: path, title: `Your ${path} file is public`, why: "This file usually holds every secret key the app uses, and anyone can download it.", fix: `Stop deploying ${path}, then revoke every key it contained.`, ...P.envFile(path) });
        s.i = envs.length;
      }
    }
    if (!room(1)) return pause();
    const g = await get2(new URL("/.git/config", plan.origin).href, { max: 4096 });
    if (g.status === 200 && /\[core\]/.test(g.text))
      add({ id: "exposed:git", severity: "high", where: "/.git/", title: "Your code history (.git folder) is public", why: "Anyone can download your full source code and every past version of it, including keys that were committed once and later removed.", fix: "Deploy only the build output, never the .git folder.", ...P.gitDir() });
    s.step = 4;
    s.i = 0;
  }

  // 4: Supabase settings that quietly make "signed-in users only" mean "anyone", then which storage buckets list their files.
  if (s.step === 4) {
    if (sb && !s.keyRejected) {
      if (s.i === 0 && s.auth?.ok && s.auth.disable_signup === false && s.auth.mailer_autoconfirm === true)
        add({ id: "supabase:open-signup", severity: "high", where: "Supabase Auth settings", title: "Anyone can sign up with any email, without confirming it", why: "Rules that only check \"is the user signed in?\" protect nothing: a stranger can make an account in seconds, even with someone else's email address.", fix: "Turn on email confirmation in Supabase Auth, and make every policy check who owns the row, not just that someone is signed in.", ...P.signup() });
      // Asks for one file name, never the file. s.i counts from 1 so the sign-up finding above is added once.
      if (s.i === 0) s.i = 1;
      while (s.i - 1 < plan.buckets.length) {
        if (!room(1)) return pause();
        const bucket = plan.buckets[s.i++ - 1];
        const r = await get2(`${sb.url}/storage/v1/object/list/${encodeURIComponent(bucket)}`, { method: "POST", headers: { ...h, "content-type": "application/json" }, body: JSON.stringify({ prefix: "", limit: 1, offset: 0 }), max: 65536 });
        let n = 0;
        try {
          n = Array.isArray(JSON.parse(r.text)) ? JSON.parse(r.text).length : 0;
        } catch {}
        if (r.status === 200 && n > 0)
          add({ id: `supabase:storage:${bucket}`, severity: /receipt|invoice|document|private|attachment/.test(bucket) ? "critical" : "high", where: `Supabase storage bucket "${bucket}"`, title: `Anyone can list the files in the storage bucket "${bucket}"`, why: "Strangers can see every file name in it and, if the files are readable too, download them. Greenlit asked for one file name and opened nothing.", fix: `In Supabase → Storage → Policies, limit "${bucket}" so users list and read only their own files.`, ...P.storage(bucket) });
      }
    }
    s.step = 5;
    s.i = 0;
  }

  // 5: Firebase: is the Realtime Database or a common Firestore collection open to anyone?
  if (s.step === 5) {
    const fb = plan.firebase;
    if (fb) {
      s.firebaseOpen = s.firebaseOpen || [];
      if (s.i === 0) {
        if (fb.db) {
          if (!room(1)) return pause();
          // shallow=true returns only the top-level key names, each mapped to true; we count them and drop them.
          const r = await get2(`${fb.db}/.json?shallow=true`, {});
          let keys = 0;
          try {
            const v = JSON.parse(r.text);
            keys = v && typeof v === "object" ? Object.keys(v).length : v != null ? 1 : 0;
          } catch {}
          if (r.status === 200 && keys > 0) {
            s.firebaseOpen.push({ where: "Realtime Database", keys });
            add({ id: "firebase:rtdb", severity: "critical", where: "Firebase Realtime Database", title: "Anyone on the internet can read your Firebase Realtime Database", why: `Its rules let visitors who aren't signed in read it (${keys} top-level ${keys > 1 ? "branches" : "branch"} visible). Everything under them is open.`, fix: "In Firebase → Realtime Database → Rules, require sign-in and limit each user to their own data.", ...P.rtdb() });
          }
        }
        s.i = 1;
      }
      while (s.i - 1 < FIRESTORE_GUESSES.length) {
        if (!room(1)) return pause();
        const coll = FIRESTORE_GUESSES[s.i++ - 1];
        // pageSize=1 and a mask on a field that doesn't exist: at most one document name comes back, no fields.
        const q = `pageSize=1&mask.fieldPaths=__greenlit_none${fb.key ? `&key=${fb.key}` : ""}`;
        const r = await get2(`https://firestore.googleapis.com/v1/projects/${fb.project}/databases/(default)/documents/${coll}?${q}`, {});
        let n = 0;
        try {
          n = (JSON.parse(r.text).documents || []).length;
        } catch {}
        if (r.status === 200 && n > 0) {
          s.firebaseOpen.push({ where: `Firestore "${coll}"` });
          add({ id: `firebase:firestore:${coll}`, severity: isPersonal(coll) ? "critical" : "high", where: `Firestore collection "${coll}"`, title: `Anyone on the internet can read the Firestore collection "${coll}"`, why: "Your Firestore rules let visitors who aren't signed in read it. Greenlit asked for one document name and no fields; a stranger would take everything.", fix: `In Firebase → Firestore → Rules, close "${coll}" to everyone except its owner.`, ...P.firestore(coll) });
        }
      }
    }
    s.step = 6;
  }

  const stats = {
    tables: sb ? s.tables.map(({ table, rows, sensitive }) => ({ table, rows, sensitive })) : null,
    tablesTested: s.tested,
    tablesUntested: s.untested.length,
    tablesListed: s.listed,
    dbBlind: Boolean(sb && s.tested === 0),
    keyRejected: s.keyRejected,
    firebaseOpen: s.firebaseOpen,
  };
  return { done: true, state: s, findings: s.findings, stats };
}

// Every fix prompt in one, worst first, for people who'd rather paste once. The builder still gets one
// problem at a time, and checks in after each, and the last step sends the person back to check again.
// site/app.js has the same wording; test/prompts.test.mjs checks the two stay identical.
export function allPrompts(r) {
  const list = r.findings.filter((f) => f.prompt);
  if (!list.length) return "";
  let host = r.url;
  try {
    host = new URL(r.url).host;
  } catch {}
  const head = `My app has ${list.length} problem${list.length > 1 ? "s" : ""} to fix. Work through them in this order, one at a time. After each one, tell me what you changed before moving on. Don't change anything unrelated.`;
  const again = `When every fix is live, check again at https://greenlit.priberry.com/?url=${host} and tell me the new grade.`;
  return [head, ...list.map((f, i) => `${i + 1}. ${f.title}.\n${f.prompt}`), again].join("\n\n");
}

export const VERDICT = {
  A: "Nothing serious a stranger can use against you.",
  B: "No open doors, a few loose ends.",
  C: "Fix these before you share the link widely.",
  D: "A stranger can do real damage. Fix the red items today.",
  F: "Your users' data or your accounts are exposed right now. Fix the red items before anything else.",
};

// --- re-check ------------------------------------------------------------------------------------
// What changed between two runs: fixed, still open, new.
// Notes about what this check could see aren't problems, so they are never "new" or "fixed".
const COVERAGE_NOTE = /^(coverage:|db:(skipped|not-found)$)/;
export function compare(prev, result) {
  if (!prev) return null;
  const now = new Map(result.findings.map((f) => [f.id, f]));
  const before = new Map(prev.findings.map((f) => [f.id, f]));
  return {
    since: prev.at,
    before: { score: prev.score, grade: prev.grade },
    after: { score: result.score, grade: result.grade },
    fixed: prev.findings.filter((f) => !now.has(f.id) && !COVERAGE_NOTE.test(f.id)).map((f) => f.title),
    open: result.findings.filter((f) => before.has(f.id)).map((f) => f.title),
    new: result.findings.filter((f) => !before.has(f.id) && !COVERAGE_NOTE.test(f.id)).map((f) => f.title),
  };
}

// --- the report a person reads ---------------------------------------------------------------------
const wrap = (s, w = 92, pad = "    ") => {
  const out = [];
  for (const para of String(s).split("\n")) {
    let line = "";
    for (const word of para.split(" ")) {
      if ((line + " " + word).trim().length > w) (out.push(pad + line.trim()), (line = word));
      else line += " " + word;
    }
    out.push(pad + line.trim());
  }
  return out.join("\n");
};

export function renderSite(r, change, { color = true, mine = r.mine } = {}) {
  const k = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const red = k("31"), green = k("32"), yellow = k("33"), dim = k("2"), bold = k("1"), cyan = k("36");
  const col = { critical: red, high: red, medium: yellow, low: dim, info: dim };
  const gcol = r.grade === "A" || r.grade === "B" ? green : r.grade === "C" || r.grade === "?" ? yellow : red;
  const L = [];
  L.push("", `${bold("Greenlit check")} · ${r.url}${r.builder ? ` · built with ${r.builder}` : ""} · ${r.scripts} scripts read${r.supabase ? " · Supabase" : ""}${r.firebase ? " · Firebase" : ""}`, "");
  L.push(`  Grade ${gcol(bold(r.grade))}  ${r.score == null ? "" : `${gcol(`${r.score}/100`)}  `}${r.verdict}`);
  if (change) {
    const arrow = change.after.score > change.before.score ? green : change.after.score < change.before.score ? red : dim;
    L.push(`  ${arrow(`Was ${change.before.grade} (${change.before.score}) on ${change.since.slice(0, 10)}, now ${change.after.grade} (${change.after.score}).`)}`);
    for (const t of change.fixed) L.push(`  ${green("✓ fixed")}  ${t}`);
    for (const t of change.new) L.push(`  ${red("+ new")}    ${t}`);
    if (!change.fixed.length && !change.new.length) L.push(dim("  Nothing changed since the last check."));
  }
  L.push("");
  if (!r.findings.length) L.push(green("  Nothing found."), "");
  let n = 0;
  for (const f of r.findings) {
    const num = f.prompt ? `${++n}.` : "  ";
    L.push(`${num.padStart(3)} ${col[f.severity](f.severity.toUpperCase().padEnd(8))} ${bold(f.title)} ${dim(`(${f.where})`)}`);
    L.push(wrap(f.why, 88, "             "));
    if (f.first) L.push(wrap(`${yellow("Do this yourself first:")} ${f.first}`, 88, "             "));
    if (f.prompt) {
      L.push(`             ${cyan(`Then paste this into ${r.pasteInto}:`)}`);
      L.push(wrap(f.prompt, 84, `             ${dim("│")} `));
    } else {
      L.push(wrap(`${green("Next:")} ${f.fix}`, 88, "             "));
      if (f.checkPrompt) {
        L.push(`             ${cyan(`Or paste this into ${r.pasteInto} to have it check:`)}`);
        L.push(wrap(f.checkPrompt, 84, `             ${dim("│")} `));
      }
    }
    L.push("");
  }
  if (r.supabase?.checked) L.push(dim(`Supabase: ${r.supabase.tablesTested} table${r.supabase.tablesTested === 1 ? "" : "s"} tested with the public key, ${r.supabase.readable.length} readable by anyone.${r.supabase.tablesListed ? "" : " Only tables named in your app's code could be tested; Supabase's Security Advisor lists them all."}`));
  else if (mine && r.supabase) L.push(dim("Supabase: no tables were tested. See the note above."));
  L.push(dim(`Read only what the site serves to every visitor${mine && (r.supabase?.checked || r.firebase?.checked) ? "; database checked with counts and names only, never data" : ""}.`));
  if (n) {
    L.push(dim(`Fix the red items first, one prompt at a time. Copy one prompt: npx greenlitlab ${new URL(r.url).host}${mine ? " --mine" : ""} --prompt 1${{ darwin: " | pbcopy", win32: " | clip" }[globalThis.process?.platform] ?? ""}  (or --prompt all for every fix in one)`));
    L.push(dim("After the fixes are live, run this same command again: it shows what got fixed."));
  } else if (r.grade === "A" || r.grade === "B") {
    // A pass from outside isn't the whole answer: say where to look next.
    const host = new URL(r.url).host;
    L.push("", bold("  Next, the parts no outside check can see:"));
    if ((r.supabase || r.firebase) && !mine) L.push(`  ${green("›")} npx greenlitlab ${host} --mine   ${dim("your own app: which database tables anyone can read")}`);
    L.push(`  ${green("›")} npx greenlitlab scan            ${dim("in your project folder: rules that let everyone in")}`);
    L.push(`  ${green("›")} npx greenlitlab questions       ${dim("seven things only you know, like backups and spending limits")}`);
  }
  return L.join("\n");
}
