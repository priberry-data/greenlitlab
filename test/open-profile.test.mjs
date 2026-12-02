// scan:open-profile: a read rule that lets anyone (or any account) read every row of a table with contact columns
// (email, phone, birth date, address, ID numbers). Every schema here is made up for the test.
import test from "node:test";
import assert from "node:assert";
import { scanFiles, contactColumn } from "../src/scan-files.mjs";

const PKG = JSON.stringify({ dependencies: { "@supabase/supabase-js": "2.0.0" } });
const scan = (...sql) => scanFiles(new Map([["package.json", PKG], ["package-lock.json", "{}"], ...sql.map((s, i) => [`supabase/migrations/20260101000${i}_m.sql`, s])]), {});
const ids = (r) => r.findings.map((f) => f.id).sort();
const open = (r) => r.findings.filter((f) => f.id.startsWith("scan:open-profile:"));
const MEMBERS = `create table public.members (id uuid primary key, display_name text, contact_email text, avatar_url text);
alter table public.members enable row level security;`;

test("open-profile: anyone can read a table with an email column: high, one finding, not also in the public-read question", () => {
  const r = scan(`${MEMBERS}\ncreate policy "Members are visible to everyone" on public.members for select using (true);`);
  const [f, ...rest] = open(r);
  assert.equal(rest.length, 0);
  assert.equal(f.id, "scan:open-profile:members");
  assert.equal(f.severity, "high");
  assert.deepEqual(f.columns, ["contact_email"]);
  assert.match(f.title, /^Anyone on the internet can read every row of "members", including contact_email$/);
  assert.match(f.where, /^supabase\/migrations\/.*:3$/);
  assert.match(f.prompt, /auth\.uid\(\) = id/);
  assert.match(f.prompt, /security_invoker = true/);
  assert.ok(!ids(r).some((id) => id.startsWith("scan:public-read")), "the table isn't asked about twice");
});

test("open-profile: the same rule for signed-in users only is a warning (medium)", () => {
  for (const pol of ["for select to authenticated using (true)", "for select using (auth.uid() is not null)", "for select to authenticated using ((select auth.role()) = 'authenticated')"]) {
    const [f] = open(scan(`${MEMBERS}\ncreate policy p on members ${pol};`));
    assert.equal(f?.severity, "medium", pol);
    assert.match(f.title, /^Any signed-in user can read/, pol);
  }
});

test("open-profile: equivalents of true, roles that include anon, FOR ALL, and policies with no FOR", () => {
  for (const pol of ["for select to anon using (1=1)", "for select to anon, authenticated using (true)", 'for select to "anon" using ((true))', "using (true)", "for select to public using (true or auth.uid() = id)"]) {
    const [f] = open(scan(`${MEMBERS}\ncreate policy p on members ${pol};`));
    assert.equal(f?.severity, "high", pol);
  }
  // FOR ALL also lets anyone change rows: that stays its own finding.
  const r = scan(`${MEMBERS}\ncreate policy p on members for all using (true);`);
  assert.deepEqual(ids(r).filter((id) => /open-profile|policy-true/.test(id)), ["scan:open-profile:members", "scan:policy-true:members:all"]);
});

test("open-profile: quoted and schema-qualified names, mixed-case columns", () => {
  const r = scan(`create table "public"."Club Members" (id uuid, "displayName" text, "phoneNumber" text, "DateOfBirth" date);
alter table public."Club Members" enable row level security;
create policy "open" on "public"."Club Members" for select to anon using (true);`);
  const [f] = open(r);
  assert.equal(f.id, "scan:open-profile:Club Members");
  assert.deepEqual(f.columns, ["phoneNumber", "DateOfBirth"]);
});

test("open-profile: columns added, renamed and dropped by later migrations count as they end up", () => {
  const base = `create table public.riders (id uuid, nickname text);\nalter table public.riders enable row level security;\ncreate policy r on public.riders for select using (true);`;
  assert.equal(open(scan(base)).length, 0, "nickname alone is fine");
  const added = scan(base, "alter table public.riders add column if not exists mobile_number text, add column home_address text;");
  assert.deepEqual(open(added)[0].columns, ["mobile_number", "home_address"]);
  assert.deepEqual(open(scan(base, "alter table riders add mobile text;"))[0].columns, ["mobile"]);
  assert.equal(open(scan(base, "alter table riders add column email text;", "alter table riders drop column email;")).length, 0, "dropped again");
  assert.equal(open(scan(base, "alter table riders add column email text;", "alter table riders rename column email to handle;")).length, 0, "renamed to something harmless");
  assert.equal(open(scan(base, "alter table riders add constraint email check (true);")).length, 0, "a constraint isn't a column");
});

test("open-profile: several policies give one finding, the widest one", () => {
  const r = scan(`${MEMBERS}\ncreate policy a on members for select to authenticated using (true);\ncreate policy b on members for select to anon using (true);`);
  assert.deepEqual(open(r).map((f) => `${f.id}:${f.severity}`), ["scan:open-profile:members:high"]);
  assert.ok(!ids(r).some((id) => id.startsWith("scan:public-read")));
});

test("open-profile: alter policy can open or close it", () => {
  const owner = `${MEMBERS}\ncreate policy p on members for select using (auth.uid() = id);`;
  assert.equal(open(scan(owner)).length, 0);
  assert.equal(open(scan(owner, "alter policy p on public.members using (true);"))[0]?.severity, "high");
  assert.equal(open(scan(`${MEMBERS}\ncreate policy p on members for select using (true);`, "alter policy p on members using (auth.uid() = id);")).length, 0);
});

test("open-profile: not flagged without contact columns, with a real condition, or when the policy is gone", () => {
  // Public on purpose: names, avatars, a city. Still asked about in the public-read question.
  const pub = scan(`create table public.authors (id uuid, username text, full_name text, avatar_url text, bio text, city text);
alter table public.authors enable row level security;
create policy a on authors for select using (true);`);
  assert.equal(open(pub).length, 0);
  assert.ok(ids(pub).includes("scan:public-read:everyone"));
  for (const pol of ["for select using (auth.uid() = id)", "for select to authenticated using ((select auth.uid()) = id)", "as restrictive for select using (true)", "for select to service_role using (true)", "for select to moderator using (true)", "for insert with check (true)", "for update using (auth.uid() = id) with check (true)"])
    assert.equal(open(scan(`${MEMBERS}\ncreate policy p on members ${pol};`)).length, 0, pol);
  // An ALL rule whose read side checks the owner: only its write side is open, which policy-true reports.
  assert.equal(open(scan(`${MEMBERS}\ncreate policy p on members for all using (auth.uid() = id) with check (true);`)).length, 0);
  assert.equal(open(scan(`${MEMBERS}\ncreate policy p on members for select using (true);`, 'drop policy if exists "p" on public.members;')).length, 0);
  assert.equal(open(scan(`${MEMBERS}\ncreate policy p on members for select using (true);`, "drop table public.members;")).length, 0);
  // A policy on another schema's table of the same name.
  assert.equal(open(scan(`${MEMBERS}\ncreate policy p on private.members for select using (true);`)).length, 0);
});

test("open-profile: a select policy with no USING lets no row through, so it isn't flagged", () => {
  // Postgres skips a permissive policy without a USING expression when it builds the read filter (rowsecurity.c),
  // so on its own it hides every row.
  assert.equal(open(scan(`${MEMBERS}\ncreate policy p on members for select to anon;`)).length, 0);
});

test("open-profile: Row Level Security off is left to scan:no-rls (no second finding)", () => {
  const never = scan(`create table public.members (id uuid, contact_email text);\ncreate policy p on members for select using (true);`);
  assert.equal(open(never).length, 0);
  assert.ok(ids(never).includes("scan:no-rls:members"));
  const off = scan(`${MEMBERS}\ncreate policy p on members for select using (true);`, "alter table public.members disable row level security;");
  assert.equal(open(off).length, 0);
  assert.ok(ids(off).includes("scan:no-rls:members"));
});

test("open-profile: the fix (owner-only table, public columns in a security_invoker view) leaves nothing behind", () => {
  const r = scan(
    `${MEMBERS}\ncreate policy p on members for select using (true);`,
    `drop policy p on public.members;
create policy "Members read their own row" on public.members for select to authenticated using ((select auth.uid()) = id);
create view public.member_cards with (security_invoker = true) as select id, display_name, avatar_url from public.members;`,
  );
  assert.deepEqual(r.findings.filter((f) => f.severity === "high" || f.severity === "critical"), []);
  assert.equal(open(r).length, 0);
  // A separate public table with only the public columns is fine to read in full.
  const t = scan(`${MEMBERS}\ncreate policy own on members for select using (auth.uid() = id);
create table public.member_cards (id uuid primary key, display_name text, avatar_url text);
alter table public.member_cards enable row level security;
create policy cards on public.member_cards for select using (true);`);
  assert.equal(open(t).length, 0);
});

test("contactColumn: contact and ID columns by name, not flags about them", () => {
  for (const c of ["email", "Email", "user_email", "emailAddress", "e_mail", "contact_emails", "phone", "phone_number", "phoneNumber", "telephone", "tel", "mobile", "mobile_no", "cell_phone", "whatsapp", "whats_app", "birth_date", "birthdate", "birthday", "dob", "date_of_birth", "DateOfBirth", "address", "home_address", "address_line1", "street", "postcode", "postal_code", "zip", "zip_code", "zipcode", "pincode", "ssn", "social_security_number", "national_id", "nationalId", "aadhaar", "passport_number", "tax_id", "id_number", "drivers_license", "iban", "bank_account", "user_mobile", "contact_mobile"])
    assert.ok(contactColumn(c, "text"), c);
  for (const c of ["national_id", "tax_id", "government_id"]) assert.ok(contactColumn(c, "bigint"), `${c} as a number is still an ID number`);
  for (const [c, t] of [["email_verified", "boolean"], ["has_phone", "bool"], ["phone_confirmed_at", "timestamptz"], ["email_notifications", "text"], ["show_email", "text"], ["email_domain", "text"], ["ip_address", "inet"], ["wallet_address", "text"], ["address_id", "uuid"], ["display_name", "text"], ["full_name", "text"], ["username", "text"], ["avatar_url", "text"], ["city", "text"], ["mobile_app_version", "text"], ["zip_file", "text"], ["hotel", "text"], ["mailbox", "text"], ["birthplace", "text"]])
    assert.ok(!contactColumn(c, t), c);
});
