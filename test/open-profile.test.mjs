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
  for (const c of ["email", "Email", "user_email", "emailAddress", "e_mail", "contact_emails", "phone", "phone_number", "phoneNumber", "telephone", "tel", "mobile", "mobile_no", "cell_phone", "whatsapp", "whats_app", "birth_date", "birthdate", "birthday", "dob", "date_of_birth", "DateOfBirth", "address", "home_address", "address_line1", "street", "postcode", "postal_code", "zip", "zip_code", "zipcode", "pincode", "ssn", "social_security_number", "national_id", "nationalId", "aadhaar", "passport_number", "tax_id", "id_number", "drivers_license", "iban", "bank_account", "user_mobile", "contact_mobile", "contact_number", "contact_no", "contact_phone", "emergency_contact", "pan", "pan_number", "upi", "upi_id", "license_number", "licence_number", "mail", "notification_email", "provider_email", "public_email", "email_public"])
    assert.ok(contactColumn(c, "text"), c);
  for (const c of ["national_id", "tax_id", "government_id"]) assert.ok(contactColumn(c, "bigint"), `${c} as a number is still an ID number`);
  for (const [c, t] of [["email_verified", "boolean"], ["has_phone", "bool"], ["phone_confirmed_at", "timestamptz"], ["email_notifications", "text"], ["show_email", "text"], ["email_domain", "text"], ["ip_address", "inet"], ["wallet_address", "text"], ["address_id", "uuid"], ["display_name", "text"], ["full_name", "text"], ["username", "text"], ["avatar_url", "text"], ["city", "text"], ["mobile_app_version", "text"], ["zip_file", "text"], ["hotel", "text"], ["mailbox", "text"], ["birthplace", "text"], ["email_notifications", "boolean"], ["notification_frequency", "text"], ["provider", "text"], ["auth_provider", "text"], ["company", "text"], ["panel", "text"], ["mail_count", "int"]])
    assert.ok(!contactColumn(c, t), c);
});

const listingTable = (name, cols) => `create table public.${name} (id uuid primary key, name text, ${cols});\nalter table public.${name} enable row level security;\ncreate policy "Anyone can view" on public.${name} for select using (true);`;
const sev = (r) => open(r).map((f) => `${f.id}:${f.severity}`);

test("open-profile: places, listings and organisations are asked about (medium), not blocked", () => {
  for (const [t, cols] of [["stores", "address text, phone text"], ["restaurants", "street_address text, zip_code text, phone_number text"], ["events", "venue_address text"], ["properties", "address text, postcode text, agent_phone text"], ["jobs", "contact_email text"], ["organizations", "support_email text"], ["store_locations", "address text, phone text"], ["clinic", "phone text"], ["Branches", "address text"]]) {
    const [f] = open(scan(listingTable(t, cols)));
    assert.equal(f?.severity, "medium", t);
    assert.match(f.prompt, /Is this meant to be public\?/, t);
    assert.match(f.prompt, /\.launch-blockers-ignore/, t);
    assert.match(f.prompt, /auth\.uid\(\) = id/, t);
  }
  // Every contact column is a business's own: medium on any table.
  for (const cols of ["support_email text, business_phone text", "public_email text", "email_public text", "office_address text, shop_phone text"]) assert.equal(open(scan(listingTable("teams", cols)))[0]?.severity, "medium", cols);
});

test("open-profile: people's details stay high, wherever they are", () => {
  for (const [t, cols] of [["waitlist", "email text"], ["newsletter_subscribers", "email text"], ["leads", "phone text"], ["bookings", "customer_email text"], ["contact_submissions", "email text, message text"], ["profiles", "email text"], ["users", "phone text"], ["customers", "email text"], ["members", "phone text"], ["students", "email text"], ["patients", "phone text"], ["employees", "email text"], ["posts", "author_email text"], ["event_attendees", "email text"], ["company_employees", "phone text"], ["teams", "support_email text, email text"]])
    assert.deepEqual(sev(scan(listingTable(t, cols))), [`scan:open-profile:${t}:high`], t);
});

test("open-profile: a restrictive policy with a real condition narrows who can read", () => {
  const base = `${MEMBERS}\ncreate policy p on members for select using (true);`;
  assert.deepEqual(sev(scan(base, "create policy lim on members as restrictive for select using (auth.uid() = id);")), [], "owner only");
  assert.deepEqual(sev(scan(base, "create policy lim on members as restrictive for select to anon using (false);")), ["scan:open-profile:members:medium"], "anon shut out, signed-in users still read");
  assert.deepEqual(sev(scan(base, "create policy lim on members as restrictive for all using (auth.uid() is not null);")), ["scan:open-profile:members:medium"], "signed-in only");
  assert.deepEqual(sev(scan(base, "create policy lim on members as restrictive for select using (true);")), ["scan:open-profile:members:high"], "a restrictive true narrows nothing");
  assert.deepEqual(sev(scan(base, "create policy lim on members as restrictive for insert with check (auth.uid() = id);")), ["scan:open-profile:members:high"], "an insert rule doesn't narrow reads");
});

test("open-profile: revoked privileges and column grants", () => {
  const base = `${MEMBERS}\ncreate policy p on members for select using (true);`;
  assert.deepEqual(sev(scan(base, "revoke select on table public.members from anon;")), ["scan:open-profile:members:medium"]);
  assert.deepEqual(sev(scan(base, "revoke all on public.members from anon, authenticated;")), []);
  assert.deepEqual(sev(scan(base, "revoke select on public.members from anon, authenticated;\ngrant select (id, display_name, avatar_url) on public.members to anon, authenticated;")), [], "only public columns granted");
  const some = open(scan(base, "revoke select on public.members from anon, authenticated;\ngrant select (id, display_name, contact_email) on public.members to anon;"));
  assert.deepEqual(some.map((f) => [f.severity, f.columns]), [["high", ["contact_email"]]], "only the granted contact column is named");
  assert.deepEqual(sev(scan(base, "revoke select on public.members from anon, authenticated;", "grant select on public.members to anon;")), ["scan:open-profile:members:high"], "granted back");
  assert.deepEqual(sev(scan(base, "revoke all on all tables in schema public from anon, authenticated;")), []);
  // Supabase grants to anon by name, so a revoke from PUBLIC alone doesn't stop it reading.
  assert.deepEqual(sev(scan(base, "revoke select on public.members from public;")), ["scan:open-profile:members:high"]);
  // A new table under the same name starts with the default grants again.
  assert.deepEqual(sev(scan(`${MEMBERS}revoke select on members from anon, authenticated;\ndrop table members;\n${MEMBERS}create policy p on members for select using (true);`)), ["scan:open-profile:members:high"]);
});

test("open-profile: a renamed table keeps its policies", () => {
  const base = `${MEMBERS}\ncreate policy p on members for select using (true);`;
  assert.deepEqual(sev(scan(base, "alter table public.members rename to club_members;")), ["scan:open-profile:club_members:high"]);
  assert.deepEqual(sev(scan(base, "alter table members rename to club_members;", "drop policy p on club_members;\ncreate policy own on club_members for select using (auth.uid() = id);")), []);
  assert.deepEqual(sev(scan(`create table public.riders (id uuid, nickname text);\nalter table riders enable row level security;\ncreate policy r on riders for select using (true);`, "alter table riders rename to drivers;", "alter table drivers add column phone text;")), ["scan:open-profile:drivers:high"]);
});

test("open-profile: (select true) is true", () => {
  assert.deepEqual(sev(scan(`${MEMBERS}\ncreate policy p on members for select using ((select true));`)), ["scan:open-profile:members:high"]);
  assert.deepEqual(sev(scan(`${MEMBERS}\ncreate policy p on members for select to authenticated using (select true);`)), ["scan:open-profile:members:medium"]);
});

test("open-profile: a DO block's statements can add a finding, not remove one; SQL built for EXECUTE isn't read", () => {
  assert.equal(open(scan(`${MEMBERS}\ncreate policy p on members for select using (true);`, "do $$ begin drop policy p on public.members; end $$;")).length, 1);
  assert.equal(open(scan(MEMBERS, "do $$ begin create policy p on public.members for select using (true); end $$;")).length, 1);
  assert.equal(open(scan(MEMBERS, "do $$ begin execute 'create policy p on public.members for select using (true)'; end $$;")).length, 0);
});
