// Supabase's 2026 change: a new table has no grants until a migration gives them. Files can't show which default a
// project has, so findings keep their severity and only say that the table may be closed.
import test from "node:test";
import assert from "node:assert";
import { scanFiles } from "../src/scan-files.mjs";

const PKG = JSON.stringify({ dependencies: { "@supabase/supabase-js": "2.0.0" } });
const scan = (date, sql, name = `${date}000000_a.sql`) => scanFiles(new Map([["package.json", PKG], ["package-lock.json", "{}"], [`supabase/migrations/${name}`, sql]]), {});
const get = (r, id) => r.findings.find((f) => f.id.startsWith(id));
const T = "create table public.members (id uuid primary key, contact_email text);";
const OPEN = `${T} alter table public.members enable row level security; create policy p on public.members for select using (true);`;
const NOTE = /Greenlit saw no such grant for this one/;

test("a table made after the change and not granted to anon: same severity, plus the note", () => {
  for (const [id, sql] of [["scan:no-rls:", T], ["scan:open-profile:", OPEN]]) {
    const before = get(scan("20260101", sql), id), after = get(scan("20261210", sql), id);
    assert.equal(after.severity, before.severity, id);
    assert.equal(after.severity, "high");
    assert.doesNotMatch(before.why, NOTE);
    assert.match(after.why, NOTE);
    assert.match(get(scan("20261210", sql, "20261210000000-3f2a.sql"), id).why, NOTE, "Lovable's older style of name");
    assert.match(get(scan("20261210", sql, "20261210000000_first/migration.sql"), id).why, NOTE, "a dated folder");
    assert.match(get(scan("20261210", `${sql} grant usage on schema public to anon; do $$ begin execute format('grant execute on function %s to anon', 'f'); end $$;`), id).why, NOTE);
    assert.match(get(scan("20261210", `${sql} grant all on public.members to service_role; grant select on public.other to anon;`), id).why, NOTE);
  }
});

test("any grant that could let visitors or signed-in users in, however it is written: no note", () => {
  for (const grant of [
    "grant select on public.members to authenticated;", "GRANT SELECT ON public.members, public.b TO anon;", "grant select on all tables in schema public, private to anon;",
    "grant select on public.members to public;", "grant insert, update, delete on public.members to anon;", 'grant select on public."members" to "anon" with grant option;',
    "alter default privileges in schema public grant select on tables to anon;", "do $$ begin grant select on public.members to anon; end $$;",
    "do $$ begin execute 'grant select on public.members to anon'; end $$;", "do $$ declare r text; begin for r in select tablename from pg_tables loop execute format('grant select on %I to %I', r, 'anon'); end loop; end $$;",
    "grant select on public.members to anon;", "grant select on table members to authenticated, anon;", "grant all on all tables in schema public to anon;", "grant select (contact_email) on public.members to anon;"])
    for (const [id, sql] of [["scan:no-rls:", T], ["scan:open-profile:", OPEN]]) assert.doesNotMatch(get(scan("20261210", `${sql} ${grant}`), id).why, NOTE, grant);
});

test("the prompts say how to answer \"permission denied\" without opening a private table", () => {
  assert.match(get(scan("20260101", T), "scan:no-rls:").prompt, /never grant a private table to anon/);
  assert.match(get(scan("20260101", OPEN), "scan:open-profile:").prompt, /Row Level Security on, one read-only policy, and select granted to the roles that read it/);
});

test("a file with no date says nothing about defaults", () => {
  assert.doesNotMatch(get(scan("", T, "schema.sql"), "scan:no-rls:").why, NOTE);
});

test("the prompt for an unlocked table looks at its old policies first", () => {
  assert.match(get(scan("20260101", T), "scan:no-rls:").prompt, /First list the policies the table already has: .* drop each one that lets in more people than it should/);
});
