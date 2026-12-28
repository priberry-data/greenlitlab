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
const NOTE = /no file here grants this one to anon/;

test("a table made after the change and not granted to anon: same severity, plus the note", () => {
  for (const [id, sql] of [["scan:no-rls:", T], ["scan:open-profile:", OPEN]]) {
    const before = get(scan("20260101", sql), id), after = get(scan("20261210", sql), id);
    assert.equal(after.severity, before.severity, id);
    assert.equal(after.severity, "high");
    assert.doesNotMatch(before.why, NOTE);
    assert.match(after.why, NOTE);
    assert.match(get(scan("20261210", sql, "20261210000000-3f2a.sql"), id).why, NOTE, "Lovable's older style of name");
    assert.match(get(scan("20261210", `${sql} grant select on public.members to authenticated;`), id).why, NOTE);
  }
});

test("a grant to anon in the files settles it: no note", () => {
  for (const grant of ["grant select on public.members to anon;", "grant select on table members to authenticated, anon;", "grant all on all tables in schema public to anon;", "grant select (contact_email) on public.members to anon;"])
    for (const [id, sql] of [["scan:no-rls:", T], ["scan:open-profile:", OPEN]]) assert.doesNotMatch(get(scan("20261210", `${sql} ${grant}`), id).why, NOTE, grant);
});

test("the prompts say how to answer \"permission denied\" without opening a private table", () => {
  assert.match(get(scan("20260101", T), "scan:no-rls:").prompt, /never grant a private table to anon/);
  assert.match(get(scan("20260101", OPEN), "scan:open-profile:").prompt, /grant select on it to the roles that read it/);
});

test("a file with no date says nothing about defaults", () => {
  assert.doesNotMatch(get(scan("", T, "schema.sql"), "scan:no-rls:").why, NOTE);
});
