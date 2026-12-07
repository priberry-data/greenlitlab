// Statements written inside an anonymous DO block run with the migration, so they are read. They can add a finding
// or raise one, never remove or lower one: any of them may be guarded, rolled back or never reached.
import test from "node:test";
import assert from "node:assert";
import { scanFiles } from "../src/scan-files.mjs";

const PKG = JSON.stringify({ dependencies: { "@supabase/supabase-js": "2.0.0" } });
const scan = (...sql) => scanFiles(new Map([["package.json", PKG], ["package-lock.json", "{}"], ...sql.map((s, i) => [`supabase/migrations/2026010100${String(i).padStart(2, "0")}_m.sql`, s])]), {});
const found = (r, rule) => r.findings.filter((f) => f.id.startsWith(`scan:${rule}`));
const open = (r) => found(r, "policy-true");
const NOTES = "create table public.notes (id int, body text);\nalter table public.notes enable row level security;";
const OPEN = 'create policy "p" on public.notes for delete using (true)';
const TIGHT = 'create policy "p" on public.notes for delete using (auth.uid() = id)';

test("an open rule inside DO is found, with its own line number", () => {
  for (const body of [
    `do $$ begin ${OPEN}; end $$;`,
    `do $do$\nbegin\n  ${OPEN};\nend\n$do$;`,
    `do $$ begin if not exists (select 1 from pg_policies where policyname = 'p') then ${OPEN}; end if; end $$;`,
    `do $$ begin ${OPEN}; exception when duplicate_object then null; end $$;`,
    `do $$ begin perform 1; exception when others then ${OPEN}; end $$;`,
    `do language plpgsql $$ begin ${OPEN}; end $$;`,
    `do $$ declare x int; begin for x in select 1 loop ${OPEN}; end loop; end $$ language plpgsql;`,
    `DO $$ BEGIN IF true THEN NULL; ELSE ${OPEN}; END IF; END $$;`,
  ])
    assert.equal(open(scan(`${NOTES}\n${body}`)).length, 1, body);
  assert.match(open(scan(`${NOTES}\ndo $$\nbegin\n  ${OPEN};\nend $$;`))[0].where, /:5$/);
});

test("not counted: a function body, a comment, a string, and SQL built for EXECUTE", () => {
  for (const sql of [
    `create function public.f() returns void language plpgsql as $$ begin ${OPEN}; end $$;`,
    `do $$ begin -- ${OPEN};\n null; end $$;`,
    `do $$ begin /* ${OPEN}; */ null; end $$;`,
    `do $$ begin raise notice '${OPEN};'; end $$;`,
    `do $$ begin execute '${OPEN}'; end $$;`,
    `do $$ begin execute $q$ ${OPEN} $q$; end $$;`,
  ])
    assert.equal(open(scan(`${NOTES}\n${sql}`)).length, 0, sql);
});

test("a DO block never removes a finding, even when its statement surely runs", () => {
  for (const fix of ['do $$ begin drop policy "p" on public.notes; end $$;', `do $$ begin drop policy if exists "p" on public.notes; ${TIGHT}; end $$;`])
    assert.equal(open(scan(`${NOTES}\n${OPEN};`, fix)).length, 1, fix);
  // A top-level statement still does, whether the rule it removes was written inside DO or not.
  assert.equal(open(scan(`${NOTES}\ndo $$ begin ${OPEN}; end $$;`, 'drop policy "p" on public.notes;')).length, 0);
});

test("a statement that may not run never closes access", () => {
  for (const fix of [
    'do $$ begin begin perform 1; exception when others then null; end; drop policy "p" on public.notes; end $$;',
    'do $$ begin if true then null; end if; drop policy "p" on public.notes; end $$;',
    `do $$ begin ${TIGHT}; exception when duplicate_object then null; end $$;`,
    'do $$ begin create policy "q" on public.notes for select using (auth.uid() = id); drop policy "p" on public.notes; exception when duplicate_object then null; end $$;',
    'do $$ begin perform 1; exception when others then begin perform 2; end; drop policy "p" on public.notes; end $$;',
    'do $$ <<b>> begin if exists (select 1) then exit b; end if; drop policy "p" on public.notes; end $$;',
    'do $$ declare r int; begin if false then for r in select case when true then 1 end loop null; end loop; drop policy "p" on public.notes; end if; end $$;',
    'do $$ begin if false then alter policy "p" on public.notes rename to "q"; end if; end $$; drop policy if exists "q" on public.notes;',
    'do $$ begin if false then drop policy "p" on public.notes; end if; end $$;',
    `do $$ begin if not exists (select 1) then ${TIGHT}; end if; end $$;`,
    'do $$ begin if false then alter policy "p" on public.notes using (false); end if; end $$;',
    'do $$ begin perform 1; exception when others then drop policy "p" on public.notes; end $$;',
    'do $$ begin if true then return; end if; drop policy "p" on public.notes; end $$;',
    'do $$ begin while false loop drop table public.notes; end loop; end $$;',
    'do $$ begin case when false then drop policy "p" on public.notes; else null; end case; end $$;',
    'do $$ begin if false then if true then null; end if; drop policy "p" on public.notes; end if; end $$;',
  ])
    assert.equal(open(scan(`${NOTES}\n${OPEN};`, fix)).length, 1, fix);
});

test("Row Level Security: off inside DO is found; on inside DO does not clear a table", () => {
  const T = "create table public.notes (id int, contact_email text);";
  assert.equal(found(scan(T, "do $$ begin alter table public.notes enable row level security; end $$;"), "no-rls")[0].severity, "high");
  assert.equal(found(scan(NOTES, "do $$ begin if true then alter table public.notes disable row level security; end if; end $$;"), "no-rls")[0].severity, "high");
  const inside = scan("do $$ begin create table public.logs (id int); end $$;");
  assert.equal(found(inside, "no-rls")[0].severity, "high");
});

test("a large file of DO blocks is read quickly", () => {
  const sql = Array.from({ length: 4000 }, (_, i) => `do $$ begin if not exists (select 1) then create policy "p${i % 7}" on public.notes for select using (auth.uid() = id); end if; end $$;`).join("\n");
  const t = Date.now();
  scan(`${NOTES}\n${sql}`);
  assert.ok(Date.now() - t < 20000);
});

test("what was found with DO blocks unread is still found, at the same severity", () => {
  const IF = (x) => `do $$ begin if current_setting('app.legacy', true) = 'on' then ${x} end if; end $$;`;
  const bucket = (id, v) => `insert into storage.buckets (id, name, public) values ('${id}', '${id}', ${v});`;
  const keeps = (sql, rule, severity) => assert.equal(found(scan(...sql), rule).find((f) => f.severity === severity)?.severity, severity, sql.join("\n"));
  keeps([IF(bucket("invoices", false)), "create policy r on storage.objects for select using (bucket_id = 'invoices');"], "", "critical");
  keeps(["do $$ begin create policy a on storage.objects for select to authenticated using (true); end $$;", "create policy b on storage.objects for select using (true);"], "storage-open", "high");
  keeps(["create view public.v as select id, email from auth.users;", IF("create or replace view public.v as select 1 as id;")], "", "critical");
  keeps([IF("create table public.profiles (id uuid);"), "create table if not exists public.profiles (id uuid, email text);\nalter table public.profiles enable row level security;\ncreate policy r on profiles for select using (true);"], "open-profile", "high");
  keeps(["create table public.users_data (id int);", IF("alter table public.users_data rename to users_data_old;"), "drop table if exists public.users_data_old;"], "no-rls", "high");
});

test("renaming a column back and forth under a condition does not run out of memory", () => {
  const pair = "alter table public.t rename column a to b; alter table public.t rename column b to a;";
  const t = Date.now();
  scan("create table public.t (a text);", `do $$ begin if true then ${pair.repeat(200)} end if; end $$;`);
  assert.ok(Date.now() - t < 20000);
});

test("a quoted language name still counts what EXECUTE switches on", () => {
  const T = "create table public.notes (id int);";
  assert.equal(found(scan(T, "do language 'plpgsql' $$ begin execute 'alter table public.notes enable row level security'; end $$;"), "no-rls").length, 0);
});

test("a DO block full of dollar tags that never close is given up on quickly", () => {
  const sql = "do $$ begin perform 1 " + Array.from({ length: 100000 }, (_, i) => `$a${i}$`).join(" ");
  const t = Date.now();
  scan(`${NOTES}\n${sql}`);
  assert.ok(Date.now() - t < 20000);
});

test("a very long DO block, and a policy name that looks like an internal copy", () => {
  assert.equal(scan(`do $$ begin ${"drop table a;".repeat(130000)} end $$;`).truncated, false);
  const odd = scan(`${NOTES}\ncreate policy "p\u00011" on public.notes for delete using (true);\ndrop policy if exists "p" on public.notes;`);
  assert.equal(open(odd).length, 1);
});
