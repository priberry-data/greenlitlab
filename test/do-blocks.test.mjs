// Statements written inside an anonymous DO block run with the migration, so they count. One that may not run (under
// IF, a loop, an exception handler or after RETURN) can open access but never closes it.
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

test("a statement that surely runs closes access", () => {
  for (const fix of [
    'do $$ begin drop policy "p" on public.notes; end $$;',
    `do $$ begin drop policy if exists "p" on public.notes; ${TIGHT}; end $$;`,
    'do $$ begin begin perform 1; exception when others then null; end; drop policy "p" on public.notes; end $$;',
    'do $$ begin if true then null; end if; drop policy "p" on public.notes; end $$;',
  ])
    assert.equal(open(scan(`${NOTES}\n${OPEN};`, fix)).length, 0, fix);
});

test("a statement that may not run never closes access", () => {
  for (const fix of [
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

test("Row Level Security: surely on is clear, on under a condition is a question, off is found", () => {
  const T = "create table public.notes (id int, contact_email text);";
  assert.equal(found(scan(T, "do $$ begin alter table public.notes enable row level security; end $$;"), "no-rls").length, 0);
  const maybe = scan(T, "do $$ begin if true then alter table public.notes enable row level security; end if; end $$;", "create policy p on notes for select using (true);");
  assert.equal(found(maybe, "no-rls")[0].severity, "medium");
  assert.equal(found(maybe, "open-profile")[0].severity, "high", "the open read rule is still reported");
  assert.equal(found(scan(NOTES, "do $$ begin if true then alter table public.notes disable row level security; end if; end $$;"), "no-rls")[0].severity, "high");
});

test("a large file of DO blocks is read quickly", () => {
  const sql = Array.from({ length: 4000 }, (_, i) => `do $$ begin if not exists (select 1) then create policy "p${i % 7}" on public.notes for select using (auth.uid() = id); end if; end $$;`).join("\n");
  const t = Date.now();
  scan(`${NOTES}\n${sql}`);
  assert.ok(Date.now() - t < 20000);
});
