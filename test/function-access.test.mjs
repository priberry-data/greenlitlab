// Who may call a database function after every grant and revoke, the way Postgres on Supabase works it out: a function
// starts with two permissions the public can use (PUBLIC's and anon's own), and it is closed only when both are gone.
import test from "node:test";
import assert from "node:assert/strict";
import { scanFiles } from "../src/scan-files.mjs";

const fn = (name, args = "a uuid", extra = "") => `create or replace function public.${name}(${args}) returns void language sql security definer ${extra} as $$ select 1 $$;`;
const scan = (...files) => scanFiles(new Map(files.map((t, i) => [`supabase/migrations/2026010${i + 1}_x.sql`, t]))).findings.filter((f) => /definer-function/.test(f.id));
const titles = (...files) => scan(...files).map((f) => f.title);
const OPEN = ['The function "f" runs with full rights and anyone can call it'];
const missed = (who, name = "f") => [`Anyone can still call "${name}": the revoke missed ${who}`];

test("nothing revoked: anyone can call it", () => {
  assert.deepEqual(titles(fn("f")), OPEN);
  assert.deepEqual(titles(fn("f"), "grant execute on function public.f(uuid) to authenticated;"), OPEN);
});

test("taken from both PUBLIC and anon: closed", () => {
  for (const revoke of [
    "revoke execute on function public.f(uuid) from public, anon;",
    "revoke all on function public.f(uuid) from anon, authenticated, PUBLIC;",
    "revoke all privileges on function f(uuid) from public; revoke execute on function f from anon;",
    'revoke execute on function "public"."f"(p_a uuid) from "anon", public cascade;',
    "revoke execute on routine public.f(uuid) from public, anon;",
    "revoke execute on all functions in schema public from public, anon;",
  ]) assert.deepEqual(titles(fn("f"), revoke), [], revoke);
});

test("only one of the two taken: the revoke missed the other", () => {
  assert.deepEqual(titles(fn("f"), "revoke all on function public.f(uuid) from public;"), missed("anon"));
  assert.deepEqual(titles(fn("f"), "revoke all on function public.f(uuid) from anon, authenticated;"), missed("PUBLIC"));
});

test("severity: a server-only function left open is worse than one meant for signed-in users", () => {
  const revoke = "revoke all on function public.f(uuid) from public;";
  assert.equal(scan(fn("f"), revoke, "grant execute on function public.f(uuid) to service_role;")[0].severity, "high");
  assert.equal(scan(fn("f"), revoke, "grant execute on function public.f(uuid) to authenticated;")[0].severity, "medium");
});

test("given to anon by name after a revoke: a decision, not a mistake", () => {
  assert.deepEqual(titles(fn("f"), "revoke all on function public.f(uuid) from public; grant execute on function public.f(uuid) to anon, authenticated;"), []);
});

test("a grant after the revoke opens it again", () => {
  assert.equal(titles(fn("f"), "revoke all on function public.f(uuid) from public, anon;", "grant execute on function public.f(uuid) to public;").length, 1);
});

test("create or replace keeps the permissions; drop and create starts again", () => {
  const revoke = "revoke all on function public.f(uuid) from public, anon;";
  assert.deepEqual(titles(fn("f"), revoke, fn("f")), []);
  assert.deepEqual(titles(fn("f"), revoke, `drop function if exists public.f(uuid); ${fn("f")}`), OPEN);
  assert.deepEqual(titles(fn("f"), "drop function public.f(uuid);"), []);
});

test("another argument list is another function", () => {
  const revoke = "revoke all on function public.f(uuid) from public, anon;";
  assert.deepEqual(titles(fn("f"), revoke, fn("f", "a uuid, b text default 'x, y'")), OPEN);
  assert.deepEqual(titles(fn("f"), fn("f", "a int, b varchar(20)[]"), revoke, "revoke all on function public.f(integer, character varying[]) from public, anon;"), []);
  assert.deepEqual(titles(fn("f", "in a timestamptz, out b int"), "revoke all on function public.f(timestamp with time zone) from public, anon;"), []);
});

test("several functions in one revoke", () => {
  assert.deepEqual(titles(fn("f"), fn("g", "n numeric(10,2), t text"), "revoke execute on function public.f(uuid), public.g(numeric, text) from public, anon;"), []);
});

test("default permissions apply to functions made afterwards only", () => {
  const both = "alter default privileges for role postgres in schema public revoke execute on functions from anon, authenticated; alter default privileges revoke execute on functions from public;";
  assert.deepEqual(titles(both, fn("f")), []);
  assert.deepEqual(titles(fn("f"), both), OPEN);
  // Postgres's own grant to PUBLIC can't be taken away for one schema.
  assert.deepEqual(titles("alter default privileges in schema public revoke execute on functions from public, anon;", fn("f")), OPEN);
});

test("security invoker, set schema and rename", () => {
  assert.deepEqual(titles(fn("f"), "alter function public.f(uuid) security invoker;"), []);
  assert.deepEqual(titles(fn("f"), "alter function public.f(uuid) set schema private;"), []);
  assert.deepEqual(titles(fn("g"), "alter function public.g(uuid) rename to f;"), OPEN);
  assert.deepEqual(titles("create function public.f() returns void language sql as $$ select 1 $$;", "alter function public.f() security definer;"), OPEN);
});

test("trigger functions can't be called", () => {
  assert.deepEqual(titles("create function public.f() returns trigger language plpgsql security definer as $$ begin return new; end $$;"), []);
  assert.deepEqual(titles("create function public.f() returns trigger language plpgsql as $$ begin return new; end $$;", "alter function f() security definer;"), []);
});

test("a revoke that may not run closes nothing (nor does any lock inside a DO block, since 0.6.2)", () => {
  assert.deepEqual(titles(fn("f"), "do $$ begin revoke execute on function public.f(uuid) from public, anon; end $$;"), OPEN);
  assert.deepEqual(titles(fn("f"), "do $$ begin if exists (select 1) then revoke execute on function public.f(uuid) from public, anon; end if; end $$;"), OPEN);
});

test("a loop that builds its revokes: one low question, not a claim either way", () => {
  const loop = (roles) => `do $$ declare r record; begin for r in select oid::regprocedure as sig from pg_proc loop execute format('REVOKE EXECUTE ON FUNCTION %s FROM ${roles}', r.sig); end loop; end $$;`;
  const [one, ...more] = scan(fn("f"), fn("g"), loop("anon, PUBLIC"));
  assert.equal(more.length, 0);
  assert.equal(one.severity, "low");
  assert.match(one.title, /locked 2 functions/);
  assert.match(one.why, /^f, g run with full rights/);
  assert.equal(scan(fn("f"), loop("anon, PUBLIC"), "revoke execute on function public.f(uuid) from anon;")[0].severity, "low");
  assert.deepEqual(titles(fn("f"), loop("PUBLIC")), OPEN); // anon's own permission is still there
  assert.deepEqual(titles(fn("f"), loop("anon, PUBLIC"), fn("g")), ['The function "g" runs with full rights and anyone can call it', 'Check that this block locked "f"']);
});

test("a block that names the functions it locks says nothing about the others", () => {
  const one = `do $$ begin if to_regprocedure('public.f(uuid)') is not null then execute 'REVOKE ALL ON FUNCTION public.f(uuid) FROM PUBLIC, anon'; end if; end $$;`;
  assert.deepEqual(titles(fn("f"), fn("g"), one), ['The function "g" runs with full rights and anyone can call it', 'Check that this block locked "f"']);
  const list = `do $$ declare n text; begin foreach n in array array['f','h'] loop execute format('REVOKE ALL ON FUNCTION public.%I(uuid) FROM PUBLIC, anon', n); end loop; end $$;`;
  assert.deepEqual(titles(fn("f"), fn("g"), list), ['The function "g" runs with full rights and anyone can call it', 'Check that this block locked "f"']);
  const allBut = `do $$ declare r record; begin for r in select oid::regprocedure s from pg_proc where proname not in ('g') loop execute format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, anon', r.s); end loop; end $$;`;
  assert.match(titles(fn("f"), fn("g"), allBut)[0], /locked 2 functions/);
});

test("a database dump's GRANT ALL TO anon isn't a decision", () => {
  assert.deepEqual(titles(fn("f"), "REVOKE ALL ON FUNCTION public.f(a uuid) FROM PUBLIC; GRANT ALL ON FUNCTION public.f(a uuid) TO anon; GRANT ALL ON FUNCTION public.f(a uuid) TO authenticated;"), missed("anon"));
});

test("a long revoke is read quickly", () => {
  const many = Array.from({ length: 20000 }, (_, i) => `public.f${i}(uuid, text)`).join(", ");
  const t = Date.now();
  titles(fn("f"), `revoke execute on function ${many} from public, anon;`, `revoke execute on function f(${"a(".repeat(100000)} from anon;`);
  assert.ok(Date.now() - t < 2000);
});

// 25 Dec 2026: on 100 public apps, the old advice (revoke from anon, nothing else) made 60 tables in 13 apps unreadable for
// visitors, because their access rules call the function. A rule needs its readers to hold EXECUTE on what it calls.
test("a function that access rules call: the fix keeps those rules working", () => {
  const T = "create table public.posts (id uuid, published boolean); alter table public.posts enable row level security;";
  const one = (...more) => scan(`${T}\n${fn("is_boss")}`, ...more)[0];
  const forAll = one(`create policy a on public.posts for all using (public.is_boss(auth.uid()));`);
  assert.match(forAll.why, /access rules call it too, on "posts", and those rules cover visitors/);
  assert.match(forAll.fix, /^Limit the access rules that call it to signed-in users first/);
  assert.match(forAll.prompt, /1\) Find every policy.*"to authenticated".*split it in two.*2\) Revoke execute.*keep it SECURITY DEFINER/s);
  assert.doesNotMatch(forAll.fix + forAll.prompt, /INVOKER/);
  assert.match(one(`create policy a on posts using ("is_boss"(auth.uid()) or published);`).fix, /^Limit the access rules/);
  assert.match(one(`create policy a on posts for insert to anon with check (is_boss(auth.uid()));`).fix, /^Limit the access rules/);
  const signedIn = one(`create policy a on posts for select to authenticated using (is_boss(auth.uid()));`);
  assert.match(signedIn.fix, /keep it for authenticated/);
  const closed = one(`create policy a on posts using (is_boss(auth.uid()));`, "revoke execute on function public.is_boss(uuid) from public;");
  assert.match(closed.title, /the revoke missed anon/);
  assert.match(closed.prompt, /in this order.*Check my other functions for the same gap/s);
  assert.doesNotMatch(closed.prompt, /service_role only/);
});

test("a function no rule calls: the usual fix, with a warning to look first", () => {
  for (const other of ["using (this_is_boss(auth.uid()))", "using (auth.is_boss(auth.uid()))", "using (is_boss)"]) {
    const f = scan(`create table posts (id uuid); ${fn("is_boss")}`, `create policy a on posts ${other};`)[0];
    assert.match(f.fix, /^Revoke execute from public, anon and authenticated, then grant it to service_role/, other);
    // authenticated has a grant of its own on older projects, and auth.uid() is empty for the app's own server.
    assert.match(f.prompt, /revokes execute on it from public, anon and authenticated, grants it to service_role.*auth\.role\(\) = 'service_role'/s);
    assert.match(f.prompt, /writes every table, function and type in it with its schema.*First look for anything that calls it/s);
  }
  const dropped = scan(`create table posts (id uuid); ${fn("is_boss")} create policy a on posts using (is_boss(id));`, "drop policy a on posts;")[0];
  assert.match(dropped.fix, /^Revoke execute from public, anon and authenticated/);
});
