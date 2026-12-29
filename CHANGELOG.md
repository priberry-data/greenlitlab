# Changelog

## 0.6.12

Supabase plans to deprecate its `anon` and `service_role` keys in early 2027. The scan of your code knew only the old ones.

- **A new-style secret key (`sb_secret_…`) written into the code is found**, in browser code, server code and the built app. The check of a live
  address already found it.
- **Either kind of key written into a database file is found.** Webhooks and scheduled jobs written in SQL often carry one.
- **A server function that sends a secret back to its caller is found** (`Response.json({ key: Deno.env.get("OPENAI_API_KEY") })`). AI builders
  write these so the page can call a provider itself; whoever calls the function gets the key. New rule: `scan:key-returned`.
- **Build settings that copy a secret into the website are found**: `define` and `envPrefix` in a Vite config, `env` in a Next.js config. The name
  gives nothing away there, and older Google AI Studio apps did it with the Gemini key. Critical when code the browser loads uses the key, a
  warning when nothing does yet. New rule: `scan:key-in-build`.
- **Browser code that uses a secret key's variable is found under its new names too** (`SUPABASE_SECRET_KEY`, `SUPABASE_SECRET_KEYS`).
- **Fixed: a function with `verify_jwt = false` was called open when Supabase's own wrapper checks the caller**, or when it compares a key from
  `SUPABASE_SECRET_KEYS`. Supabase tells people to set it that way with the new keys.
- The demo keys that every local Supabase prints are no longer reported.
- A file built to be slow can no longer hold up the search for Supabase keys.

## 0.6.11

Every fix was followed word for word on made-up apps. These left a hole open or broke the app, and are corrected:

- **A leaked Supabase service_role key.** Making new keys doesn't stop the old one. The steps now say when it stops working, that
  switching off the old-style keys switches off the old anon key too, to put the new keys in first, and to revoke the old signing secret last.
- **Any other leaked key.** Make the new one, give it to the backend, then revoke the old one the same day. Before, the only key could be
  revoked with nothing to replace it. Suggested names no longer start with `SUPABASE_`, which Supabase refuses.
- **Emails and phone numbers that others can read.** Every open policy has to go, not just the one found. The copy of public names is filled
  for existing users, and its trigger can write to it.
- **Open sign-up.** Connect an email service before turning on confirmation: Supabase's own only delivers to your team.
- **Login secrets, payment webhooks, scheduled jobs and `.env` files.** Set the new value everywhere first, or the app stops when the fix goes live.
- **Functions meant for visitors** (a contact form, guest checkout, a public chat) get limits instead of a sign-in.
- **Cookies.** Supabase's own `sb-` cookies are no longer reported: with HttpOnly on them, people are signed out.
- Also: roles copied from sign-up details, Firebase keys that sign-in needs, and Stripe ids that don't exist in live mode.

## 0.6.10

- **The fix for a table that strangers can read could leave it open.** When a check of your live app finds one, the reason is either that Row
  Level Security is off or that a policy lets everyone in. The prompt said to turn Row Level Security on, add a policy and leave the
  existing ones alone. Policies add up, so with an old open policy the table stayed readable. The prompt and the SQL now start
  with the policies the table already has, and say to drop the open ones. They also cover views, forms that add rows without signing in,
  and roles or credits a user could set when adding a row. **If you used the earlier prompt or SQL, run the check again.**
- `scan`: the prompt for a table without Row Level Security does the same. Old policies do nothing while it is off, and start working
  when it is turned on.
- The prompt for a Supabase Security Advisor result no longer says to keep every existing policy, for the same reason. The ones for
  storage say to drop or narrow the open policies too, and to keep uploads working. The one from the check of your live app now also
  makes the bucket private: closing its list alone left every file open to anyone with the link.
- The prompts for functions anyone can call now also give the function to `service_role`. On newer Supabase projects your server may
  reach a function only through the permission everybody has, so taking that away could break your server's calls. They also take it from
  signed-in users who don't need it, and say how a check of `auth.uid()` can let your server through.
- The Firestore rules it suggests now let people add their own documents. The example checked only the stored document, so once the leak was
  closed the app could not save anything new. The Firebase prompts also cover broader rules that would keep the data open, lists, shared documents and public pages.

## 0.6.9

- **Greenlit knows that a new Supabase table may be closed until something grants access to it.** Supabase changed that default in 2026.
  Your files can't show which default your project has, so the finding and its severity stay the same. If the table is new and no file
  grants it to visitors or signed-in users, `scan` now says it may be closed today, and to fix it anyway.
- The fix prompts tell your AI what to do about "permission denied for table": grant the table only to the roles that need it, and never
  grant a private table to `anon`.
- **The README names Rolelock 0.1.5.** It named 0.1.3. Rolelock 0.1.3 could say CLEAR on a project where Lovable's older migration files
  had not been read.

## 0.6.8

- **`--mine` no longer says "database checked" when it found no database.** If the code your app sends to visitors names no Supabase or
  Firebase project, there was nothing to test, and the report now says that and points to `npx greenlitlab scan`. The grade is the same.
- An address on your own computer, such as `localhost:3000`, gets an explanation and the command that reads your project's files instead.
- With `--fail-on`, an app that couldn't be reached is exit code 3 ("not checked"), as in `scan`. It was 1, the code for "problem found".
  Both still fail a CI job.
- Options without an address, a folder instead of an address and a missing advisor file each get a clear message and exit code 2.
- The line for copying a fix prompt fits your system: `pbcopy` on a Mac, `clip` on Windows.

## 0.6.7

- **Says when a live Next.js app is behind three later critical fixes** (before 15.5.28, or 16.0.0 to 16.4.0). It appears only when a Next.js server answers and the page has an image that Next.js resizes, because two of the holes are in that feature. Whether they reach the app depends on its host, so the finding is low. It never appears beside the December 2025 finding, because one update closes both.

## 0.6.6

- **Finds a Next.js version with the critical hole of December 2025** (CVE-2025-55182, "React2Shell"), from the app's address alone. A Next.js app that uses the App Router states its version in a script every visitor downloads, and Greenlit now reads it. It only reads: it never tries the hole.
- With a sign that a Next.js server answers, the finding is critical, so the grade is F. Without one (a static export, or a host that hides it), it's medium.
- The exact version isn't shown in the result. Fixed versions and apps on the older Pages Router aren't flagged.
- We tried it on six small Next.js apps we built ourselves: two affected, two fixed, one on the Pages Router and one static export. All six came out right. It looks for this one hole; for a full list of known holes, run `npm audit` in your project.
- `scan` is unchanged.

## 0.6.5 (25 December 2026)

- **Finds functions their own migration failed to lock.** On Supabase a new function can be called by the public in two ways: Postgres gives it to PUBLIC, and Supabase gives it to `anon` by name. `revoke … from public` alone leaves the second one, and `from anon` alone leaves the first. `scan` used to take either as closed. It now says "Anyone can still call …: the revoke missed anon" (or PUBLIC): **high** when the function was meant for the server only, **medium** when it was meant for signed-in users.
- **No longer says "anyone can call it" about functions that are closed.** Permissions now follow Postgres: `create or replace` keeps them, `drop` and `create` starts again, two argument lists are two functions, and `alter default privileges`, `on all functions in schema`, several functions in one `revoke`, `security invoker`, `set schema` and `rename` are read.
- **A block that locks functions in a loop** (`execute format('revoke …')`) is one low finding that asks you to check, because the files don't show which functions it reached.
- A function taken from PUBLIC and then given to `anon` by name is a decision, so it isn't reported.
- **The fix for a `SECURITY DEFINER` function no longer breaks pages that visitors can see.** When your access rules call the function (`has_role` in most Lovable apps), taking it away from `anon` on its own makes those tables fail with "permission denied for function". The advice now limits the rules first, then revokes. We applied both versions in test databases to 100 public apps that get this finding (of 216): the old advice made 60 tables in 13 apps unreadable for visitors, the new one none. If you followed the old advice, check what your app shows without signing in.
- **Better fixes for a rule that lets everyone in.** The advice used to be "compare auth.uid() with the row's owner" every time. On a table of credits or roles that would let users change their own, and on a contact form it would turn visitors away. It now asks who the rule is for, says a rule named "Service role can …" isn't needed by the server, but that your own pages may be using the table too, and names those pages when it finds them in a single-page app (43 of 91 such rules in real apps had another user), and never hands users their own balance or role.
- **Clearer advice for a view that skips Row Level Security.** Turning on `security_invoker` closes the view to visitors, which is usually the point, but a page meant to be public then goes empty with no error (of 28 views we tried it on, 9 went empty that way for visitors, and 4 stopped working for signed-in users). The prompt now asks who reads the view first, and names the pages that do when it finds them in a single-page app.
- **Safer advice for file storage and roles.** A rule for "each user's own folder" hides files stored under any other path, and most of the 82 real apps we checked that upload files have some; the prompt now looks at the upload paths first. Moving a role check to `app_metadata` locks everyone out until roles are set there; the prompt now says to list them first.
- **The fix for "skips the sign-in check" asks who calls the function.** It used to know only webhooks and signed-in users, so a password reset, a contact form or a scheduled job could be locked out.
- **An edge function that refuses callers without your secret is now a low note, not a high finding.** Telegram's secret header, a scheduled job's token and a comparison with the service key count when the code turns everyone else away. Comparing with the public anon key doesn't.
- How we checked: we ran the migrations of 216 public AI-built apps in a real Postgres and asked it who may call each function. 0.6.4 said "anyone can call it" 156 times when nobody outside could, in 8 apps; 0.6.5 never does. It names 683 functions that really are open, up from 651, and leaves another 20 to the "check this block" note. It also names 156 functions we couldn't confirm either way, because that app's migrations didn't all run.

## 0.6.4

- **`scan` of a folder with no code no longer says "Nothing found".** It says nothing was checked, and `--fail-on` exits with 3, so a wrong folder in CI can't pass.

## 0.6.3

- **`scan` ends its report with one line about Priberry Cloud:** "Run this check on every pull request: priberry.com/cloud". Only the scan's own report shows it: never `--json`, `--prompt`, `advisor`, `questions` or the grade of a live app, and it never changes the exit code. It has no colour when the output isn't a terminal. Set `PRIBERRY_NO_TIPS=1` to leave it out. Greenlit has no `--quiet` flag.
- `scan --json` is byte for byte what 0.6.2 printed (test/cloud-tip.test.mjs compares it with 0.6.2's output for a fixed project). Proof the new tests check the change: run against 0.6.2's `bin/greenlit.mjs`, three of the four fail (the line missing, and the default-on control in the other two); with the change all four pass.

## 0.6.2

- **`scan` now reads the statements inside `DO $$ … $$` blocks.** Until now an always-true rule written that way was missed. What is inside a block can add a finding or raise one, and never removes or lowers one, so a fix written inside `DO` still shows. SQL built as text for `EXECUTE` is still not read.
- Because a block with any condition or error handler never closes access, a view, function or rule that is created and then locked inside the same kind of block can be reported although it is closed. If you see that, check the live database, or write the lock as a plain statement.
- The welcome screen's line is now "Find the leaks before your users do." (it said "Know it's safe before you launch.", which reads as a promise no check can make). The website's title, headline and guides page say the same.

## 0.6.1

- **New check: a read rule that hands out contact details** (`scan:open-profile:<table>`). A Row Level Security policy `for select` (or `for all`) whose condition is `true` (or `1=1`, `(select true)`, `true or …`) on a table whose columns include an email, phone, birth date, home address or ID number is now its own finding: **high** when anyone can read people's details (no role, `public` or `anon`), **medium** when only signed-in users pass (`to authenticated`, or a condition that only asks `auth.uid() is not null`), since anyone can sign up. A read rule covers every column, so a profiles table meant to show a name and an avatar hands out the email next to it. From Priberry's study of public Lovable apps: in 25 of the 32 apps that exposed contact details, the open table was a profiles or users table with a rule like this.
  - **Places, listings and organisations are asked about, not blocked (medium).** When the table's last word is a place, listing or organisation (`stores`, `restaurants`, `venues`, `locations`, `events`, `listings`, `properties`, `jobs`, `vendors`, `clinics`, `hotels`, `offices`, `schools`, `organizations` and the like, singular too), or every contact column is a business's own (`support_`, `business_`, `venue_`, `store_`, `office_`, `company_`, `agent_`, `shop_`, `public_` or `…_public`), the prompt asks whether it is meant to be public: keep it and mark it reviewed if these are a business's details, lock it to the owner if they are people's. `event_attendees`, `company_employees`, `waitlist`, `leads`, `bookings` and `posts.author_email` stay high.
  - **Who can really read is worked out.** A restrictive select (or all) policy with a real condition keeps out the roles it covers (one that only asks whether someone is signed in keeps out anon). `revoke select` (or `all`) on the table from `anon` or `authenticated` removes that role, and a column grant after it (`grant select (id, username) on t to anon`) opens only those columns: the finding names only the contact columns that can be read, and none means no finding. A revoke from `PUBLIC` alone doesn't count, since Supabase grants to `anon` and `authenticated` by name.
  - Columns are read from `create table` and from later `alter table … add column`, `drop column` and `rename column` (and follow the table through `alter table … rename to`, policies included), by the column's own name split into words (`contact_email`, `phoneNumber`, `DateOfBirth`, `contact_number`, `emergency_contact`, `pan_number`, `upi_id`, `license_number`, `mail`). Flags about a detail (`email_verified boolean`, `phone_confirmed_at`, `email_hash`) and links such as `address_id uuid` don't count (`notification_…` and `provider_…` names do when they end in email, phone or address: `notification_email`); nor do a name, username, avatar or city alone.
  - One finding per table, the widest rule winning. Such a table is no longer also listed in the `scan:public-read:*` question. A `for all` rule still gets its `scan:policy-true:<table>:all` finding too, for the writes.
  - Not flagged: a table with Row Level Security off (that is `scan:no-rls`), a restrictive policy on its own, one for `service_role` or a custom role only, a dropped policy or table, and a select policy with no `using` (Postgres lets no row through one on its own). Not seen: SQL inside a `DO` block or built for `EXECUTE` (as for the always-true policy checks; the README says so).
  - The finding lists the columns (`columns`) and its fix prompt says: limit reads to the row's owner (`auth.uid() = id`), or keep the public fields in their own table or a `security_invoker` view and lock the base table.
- Always-true policy checks also read `(select true)` as true.
- A table renamed with `alter table … rename to` keeps its policies under the new name.
- `contactColumn(name, type)` is exported from `src/scan-files.mjs`.

## 0.6.0

- **The project scan also runs over files held in memory.** `scanFiles(files, opts)` takes a `Map` of path to content and returns the same result as `codeScan(folder)`, with no disk, git or network, so it can run where there is no filesystem. It lives in `src/scan-files.mjs`, the package's main entry, which imports nothing but `node:path` and `node:crypto`. `codeScan` (in `src/scan.mjs`) now reads the folder into that map (`readFolder`) and calls it, so both give the same answer; a parity test runs every scan fixture both ways.
- A tracked `.env` file sent to `scanFiles` without its values is reported as a medium finding to review (`scan:env-review`: check it holds no secret key), never as a blocker. `greenlit scan` on a folder is unchanged: it reads the values and still flags a tracked `.env` only when it holds a filled-in secret.
- `scanFiles` takes a `Map` or a plain object. Content may be a string, a `Uint8Array`, an `ArrayBuffer` or `null`; anything else is a `TypeError` naming the file, raised before the scan starts. Paths read `\` as `/` (before the folders to skip), drop a leading `./` and lose control characters. A path that is absolute, climbs out with `..` or holds a NUL character is not scanned and is listed in the result's `skippedPaths` with the reason.
- `scanFiles` stops at limits when it is called directly: `maxFindings`, `maxBytes` and `deadlineMs` (defaults in `HOSTED_LIMITS`). A scan that stops says so (`truncated: true` and `stopped` with the limit reached) and adds nothing more, so a half-read project never reads as clean. `codeScan` and `greenlit scan` set no limits, as before.
- **Quoted names are read correctly.** A name in double quotes may hold any character and keeps its case (`"my-table"`, `public."my-table"`, `"Orders"`); an unquoted name is folded to lower case, as Postgres does. Before, every name was lower-cased and a hyphenated quoted name was cut short, so a table with Row Level Security switched on was reported without it. What changes for a quoted name with capitals (unquoted names and quoted lower-case names are unchanged):
  - Tables: `scan:no-rls:<table>`, `scan:policy-true:<table>:<action>`, `scan:policy-user-metadata:<table>` and the `tables` list of `scan:public-read:*` use the name as written (`scan:no-rls:Orders`, was `orders`).
  - Views: `scan:view-definer:<view>`, `scan:view-auth-users:<view>`, `scan:matview-exposed:<view>` keep the view's case.
  - Functions: `scan:definer-function:<function>` keeps the function's case.
  - Policies: a policy's name is case-sensitive when quoted, so `drop policy "Read"` no longer removes a policy created as `"read"` (Postgres wouldn't either).
  - `"Orders"` and `orders` are two tables, as in Postgres: switching RLS on for one doesn't count for the other.
  - Names are matched exactly as written, so `"orders "`, `"my  table"` and a name with a zero-width character are not `orders` or `"my table"`. Only what is shown is cleaned: in ids, titles and fixes a control, bidi or zero-width character shows as `?` (in names, storage bucket ids and function names from `config.toml`), and a name over 63 characters is shortened with a hash so two names never share an id. No finding text carries a control or bidi character.
- A path `scanFiles` drops (absolute, `..`, NUL, or a duplicate) that would have been SQL, rules or config is listed in `unread`, judged by the path with control characters taken out (`002.sql` followed by NUL counts as SQL).
- `greenlit scan` never prints a green "Nothing found" for a partial scan: it prints "Not fully checked" with the reason (files that couldn't be read, a file cap, a limit), and `--fail-on` exits with 3 instead of passing (documented in the README).
- A long `revoke … on function …` statement is read in linear time (1.4 MB took 30 s; now 13 ms, and 16 MB 79 ms).
- A file that can't be read (no permission, gone mid-scan) now counts as a file and, if it is SQL or a rules file, is listed in `unread` (so the result is partial, never clean). Before, it was left out without a word.
- Large inputs no longer slow the scan down out of proportion: 4 MB of `create table` lines takes about a tenth of a second (it took 85 seconds), and a `.ts` file full of public-prefixed secret names is linear too. `greenlit scan` reads each file when it reaches it rather than loading the project and its build output up front, so memory stays near the 0.5.4 level.
- `src/scan.mjs` now needs `src/scan-files.mjs` next to it. Anything that copies the scan file on its own must copy both; launch-blockers 0.2.6 does.

## 0.5.4

- **Six Priberry tools.** The README, llms.txt, the site and guide footers and public report pages now name Rolelock too (`npx rolelock@0.1.0 ./my-app`), and the README and llms.txt give each tool its one command.

## 0.5.3

- **"Copy all fixes" ends with a re-check.** The combined prompt (`--prompt all`, the web page's Copy all fixes button, and the MCP tool's `allFixes`) now closes with: "When every fix is live, check again at https://greenlit.priberry.com/?url=<your app> and tell me the new grade." The web and the CLI give the same words, and a test keeps them identical.
- **Claude Code plugin.** The repo is now a Claude Code plugin (`.claude-plugin/plugin.json` and `.mcp.json`) that runs `npx -y greenlitlab mcp`.
- **MCP registry.** Each release now also publishes to registry.modelcontextprotocol.io from GitHub Actions, signed in with the workflow's own GitHub identity.
- Public report pages name all five free tools from Priberry: Launch Blockers, Greenlit, Crumple, Tare and MarkOS.

## 0.5.2

- **Keys baked into the built app are found.**
  - `greenlitlab scan` now also reads `dist/`, `build/`, `out/` and `.next/static` for key shapes and Supabase service_role tokens. These are the files that ship to visitors.
  - A `VITE_` or `NEXT_PUBLIC_` variable is swapped for its value when the app is built, so a key can be missing from the source and still be public. Priberry's study found AI keys shipped this way in about 1 in 30 public Lovable apps.
  - Values are never shown. A build folder that is a symlink out of the project is not read.
- Every key finding in a built app says to rotate the key first.

## 0.5.1

Hand-checked against real public Lovable projects (25 November 2026). Each wrong answer became a test case.

- **Fewer false alarms:**
  - Lovable's default `.env` (Supabase URL and publishable key) is fine. A tracked `.env` is flagged only when it holds a filled-in secret whose name doesn't ship to the browser anyway.
  - Examples, fixtures and root `tests/` folders are skipped, because security tools plant leaks there on purpose. A key with a real key's shape still counts there.
  - Row Level Security isn't expected of MySQL or SQLite migrations.
  - These are no longer read as secrets: secret names in comments, in quoted lists of names, or held as JSON values, and Shopify storefront and EmailJS public keys.
  - `verify_jwt = false` is fine when the function checks the signed-in user (`auth.getUser`, `getClaims`), a cron secret or an API key header in its own code.
  - `with (security_invoker)` with no value counts as on.
  - A tracked `.env` holding a database address with no password in it (a local SQLite file, `postgres://localhost/app`) isn't a secret.
  - Firestore and Storage rules that let anyone read a collection are flagged only on catch-all paths (`/{document=**}`, not `/avatars/{path=**}`) or paths that look like people's data (users, messages, orders, uploads…). Public listings, posts and images are often meant to be readable. Open writes and test-mode rules are still always flagged.
  - An AI SDK set to run in the browser (`dangerouslyAllowBrowser: true`) is flagged only when its key comes from the build environment or is written into the code, not when the visitor types in their own key.
- **Clearer findings:**
  - A login secret used only as a fallback for a missing environment variable (`process.env.JWT_SECRET || "…"`, `os.getenv("SECRET_KEY", "…")`) is its own finding, `scan:auth-secret-fallback`.
  - Login secrets passed straight to `jwt.sign`, express-session, cookieParser or Flask's config are caught.

## 0.5.0 (23 November 2026)

`greenlit scan` was rebuilt after an adversarial audit of the project scan that Launch Blockers runs before deploys.

- **SQL is read statement by statement, in the order the migrations run.** Row Level Security switched off again, tables dropped or renamed, and policies altered, renamed or dropped are all followed, so a later migration that undoes a fix is caught. A rule that only asks whether someone is signed in (`auth.uid() is not null`) is treated like `true`: any account passes it. Restrictive policies and policies for the service role alone are left out.
- **New checks:** public storage buckets (from migrations and `supabase/config.toml`, critical when the name says IDs or documents), `storage.objects` policies with no owner check, views that skip Row Level Security or read `auth.users`, SECURITY DEFINER functions anyone can call (high when they run SQL built from text), rules that trust `user_metadata`, keys recognised by their shape (Stripe, OpenAI, Anthropic, AWS, GitHub and others; reported by kind and line, never the value), a Supabase key whose role is service_role written into code, `dangerouslyAllowBrowser: true`, login secrets written into code or used as a fallback, Google `AIza` keys in browser code of a project that uses Gemini, Firebase `request.auth != null` on a catch-all path and on a whole Realtime Database, and Stripe routes that act on a request body without a signature check, whatever the file is called.
- **Fewer misses:** a `.env` committed at the top of the repository is found when a subfolder is checked; symlinked folders are followed once; Firebase rules with no semicolon or with `true ||` are read; `verify_jwt` is read from TOML with comments and quoted names; table protection switched on by a fixed statement inside `execute` counts.
- **Fewer false alarms:** other checkouts inside the project (git worktrees, submodules) are skipped; files that run on a server (TanStack server functions, anything reading `process.env`, `.server`/`.nitro` files) aren't treated as browser code; a private-key header in a regex isn't a key.
- **It says what it couldn't read:** results include `truncated` (more than 20,000 files), `unread` (a rules or config file too big to read) and `gitUnavailable`. Firebase finding ids now come from the rule, not its line number, so an ignore entry survives edits above it.

## 0.4.4 (20 November 2026)

- `greenlit scan` no longer raises an alarm for `verify_jwt = false` on a webhook whose code verifies the sender's signature (Stripe, Svix, GitHub and others): it's reported as low, to confirm the check runs first.
- `greenlit scan` reads Firebase rules: `firestore.rules`, `storage.rules` and `database.rules.json`. A rule of `if true`, or Firebase's test-mode date rule, is reported with a fix prompt (critical for database data and anything writable, high for a public read of files, which may be intended). Open Firebase rules are a common cause of leaks from mobile and AI apps.

## 0.6.7 (website only)

- "Tell me when it opens" takes an optional email, kept with the app's address only to write once on the day weekly re-checks open.
- The site counts, with no address and nothing about the visitor, how often the same browser checks an app again (the same day, after a fix, or a later day) and how many apps get each grade. Visits from our own test browsers are left out.
- Badge and report pages limit how often one visitor can ask, so a flood of made-up addresses can't use up the store's daily reads.

## 0.4.3 (19 November 2026)

- A passing grade now ends with what to check next: `--mine` (when the app has a database), `scan` and `questions`, the parts no outside check can see.
- The website's database check is paused. The owner's tag proved control of the web page, but the database to check was read from that same page, so it could be pointed at another app's database. `--mine` on your own computer is unchanged. It returns once the owner can prove control of the database itself.
- Crafted pages can no longer make a check slow: Supabase keys are found with a linear scan, the tag patterns stop at the next `<`, and the owner tag is read in one pass.
- The web check follows redirects one hop at a time and checks each address (and every script and source map) against the same rules as the address typed in. A trailing dot (`localhost.`) no longer slips past those rules.
- The website's APIs answer only this site's own JSON calls, so another site's page can't make its visitors fire checks.
- Cookie names from a scanned site are kept short and plain before they reach a report title.

## 0.4.2 (10 November 2026)

- A welcome screen: `npx greenlitlab` on its own, in a wide terminal, now shows a pixel-art signal on green and the four commands that matter. `--help` still prints the full reference, and pipes, CI, `NO_COLOR` and narrow windows get it too.

## 0.4.1 (10 November 2026)

`scan`, after running it on real projects:

- Row Level Security switched on in a loop (`foreach t in array[…] loop execute format('alter table … enable row level security', t)`) is now seen. Where it is switched on by a statement Greenlit can't follow, an unmatched table is a question ("couldn't see"), not an alarm.
- Test files, test folders and agents' working copies (`.claude`, `worktrees`) are no longer read: their made-up secrets and tables aren't the app's.
- Tables that everyone may read are gathered into one finding with the list, instead of one finding per table.
- A policy that lets anyone add rows is a question (right for a form, a waitlist or a log), not a high finding. Changing and deleting still are.
- "No lockfile" is only reported for a project that has dependencies.
- Migrations are read in order, and a rule or table that a later migration removes (`drop policy`, `alter policy`, `drop table`) is no longer reported.

## 0.4.0 (10 November 2026)

Greenlit now checks launch readiness, not only leaks. Only things it confirmed move the grade; what it couldn't see is said, and what only you know is asked.

- Launch basics, read from what is already downloaded: a page that loads from a developer-only address, plain-http content on an https page, Stripe still in test mode, a default page title, an accidental "noindex", AI calls made straight from the browser, a test email sender, sign-in cookies without Secure and HttpOnly, and no privacy policy in sight. Two single requests check that plain http redirects to https and that the app doesn't hand a signed-in visitor's data to any website.
- Two more secret shapes: database addresses with a password, and Stripe webhook signing secrets (32 kinds in all).
- Your own domain: no DMARC record, or a broken SPF record, found through public DNS. Skipped on a builder's address, where it says so.
- `--mine`: for tables strangers can read, asks whether personal columns (email, phone, password and the like) exist, never for their values, and names them. Backend functions the app calls are listed with a prompt to check each; Greenlit never calls them.
- `greenlit advisor results.json`: Supabase's own Security Advisor in plain words with a fix prompt for each result. This is how to find rules that are too loose, and tables strangers can change, without Greenlit ever writing to a database.
- `greenlit scan [folder]`: reads your project's files for always-true policies, tables created without Row Level Security, functions with the sign-in check off, unverified Stripe webhooks, secrets behind a public prefix, a tracked .env file and a writable database connection in an agent's config. Reads names in .env files, never values.
- `greenlit questions`: seven things only you know (backups, a separate test database, spending limits, payment checks, outage alerts, email sender, database plan). Never graded. Also on the web result.
- Web: an owner can publish a dated report page and a badge for their own app, after adding a tag that proves it is theirs. Both show the date and expire after 30 days.
- The MCP server has three new tools: `greenlit_scan`, `greenlit_advisor`, `greenlit_questions`.
- After an independent review of this release, before it reached npm: example values in library text (placeholder passwords, `whsec_xxxx…`) are never reported as leaks; a table is "about people" only by whole words in its name, so `leaderboard` and `border_styles` are not; only secret columns make a readable table critical on their own; the public key now names the real Supabase project when the code mentions several; a refused key and a table that times out are said, not counted as closed; the owner's domain is found on country domains such as `.ne.jp` and `.me.uk`; shared hosts such as `herokuapp.com` are nobody's to fix; plain links and canonical tags load nothing; CSRF cookies are left alone; an app served only over http is said to be; checks that got no answer are listed; `--fail-on` exits 3 when the code couldn't be read; `scan` reads Supabase's `"public"."table"` form, skips comments, private schemas and service-role policies, and only names ending in a secret word are secrets; `advisor` refuses an error message instead of calling it clean.
- Reports: nothing is stored until a tagged page has been seen; the tag must be in the page's `<head>`; a report is removed when the tag is gone and kept 90 days at most; the page says anyone can refresh it.
- The CLI asks for the plain-http address the way a browser does, because some sites answer Node's own fetch differently.

## 0.3.0 (10 November 2026)

- Fixed: `--mine` was reporting nothing open when it had tested nothing. Supabase stopped listing a project's tables for the public key in 2026, and Greenlit relied on that list. It now takes table names from the app's own code, reports how many tables it tested, and says plainly when it could test none.
- Storage buckets named in the app's code are checked too, not only the nine common names. Database functions the app calls are listed in the JSON result and never called.
- An app that shows signs of Supabase without both its address and public key is reported as "database not checked" instead of nothing.
- Grades: one critical problem is now an F whatever else is right. Medium and low findings together take 20 points at most, so missing headers alone can never fail an app.
- Fairness: on a lovable.app address, missing frame protection is shown but costs no points, because the host sets those headers.

## 0.2.1 (9 November 2026)

- Reads all of an app's code: lazy-loaded pages (Vite and Next.js chunk lists), every import form, chains of any depth, scripts with `?v=` addresses, and scripts on the app's own CDN. It used to stop after two rounds, so most code in larger apps went unread.
- Says what it didn't read. If a check runs out of room it reports how many scripts were left. If none of the app's code could be read, it gives no grade instead of an A.
- Grades match the danger: one critical problem means D at best, one high problem means C at best (a leaked master key used to earn a C, and a public `.git` folder a B).
- An A or B no longer sounds like an all-clear when the database wasn't checked, and there's now a prompt that has your builder check the database, for people without a terminal.
- A builder's "website not found" page, served with status 200, is now reported as not found instead of graded A.
- Clear errors in the CLI too, including for an address that doesn't exist.
- Web: the script and stylesheet addresses carry the version, because the 4-hour browser cache otherwise left returning visitors on old code after a deploy.
- Web: progress and errors now appear under the box instead of off screen. Results refresh after 2 minutes instead of 10, and the limit is 30 checks an hour.

## 0.2.0 (8 November 2026)

- 18 more kinds of leaked keys: Supabase secret keys (sb_secret_) and access tokens, OpenRouter, xAI, Perplexity, Hugging Face, Replicate, Pinecone, GitLab, npm, Shopify, Brevo, Mailchimp, Mailgun, Telegram bots, secret Mapbox tokens, private keys and Google service-account JSON. `sk_live_` keys are named for Stripe, Clerk and similar.
- Clickjacking: flags a site any other site can put in a frame.
- With `--mine`: Supabase sign-up open to anyone without email confirmation (which turns "signed-in only" rules into "anyone"), storage buckets that list files to anyone, and public `.env` files or `.git` folders. Hosts that answer every path with the home page don't count.
- "Copy all fixes": every fix prompt in one, worst first, on the web, with `--prompt all`, and as `allFixes` in the MCP tool.

## 0.1.1 (8 November 2026)

- Hosts that answer every missing file with the home page (Lovable, Netlify, Vercel) are no longer reported as publishing source maps.
- Using a database is a note, not a problem: it costs no points.
- A broken script address in a page, or a huge file, no longer stops or slows the check. Scripts load six at a time.
- The web check keeps results and visitor limits in Cloudflare's cache, so a busy day can't use up the free plan's storage writes. Errors are in plain words.
- Clear error for anything that isn't a web address.

## 0.1.0 (8 November 2026)

First release. Greenlit grew out of `crumple site` and is now its own product.

- Grades a deployed app A to F: secret keys in its JavaScript, a Supabase service_role key, source maps, security headers.
- With `--mine`: Supabase tables and Firebase data anyone can read, counted without reading data.
- Recognises Lovable, Bolt, Replit, Emergent, Base44 and v0, and writes each fix prompt for that builder.
- Shows what got fixed since the last check.
- Web check at greenlit.priberry.com, and an MCP server with one tool, `greenlit_check`.
