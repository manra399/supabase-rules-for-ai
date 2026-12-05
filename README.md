# Supabase rules for AI coding tools

Rules files that make Cursor, Claude Code, Codex, Windsurf, Copilot and Lovable write safe Supabase row level security by default, plus a **stranger test** that reads your migrations and tells you what a logged-out stranger, a second user and the owner can do with each table.

- **The problem:** we rebuilt 318 public Lovable and Supabase apps from their own migrations in a lab. About **1 in 4** let the wrong people read personal data: 97 apps (31%) on our 24 Nov 2026 re-check, about 25–27% after false alarms ([PatchLabs study, Nov 2026](https://patchlabs.dev/research/1-in-4)).
- **The cause** is a handful of patterns: RLS never switched on, `using (true)`, "any signed-in user may read", views that skip RLS, buckets anyone can write to. AI tools write them whenever nobody asks for anything else.
- **This repo** asks for something else. Paste one file into your AI tool and it writes owner-scoped policies from the first table. Run one script and see who can read what.

## Install in 10 seconds

Run these from your project's root.

| Tool | Command |
|---|---|
| **Cursor** | `mkdir -p .cursor/rules && curl -fsSL https://raw.githubusercontent.com/manra399/supabase-rules-for-ai/main/.cursor/rules/supabase-rls.mdc -o .cursor/rules/supabase-rls.mdc` |
| **Claude Code** | `curl -fsSL https://raw.githubusercontent.com/manra399/supabase-rules-for-ai/main/snippets/CLAUDE.md >> CLAUDE.md` |
| **Codex** and other tools that read `AGENTS.md` | `curl -fsSL https://raw.githubusercontent.com/manra399/supabase-rules-for-ai/main/snippets/AGENTS.md >> AGENTS.md` |
| **Windsurf** | `mkdir -p .windsurf/rules && curl -fsSL https://raw.githubusercontent.com/manra399/supabase-rules-for-ai/main/.windsurf/rules/supabase-rls.md -o .windsurf/rules/supabase-rls.md` |
| **GitHub Copilot** | `mkdir -p .github/instructions && curl -fsSL https://raw.githubusercontent.com/manra399/supabase-rules-for-ai/main/.github/instructions/supabase-rls.instructions.md -o .github/instructions/supabase-rls.instructions.md` |
| **Lovable** | Open [`snippets/lovable-knowledge.md`](snippets/lovable-knowledge.md), copy it all, and paste it into your project's **Knowledge** in the project settings. |

Every file holds the same rules, built from [`src/rules.md`](src/rules.md) by `build.py`. Read them before you paste them: they are about 7,000 characters.

### The stranger-test skill for Claude Code

```text
/plugin marketplace add manra399/supabase-rules-for-ai
/plugin install stranger-test@supabase-rules-for-ai
```

Or copy it by hand: `git clone --depth 1 https://github.com/manra399/supabase-rules-for-ai /tmp/srfa && cp -r /tmp/srfa/skills/stranger-test ~/.claude/skills/`

Then ask Claude to "stranger-test this app". It runs the script, shows the three-person table, explains each finding and drafts a fix migration that you approve before it is kept.

### Or just run the script

One file, Python 3.8 or later, standard library only. No install, no account, nothing sent anywhere:

```sh
curl -fsSL https://raw.githubusercontent.com/manra399/supabase-rules-for-ai/main/skills/stranger-test/scripts/stranger_test.py | python3 - .
```

On our deliberately leaky [demo app](https://github.com/manra399/patchlabs-demo-app) (shortened):

```text
TABLE     RLS  PERSONAL DATA  STRANGER (LOGGED OUT)  SECOND USER     OWNER
profiles  on   email, phone   reads all              reads all       reads own
bookings  on   -              reads nothing          reads own rows  reads own

CRITICAL PL-001    Anyone with the public key can read personal data · profiles
         supabase/migrations/20260101000000_init.sql:12
         Personal columns: email, phone
         fix (draft, review before applying):
           drop policy if exists "Profiles are viewable by everyone" on public.profiles;
           drop policy if exists "profiles: owner can select" on public.profiles;
           create policy "profiles: owner can select" on public.profiles for select to authenticated using ((select auth.uid()) = user_id);
         https://patchlabs.dev/findings/pl-001

MEDIUM   PL-004    UPDATE policy without WITH CHECK · profiles
         ...
```

Options: `--fix-sql FILE` writes every draft fix to one SQL file for you to review, `--json` for tools and CI, `--fail-on critical|high|medium|low|info|never` (default `high`), `--no-code` to skip the key check. It never connects to a database and never runs your migrations or your code.

## Before and after

What an AI tool writes when nobody asks (shortened from [`tests/fixtures/before`](tests/fixtures/before/supabase/migrations/20261110090000_app.sql)):

```sql
create table public.profiles (id uuid primary key references auth.users (id), full_name text, email text, phone text);
alter table public.profiles enable row level security;
create policy "Public profiles" on public.profiles for select using (true);           -- anyone reads every email
create policy "Users update own profile" on public.profiles for update using (auth.uid() = id);  -- no WITH CHECK

create table public.notes (id bigint generated always as identity primary key, user_id uuid, body text);  -- RLS never on

create policy "Admins read reports" on public.reports for select to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');                      -- users can edit user_metadata

create view public.profile_directory as select id, full_name, email from public.profiles;  -- skips RLS
grant all on all tables in schema public to anon, authenticated;                    -- the "fix" for error 42501
```

What it writes with these rules (shortened from [`tests/fixtures/after`](tests/fixtures/after/supabase/migrations/20261110090000_app.sql)):

```sql
create table public.profiles (id uuid primary key references auth.users (id) on delete cascade,
  full_name text, email text, phone text);
alter table public.profiles enable row level security;
grant select, insert, update on public.profiles to authenticated;
create policy "profiles: owner reads" on public.profiles
  for select to authenticated using ((select auth.uid()) = id);
create policy "profiles: owner updates" on public.profiles
  for update to authenticated using ((select auth.uid()) = id) with check ((select auth.uid()) = id);

create policy "reports: admins read" on public.reports
  for select to authenticated using (public.has_role((select auth.uid()), 'admin'));  -- roles table users can't write

create view public.my_notes with (security_invoker = true) as select id, body from public.notes;
```

## Tested, not just written

[`tests/lab/run.sh`](tests/lab/run.sh) loads each fixture into a real Postgres in Docker and tries the same ten things as three people: a logged-out stranger, Bob (signed in, with `user_metadata.role = admin` set on himself) and Alice (the owner). Same results on Postgres 17.11 and 18.6. Full output: [`tests/lab/lab-output.txt`](tests/lab/lab-output.txt).

| Try to ... | Before: stranger | Before: second user | After: stranger | After: second user | After: owner |
|---|---|---|---|---|---|
| read Alice's email | **1 row** | **1 row** | denied | 0 rows | 1 row |
| change Alice's note | **1 row** | **1 row** | denied | 0 rows | 1 row |
| delete Alice's message | 0 rows | **1 row** | denied | 0 rows | 1 row |
| read admin-only reports | 0 rows | **1 row** | denied | 0 rows | 0 rows |
| read Alice's data through a view | **1 row** | **1 row** | denied | 0 rows | 1 row |
| upload into Alice's storage folder | **1 row** | **1 row** | blocked | blocked | 1 row |

The lab also applies the script's own `--fix-sql` draft to the "before" app, unedited: every row above closes for the stranger and the second user, and the owner keeps access to their own data. The rules' own SQL examples are run through the checker in the unit tests, and must come out clean.

```sh
python3 -m unittest discover -s tests -v   # 13 tests, no dependencies
tests/lab/run.sh                           # needs Docker
```

## What the rules cover

Each rule maps to a finding in the [PatchLabs finding index](https://patchlabs.dev/findings), where you'll find the exploit, a read-only check and the fix.

| Rule | Finding | Checked by the script |
|---|---|---|
| RLS on for every table in an exposed schema | [PL-008](https://patchlabs.dev/findings/pl-008) | yes |
| No `using (true)` on personal data or on writes | [PL-001](https://patchlabs.dev/findings/pl-001), [PL-005](https://patchlabs.dev/findings/pl-005) | yes |
| "Signed in" is not "allowed" | [PL-002](https://patchlabs.dev/findings/pl-002) | yes |
| UPDATE policies have `with check` | [PL-004](https://patchlabs.dev/findings/pl-004) | yes |
| RLS with no policies only on purpose | [PL-003](https://patchlabs.dev/findings/pl-003) | yes |
| No access from `user_metadata`; users can't make themselves admin | [PL-019](https://patchlabs.dev/findings/pl-019), [PL-013](https://patchlabs.dev/findings/pl-013) | PL-019 |
| Team membership can't be self-granted | [PL-038](https://patchlabs.dev/findings/pl-038) | yes |
| Per-table grants after Supabase's 30 Oct 2026 change; never grant on all tables | [guide](https://patchlabs.dev/learn/supabase-permission-denied-new-table) | yes (`GRANT-ALL`, `GRANT-NEW`) |
| Views use `security_invoker` | [PL-014](https://patchlabs.dev/findings/pl-014) | yes |
| `security definer` functions: fixed `search_path`, no anon execute | [PL-006](https://patchlabs.dev/findings/pl-006) | yes |
| Vector search filters by the caller | [PL-041](https://patchlabs.dev/findings/pl-041) | yes |
| Private buckets; storage policies scoped to the user's folder | [PL-007](https://patchlabs.dev/findings/pl-007), [PL-015](https://patchlabs.dev/findings/pl-015) | yes |
| No `service_role` or `sb_secret_` key in client code | [PL-010](https://patchlabs.dev/findings/pl-010) | yes |
| Edge Functions check the caller | [PL-017](https://patchlabs.dev/findings/pl-017), [PL-022](https://patchlabs.dev/findings/pl-022) | no, see the [CLI](https://github.com/manra399/patchlabs-cli) |
| Realtime only on tables with owner-scoped select policies | [PL-016](https://patchlabs.dev/findings/pl-016) | no |

## Limits

The script reads SQL as text. It can't tell data you publish on purpose (a product catalogue) from a leak, it can't see changes made in the Supabase dashboard, and a finding is not proof that your live database leaks. Its SQL reader is the one in [patchlabs-cli](https://github.com/manra399/patchlabs-cli), which covers more (risky code, dependencies, headers, SARIF for GitHub code scanning). Only run it on projects you own or work on.

## Free checks on patchlabs.dev

- [Free RLS check](https://patchlabs.dev/tools/rls-check): paste a public repo, no sign-up.
- [All free tools](https://patchlabs.dev/tools): key check, headers check, Edge Function check and more.
- [Full lab check](https://patchlabs.dev): rebuilds your database from its migrations, reads it as a real stranger, second user and owner, and hands you a tested fix. First app free.
- [supabase-rls-labs](https://github.com/manra399/supabase-rls-labs): Docker labs that reproduce common Supabase errors and the AI quick fixes that leak data.

Found a rule that's wrong, or a pattern we should add? Open an issue. Pull requests change [`src/rules.md`](src/rules.md), then run `python3 build.py`.

Made by [PatchLabs](https://patchlabs.dev) · [LinkedIn](https://www.linkedin.com/company/patchlabsdev) · MIT licence
