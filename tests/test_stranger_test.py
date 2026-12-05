"""Tests for skills/stranger-test/scripts/stranger_test.py. Run: python3 -m unittest discover -s tests -v"""
import base64
import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "skills", "stranger-test", "scripts", "stranger_test.py")
FIX = os.path.join(ROOT, "tests", "fixtures")
spec = importlib.util.spec_from_file_location("stranger_test", SCRIPT)
st = importlib.util.module_from_spec(spec)
spec.loader.exec_module(st)


def run(path, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = st.main([path, *args])
    return code, out.getvalue()


def scan(path):
    code, out = run(path, "--json")
    return code, json.loads(out)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def write(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def ids(res):
    return sorted({f["id"] for f in res["findings"]})


def fake_jwt(role):
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b({'alg': 'HS256', 'typ': 'JWT'})}.{b({'iss': 'supabase', 'role': role, 'ref': 'testtesttest'})}.c2lnbmF0dXJlLW5vdC1yZWFs"


class Fixtures(unittest.TestCase):
    def test_demo_app(self):
        code, res = scan(os.path.join(FIX, "demo-app"))
        self.assertEqual(code, 1)
        self.assertEqual([(f["id"], f["table"], f["line"]) for f in res["findings"]],
                         [("PL-001", "profiles", 13), ("PL-004", "profiles", 14)])
        who = {t["name"]: t["who_can"] for t in res["tables"]}
        self.assertEqual(who["profiles"]["stranger"], "reads all")
        self.assertEqual(who["bookings"], {"stranger": "reads nothing", "second_user": "reads own rows", "owner": "reads own"})

    def test_before_finds_every_pattern(self):
        code, res = scan(os.path.join(FIX, "before"))
        self.assertEqual(code, 1)
        self.assertEqual(ids(res), ["GRANT-ALL", "PL-001", "PL-002", "PL-004", "PL-005", "PL-006", "PL-007", "PL-008",
                                    "PL-010", "PL-014", "PL-015", "PL-019"])
        who = {t["name"]: t["who_can"] for t in res["tables"]}
        self.assertEqual(who["notes"]["stranger"], "reads all, can change all")
        self.assertEqual(who["messages"]["second_user"], "reads all, can change all")
        self.assertEqual(who["reports"]["second_user"], "reads all")  # user_metadata: anyone can make themselves admin

    def test_after_is_clean(self):
        code, res = scan(os.path.join(FIX, "after"))
        self.assertEqual(code, 0)
        self.assertEqual(res["findings"], [])
        for t in res["tables"]:
            self.assertEqual(t["who_can"]["stranger"], "reads nothing", t["name"])
            self.assertNotIn("all", t["who_can"]["second_user"], t["name"])

    def test_fix_sql_file(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "fix.sql")
            run(os.path.join(FIX, "before"), "--fix-sql", out)
            sql = read(out)
        self.assertTrue(sql.startswith("-- Draft fix written by stranger-test"))
        self.assertIn("alter table public.notes enable row level security;", sql)
        self.assertIn('drop policy if exists "Public profiles" on public.profiles;', sql)
        self.assertIn("alter view public.profile_directory set (security_invoker = true);", sql)
        self.assertIn("grant select, insert, update, delete on public.notes to authenticated;", sql)
        self.assertIn("app_metadata", sql)
        self.assertNotIn("user_metadata", sql.split("PL-019")[1].split("\n")[1])  # the alter policy line

    def test_rules_examples_pass(self):
        """The SQL examples inside the rules file must not trip the checker."""
        body = read(os.path.join(ROOT, "src", "rules.md"))
        blocks = "\n".join(re.findall(r"```sql\n(.*?)```", body, re.S))
        sql = ("create table public.notes (id bigint generated always as identity primary key,\n"
               "  user_id uuid not null default auth.uid() references auth.users (id) on delete cascade, body text);\n"
               "alter table public.notes enable row level security;\n"
               "insert into storage.buckets (id, name, public) values ('documents', 'documents', false);\n" + blocks)
        with tempfile.TemporaryDirectory() as d:
            write(d, "supabase/migrations/20261201000000_rules.sql", sql)
            code, res = scan(d)
        self.assertEqual(res["findings"], [], res["findings"])


class Checks(unittest.TestCase):
    def check(self, files):
        with tempfile.TemporaryDirectory() as d:
            for rel, text in files.items():
                write(d, rel, text)
            return scan(d)[1]

    def test_grant_new_only_after_cutoff(self):
        table = ("create table public.t (id bigint primary key, user_id uuid);\nalter table public.t enable row level security;\n"
                 "create policy p on public.t for select to authenticated using ((select auth.uid()) = user_id);\n")
        self.assertEqual(ids(self.check({"supabase/migrations/20261101000000_a.sql": table})), ["GRANT-NEW"])
        self.assertEqual(ids(self.check({"supabase/migrations/20260901000000_a.sql": table})), [])
        granted = table + "grant select on public.t to authenticated;\n"
        self.assertEqual(ids(self.check({"supabase/migrations/20261101000000_a.sql": granted})), [])

    def test_default_privileges_grant(self):
        res = self.check({"supabase/migrations/1.sql": "alter default privileges in schema public grant all on tables to anon;"})
        self.assertEqual(ids(res), ["GRANT-ALL"])

    def test_storage_bucket_only_policy(self):
        res = self.check({"supabase/migrations/1.sql":
                          "create policy up on storage.objects for insert with check (bucket_id = 'docs');\n"
                          "create policy own on storage.objects for select to authenticated using "
                          "(bucket_id = 'docs' and (storage.foldername(name))[1] = (select auth.uid())::text);"})
        self.assertEqual([(f["id"], f["severity"], f["subject"]) for f in res["findings"]], [("PL-015", "high", "up")])

    def test_service_role_jwt_in_client(self):
        sql = {"supabase/migrations/1.sql": "create table public.a (id int); alter table public.a enable row level security;"}
        res = self.check({**sql, "src/lib/admin.ts": f'const key = "{fake_jwt("service_role")}";'})
        self.assertEqual([(f["id"], f["severity"]) for f in res["findings"] if f["id"] == "PL-010"], [("PL-010", "critical")])
        self.assertNotIn(fake_jwt("service_role"), json.dumps(res))  # masked in output
        res = self.check({**sql, "src/lib/client.ts": f'const key = "{fake_jwt("anon")}";'})
        self.assertNotIn("PL-010", ids(res))
        res = self.check({**sql, "supabase/functions/x/index.ts": f'const key = "{fake_jwt("service_role")}";'})
        self.assertNotIn("PL-010", ids(res))

    def test_no_owner_column_uses_placeholder(self):
        res = self.check({"supabase/migrations/1.sql": "create table public.leads (id int, email text);"})
        self.assertIn("<owner_column>", res["findings"][0]["fix_sql"])
        self.assertEqual(res["findings"][0]["severity"], "critical")

    def test_no_sql(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "src/app.ts", "console.log(1)")
            self.assertEqual(run(d)[0], 2)

    def test_cli_runs_standalone(self):
        p = subprocess.run([sys.executable, SCRIPT, os.path.join(FIX, "after")], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("No findings", p.stdout)


class Build(unittest.TestCase):
    def test_rules_files_in_sync(self):
        p = subprocess.run([sys.executable, os.path.join(ROOT, "build.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout)


if __name__ == "__main__":
    unittest.main()
