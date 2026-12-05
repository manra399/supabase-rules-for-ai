#!/usr/bin/env python3
"""stranger-test: read a Supabase project's migration files and say what a logged-out stranger, a second signed-in
user and the owner can do with each table, then suggest the SQL that fixes it.

    python3 stranger_test.py [path]            # path defaults to the current folder
    python3 stranger_test.py . --fix-sql draft.sql
    python3 stranger_test.py . --json

Static only. It reads *.sql and client code files as text. It never connects to a database, never runs your
migrations, never runs your code and sends nothing anywhere. A finding is a reading of the SQL text, not a test
against your live project: changes made in the Supabase dashboard are not in your migrations, so the live database
may differ. For a lab test that rebuilds the database and reads it as three real identities, see
https://patchlabs.dev.

Exit codes: 0 nothing at or above --fail-on, 1 findings at or above --fail-on, 2 no Supabase SQL found.

Single file, Python 3.8+, standard library only. The SQL reader is the one in patchlabs-cli
(https://github.com/manra399/patchlabs-cli, same authors). MIT licence, PatchLabs.
"""
import argparse
import base64
import json
import os
import re
import sys
from bisect import bisect_right

# ==== SQL reader (from patchlabs-cli rls.py) =======================================================================
import re
from bisect import bisect_right


TITLES = {"PL-001": "Anyone with the public key can read personal data", "PL-002": "Any signed-in user can read all rows",
          "PL-003": "Row level security is on but the table has no policies", "PL-004": "UPDATE policy without WITH CHECK",
          "PL-005": "Policy is always true", "PL-006": "SECURITY DEFINER function exposure", "PL-007": "Public storage bucket",
          "PL-008": "Row level security is not enabled",
          "PL-014": "View skips row level security", "PL-038": "Any signed-in user can add themselves to any team",
          "PL-041": "AI document search skips row level security"}
FIXES = {
    "PL-001": "Limit the policy to the row owner, for example using (auth.uid() = user_id), or drop the anon role from it.",
    "PL-002": "Scope the policy to the row owner, for example using (auth.uid() = user_id), instead of any signed-in user.",
    "PL-003": "Add the policies the app needs for this table, or drop RLS if the table should not be exposed.",
    "PL-004": "Add a WITH CHECK clause to the UPDATE policy so that a row cannot be changed into one the owner should not own.",
    "PL-005": "Replace using (true) with a condition on the row owner, for example auth.uid() = user_id.",
    "PL-006": "Set a fixed search_path (set search_path = '') and revoke EXECUTE on the function from anon and public.",
    "PL-007": "Make the bucket private and serve files through signed URLs or a policy on storage.objects.",
    "PL-008": "Run alter table ... enable row level security, then add policies for the access the app needs.",
    "PL-014": "Run alter view ... set (security_invoker = true) so the caller's policies apply; for a materialized view, revoke select "
              "from anon and authenticated and serve it through a function that filters by auth.uid().",
    "PL-038": "Don't let users insert or move their own membership rows. Drop the INSERT/UPDATE policy on the membership table and "
              "add members through a security definer function that checks an invite or that the caller is an admin of that team; "
              "or require it in the policy, for example with check (exists (select 1 from members m where m.team_id = team_id and "
              "m.user_id = auth.uid() and m.role = 'admin')).",
    "PL-041": "Filter by the caller inside the function: add where owner_id = auth.uid() (do not take the user id as a parameter), "
              "or make it security invoker so the table's owner-only policies apply; revoke execute from anon. For HNSW indexes "
              "under RLS, set hnsw.iterative_scan = relaxed_order so a user still gets their own matches.",
}
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PERSONAL = re.compile(r"email|phone|address|dob|birth|ssn|passport", re.I)
IDENT = r'(?:"[^"]+"|[A-Za-z_][\w$]*)'
NAME = rf"{IDENT}(?:\s*\.\s*{IDENT})?"
DOLLAR = re.compile(r"\$(?:[A-Za-z_][A-Za-z_0-9]*)?\$")
F = re.I | re.S
CREATE_TABLE = re.compile(rf"^create\s+(?:(?:global\s+|local\s+)?(?:temporary|temp|unlogged)\s+)?table\s+(?:if\s+not\s+exists\s+)?({NAME})\s*\(", F)
ALTER_TABLE = re.compile(rf"^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({NAME})\s+(.*)$", F)
DROP_TABLE = re.compile(r"^drop\s+table\s+(?:if\s+exists\s+)?", F)
TRAILING_DROP = re.compile(r"\s+(?:cascade|restrict)$", re.I)
NEXT_TUPLE = re.compile(r"\s*,")
MAX_STATEMENT, MAX_NAME = 50_000, 200
CREATE_POLICY = re.compile(rf'^create\s+policy\s+("[^"]+"|\S+)\s+on\s+({NAME})(.*)$', F)
DROP_POLICY = re.compile(rf'^drop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\S+)\s+on\s+({NAME})', F)
CREATE_FUNCTION = re.compile(rf"^create\s+(?:or\s+replace\s+)?function\s+({NAME})\s*\(", F)
GRANT_FUNCTION = re.compile(rf"^grant\s+(?:execute|all)(?:\s+privileges)?\s+on\s+(?:function\s+({NAME})|all\s+functions\s+in\s+schema\s+(\w+))"
                            r".*?\bto\s+(.*)$", F)
BUCKET_INSERT = re.compile(r"^insert\s+into\s+storage\s*\.\s*buckets\s*\(([^)]*)\)\s*values\s*(.*)$", F)
BUCKET_UPDATE = re.compile(r"^update\s+storage\s*\.\s*buckets\s+set\s+(.*?)\bpublic\s*=\s*true\b(.*)$", F)
USER_SCOPED = re.compile(r"auth\s*\.\s*(?:uid|jwt|email)\s*\(\s*\)|current_user|session_user|current_setting|is_member|has_role", re.I)
SIGNED_IN_ONLY = re.compile(r"auth\s*\.\s*role\s*\(\s*\)\s*=\s*'authenticated'|auth\s*\.\s*uid\s*\(\s*\)\s+is\s+not\s+null", re.I)

CREATE_VIEW = re.compile(rf"^create\s+(?:or\s+replace\s+)?(?:(?:temporary|temp)\s+)?(?:recursive\s+)?(materialized\s+)?view\s+"
                         rf"(?:if\s+not\s+exists\s+)?({NAME})(.*)$", F)
ALTER_VIEW = re.compile(rf"^alter\s+(materialized\s+)?view\s+(?:if\s+exists\s+)?({NAME})\s+(.*)$", F)
DROP_VIEW = re.compile(r"^drop\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?", F)
GRANT_TABLE = re.compile(rf"^(grant|revoke)\s+(?:grant\s+option\s+for\s+)?((?:all|select|insert|update|delete|truncate|references|trigger)"
                         rf"(?:\s+privileges)?(?:\s*,\s*\w+)*)\s+on\s+(?:table\s+)?((?:{NAME})(?:\s*,\s*{NAME})*)\s+(?:to|from)\s+(.*)$", F)
INVOKER_ON = re.compile(r"\bsecurity_invoker\b\s*(?:=\s*'?(?:true|on|1|yes)'?\s*)?(?=,|\)|$)", re.I)
INVOKER_OFF = re.compile(r"\bsecurity_invoker\b\s*=\s*'?(?:false|off|0|no)'?", re.I)
FROM_REL = re.compile(rf"\b(?:from|join)\s+(?:only\s+)?({NAME})", re.I)
API_ROLES = {"anon", "authenticated"}
TENANT_COL = re.compile(r"^(?:org|orgs|organization|organisation|team|tenant|workspace|company|account|project|group|club|household|"
                        r"school|space|business|store|shop|clinic|practice|agency)_?id$", re.I)
MEMBER_USER_COL = re.compile(r"^(?:user|profile|member|owner|uid|auth_user)_?id$|^uid$", re.I)
CALL = re.compile(r"\b([A-Za-z_][\w$]*(?:\s*\.\s*[A-Za-z_][\w$]*)?)\s*\(")
HARMLESS_CALLS = {"coalesce", "lower", "upper", "trim", "now", "auth.uid", "auth.jwt", "auth.role", "auth.email", "nullif", "cast",
                  "in", "and", "or", "not", "check", "using"}
JOIN_GUARD = re.compile(r"\bselect\b|\bexists\b|invit|\brole\b|admin|owner", re.I)


# ---- SQL scanning ------------------------------------------------------------------------------------------------

VECTOR_TYPE = re.compile(r"^\s*(?:\"[^\"]+\"|[A-Za-z_][\w$]*)\s+(?:\w+\s*\.\s*)?(?:vector|halfvec|sparsevec)\b", re.I)
REVOKE_FUNCTION = re.compile(rf"^revoke\s+(?:grant\s+option\s+for\s+)?(?:execute|all)(?:\s+privileges)?\s+on\s+function\s+({NAME})"
                             r".*?\bfrom\s+(.*)$", F)
VECTOR_OP = re.compile(r"<=>|<#>|<->|<\+>|<~>|<%>")  # pgvector distance operators: the function runs a similarity search
OWNER_COL = re.compile(r"^(?:created_by|owner|author|author_id|creator_id|uploaded_by|tenant)$", re.I)
# Alternatives start with different characters, so matching is linear (Python 3.9 has no possessive quantifiers).
QUOTED = {"'": re.compile(r"'(?:[^']|'')*'"), '"': re.compile(r'"(?:[^"]|"")*"')}


def quoted_end(sql, i):
    """Index just past the quoted string or identifier opening at i ('' and "" escape the quote)."""
    m = QUOTED[sql[i]].match(sql, i)
    return m.end() if m else len(sql)


def dollar_end(sql, m):
    """Index just past the dollar-quoted body whose opening tag is match m."""
    k = sql.find(m.group(0), m.end())
    return len(sql) if k < 0 else k + len(m.group(0))


SPECIAL_COMMENTS, SPECIAL_STATEMENTS = re.compile(r"--|/\*|['\"$]"), re.compile(r"['\"$;]")


def strip_comments(sql):
    """Removes -- and /* */ comments (keeping line breaks) without touching strings or dollar-quoted bodies. Linear."""
    out, i, n = [], 0, len(sql)
    while (m := SPECIAL_COMMENTS.search(sql, i)):
        j, tok = m.start(), m.group(0)
        out.append(sql[i:j])
        if tok == "--":
            k = sql.find("\n", j)
            i = n if k < 0 else k
        elif tok == "/*":
            k = sql.find("*/", j + 2)
            k = n if k < 0 else k + 2
            out.append("\n" * sql.count("\n", j, k))
            i = k
        elif tok in "'\"":
            i = quoted_end(sql, j)
            out.append(sql[j:i])
        elif (d := DOLLAR.match(sql, j)):
            i = dollar_end(sql, d)
            out.append(sql[j:i])
        else:
            out.append("$")
            i = j + 1
    out.append(sql[i:])
    return "".join(out)


def statements(sql):
    """Yields (line, statement) for each top-level statement. Linear."""
    sql = strip_comments(sql)
    starts = [0] + [m.end() for m in re.finditer("\n", sql)]
    i = start = 0

    def emit(a, b):
        text = sql[a:b]
        s = text.strip()
        return (bisect_right(starts, a + len(text) - len(text.lstrip())), s) if s else None

    while (m := SPECIAL_STATEMENTS.search(sql, i)):
        j, tok = m.start(), m.group(0)
        if tok == ";":
            if (s := emit(start, j)):
                yield s
            i = start = j + 1
        elif tok in "'\"":
            i = quoted_end(sql, j)
        elif (d := DOLLAR.match(sql, j)):
            i = dollar_end(sql, d)
        else:
            i = j + 1
    if (s := emit(start, len(sql))):
        yield s


def outside_dollar(st):
    """The statement without its dollar-quoted bodies (function code). Linear."""
    out, i = [], 0
    while (m := DOLLAR.search(st, i)):
        out.append(st[i:m.start()])
        i = dollar_end(st, m)
    out.append(st[i:])
    return "".join(out)


def balanced(text, pos):
    """Returns the text inside the parenthesis that opens at or after pos, and the index after it."""
    i = text.find("(", pos)
    if i < 0:
        return None, pos
    depth, j = 0, i
    while j < len(text):
        if text[j] == "'":
            j = text.find("'", j + 1)
            if j < 0:
                break
        elif text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return text[i + 1:j], j + 1
        j += 1
    return text[i + 1:], len(text)


def split_top(text):
    parts, depth, cur, q = [], 0, [], False
    for ch in text:
        if ch == "'":
            q = not q
        elif not q and ch == "(":
            depth += 1
        elif not q and ch == ")":
            depth -= 1
        if ch == "," and depth == 0 and not q:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def norm(name):
    parts = [p[1:-1] if p.startswith('"') else p.lower() for p in re.findall(r'"[^"]+"|[^."\s]+', name)] or [""]
    return (parts[-2] if len(parts) > 1 else "public"), parts[-1]


def snippet(stmt):
    s = re.sub(r"\s+", " ", stmt).strip()
    return s if len(s) <= 240 else s[:237] + "..."


def is_true(expr):
    return expr is not None and re.sub(r"[\s()]", "", expr).lower() in ("true", "1=1", "'t'", "true::boolean")


# ---- analysis ----------------------------------------------------------------------------------------------------

def fn_body(st):
    """The function body: the first dollar-quoted block, or the first 'as' string literal; whole statement if neither."""
    if (m := DOLLAR.search(st)) and (e := st.find(m.group(0), m.end())) > 0:
        return st[m.end():e]
    if (m := re.search(r"\bas\s*'((?:[^']|'')*)'", st, re.I)):
        return m.group(1)
    return st


def analyze(files):
    """files: [(path, sql)] in migration order. Returns (tables, findings)."""
    tables, functions, buckets, findings, views = {}, {}, [], [], {}

    def find(fid, severity, table, path, line, stmt, detail=None, subject=None):
        findings.append({"id": fid, "title": TITLES[fid], "table": table, "file": path, "line": line, "severity": severity,
                         "snippet": snippet(stmt), **({"detail": detail} if detail else {}),
                         **({"subject": subject} if subject else {})})

    for path, sql in files:
        for line, st in statements(sql):
            if len(st) > MAX_STATEMENT:  # no real migration statement is this big; skipping keeps the scan cheap
                continue
            if (m := CREATE_TABLE.match(st)):
                schema, t = norm(m.group(1))
                if schema != "public" or (t in tables and re.search(r"\bif\s+not\s+exists\b", st[:m.end()], re.I)):
                    continue  # IF NOT EXISTS on an existing table is a no-op in Postgres
                body, _ = balanced(st, m.end() - 1)
                cols = [re.match(rf"\s*({IDENT})", p).group(1).strip('"').lower() for p in split_top(body or "")
                        if re.match(rf"\s*{IDENT}", p) and not re.match(r"\s*(constraint|primary|unique|foreign|check|exclude|like)\b", p, re.I)]
                vec = any(VECTOR_TYPE.match(p) for p in split_top(body or ""))
                tables[t] = {"name": t, "rls": False, "policies": {}, "columns": cols, "vector": vec, "file": path, "line": line, "stmt": st}
            elif (m := ALTER_TABLE.match(st)):
                schema, t = norm(m.group(1))
                if schema != "public" or t not in tables:
                    continue
                action = m.group(2)
                if re.search(r"\benable\s+row\s+level\s+security\b", action, re.I):
                    tables[t]["rls"] = True
                if re.search(r"\bdisable\s+row\s+level\s+security\b", action, re.I):
                    tables[t]["rls"] = False
                for col in re.findall(rf"\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?({IDENT})", action, re.I):
                    if col.lower() not in ("constraint", "primary", "unique", "foreign", "check", "exclude"):
                        tables[t]["columns"].append(col.strip('"').lower())
                if re.search(rf"\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?{IDENT}\s+(?:\w+\s*\.\s*)?(?:vector|halfvec|sparsevec)\b", action, re.I):
                    tables[t]["vector"] = True
            elif (m := DROP_TABLE.match(st)):
                for nm in TRAILING_DROP.sub("", st[m.end():].rstrip()).split(","):
                    if len(nm.strip()) <= MAX_NAME:
                        tables.pop(norm(nm.strip())[1], None)
            elif (m := CREATE_POLICY.match(st)):
                schema, t = norm(m.group(2))
                if schema != "public" or t not in tables:
                    continue
                rest = m.group(3)
                cmd = (re.search(r"\bfor\s+(all|select|insert|update|delete)\b", rest, re.I) or [None, "all"])[1].lower()
                roles_m = re.search(r"\bto\s+(.*?)(?=\busing\b|\bwith\s+check\b|$)", rest, re.I | re.S)
                roles = {r.strip().strip('"').lower() for r in roles_m.group(1).split(",")} if roles_m else {"public"}
                using = balanced(rest, re.search(r"\busing\b", rest, re.I).end())[0] if re.search(r"\busing\b", rest, re.I) else None
                wc = re.search(r"\bwith\s+check\b", rest, re.I)
                check = balanced(rest, wc.end())[0] if wc else None
                tables[t]["policies"][m.group(1).strip('"')] = {"cmd": cmd, "roles": roles, "using": using, "check": check,
                                                                "file": path, "line": line, "stmt": st}
            elif (m := DROP_POLICY.match(st)):
                schema, t = norm(m.group(2))
                if t in tables:
                    tables[t]["policies"].pop(m.group(1).strip('"'), None)
            elif (m := CREATE_FUNCTION.match(st)):
                schema, fn = norm(m.group(1))
                outside = outside_dollar(st)
                functions[fn] = {"definer": bool(re.search(r"\bsecurity\s+definer\b", outside, re.I)),
                                 "search_path": bool(re.search(r"\bset\s+search_path\b", outside, re.I)), "anon": False,
                                 "file": path, "line": line, "stmt": st, "schema": schema, "revoked": set(),
                                 "reads": {norm(b)[1] for b in FROM_REL.findall(st) if norm(b)[0] == "public"},
                                 "scoped": bool(USER_SCOPED.search(fn_body(st))),
                                 "param_default": bool(USER_SCOPED.search(st[:m.end()] + (balanced(st, m.end() - 1)[0] or "")))}
            elif (m := REVOKE_FUNCTION.match(st)):
                fn = norm(m.group(1))[1]
                if fn in functions:
                    functions[fn]["revoked"] |= {r.strip().strip('"').lower() for r in
                                                 re.sub(r"\b(cascade|restrict)\b", "", m.group(2), flags=re.I).split(",")}
            elif (m := GRANT_FUNCTION.match(st)):
                to = {r.strip().strip('"').lower() for r in re.sub(r"\bwith\s+grant\s+option\b", "", m.group(3), flags=re.I).split(",")}
                if not to & {"anon", "public"}:
                    continue
                if m.group(1):
                    fn = norm(m.group(1))[1]
                    if fn in functions:
                        functions[fn]["anon"] = True
                else:
                    for f in functions.values():
                        if f["schema"] == m.group(2).lower():
                            f["anon"] = True
            elif (m := CREATE_VIEW.match(st)):
                schema, v = norm(m.group(2))
                if schema != "public":
                    continue
                rest = m.group(3)
                asm = re.search(r"\bas\b", rest, re.I)
                head, body = (rest[:asm.start()], rest[asm.end():]) if asm else (rest, "")
                opts = re.search(r"\bwith\s*\(([^)]*)\)", head, re.I)
                views[v] = {"mat": bool(m.group(1)), "invoker": bool(opts and INVOKER_ON.search(opts.group(1))),
                            "roles": set(API_ROLES), "bases": {norm(b)[1] for b in FROM_REL.findall(body) if norm(b)[0] == "public"},
                            "file": path, "line": line, "stmt": st}
            elif (m := ALTER_VIEW.match(st)):
                v = norm(m.group(2))[1]
                if v not in views:
                    continue
                action = m.group(3)
                if (rn := re.match(rf"rename\s+to\s+({IDENT})\s*$", action, re.I)):
                    views[norm(rn.group(1))[1]] = views.pop(v)
                elif re.match(r"set\s*\(", action, re.I):
                    if INVOKER_ON.search(action):
                        views[v]["invoker"] = True
                    elif INVOKER_OFF.search(action):
                        views[v]["invoker"] = False
                elif re.match(r"reset\s*\(", action, re.I) and re.search(r"\bsecurity_invoker\b", action, re.I):
                    views[v]["invoker"] = False
            elif (m := DROP_VIEW.match(st)):
                for nm in TRAILING_DROP.sub("", st[m.end():].rstrip()).split(","):
                    if len(nm.strip()) <= MAX_NAME:
                        views.pop(norm(nm.strip())[1], None)
            elif (m := GRANT_TABLE.match(st)):
                if not re.search(r"\b(all|select)\b", m.group(2), re.I):
                    continue
                roles = {r.strip().strip('"').lower() for r in re.sub(r"\b(with\s+grant\s+option|cascade|restrict)\b", "", m.group(4),
                                                                       flags=re.I).split(",")} & API_ROLES
                for nm in re.findall(NAME, m.group(3)):
                    v = norm(nm)[1]
                    if v in views:
                        views[v]["roles"] = (views[v]["roles"] | roles) if m.group(1).lower() == "grant" else (views[v]["roles"] - roles)
            elif (m := BUCKET_INSERT.match(st)):
                cols = [x.strip().strip('"').lower() for x in m.group(1).split(",")]
                if "public" in cols:
                    rest, pos = m.group(2), 0
                    while True:
                        tup, pos = balanced(rest, pos)
                        if tup is None:
                            break
                        vals = split_top(tup)
                        idx = cols.index("public")
                        if idx < len(vals) and vals[idx].strip().lower() in ("true", "'true'", "'t'"):
                            name = vals[cols.index("id")].strip("' ") if "id" in cols and cols.index("id") < len(vals) else None
                            buckets.append((name, path, line, st))
                        if not NEXT_TUPLE.match(rest, pos):
                            break
            elif (m := BUCKET_UPDATE.match(st)):
                bid = re.search(r"\bid\s*=\s*'([^']*)'", m.group(2), re.I)
                buckets.append((bid.group(1) if bid else None, path, line, st))

    out_tables = []
    for t in tables.values():
        personal = [c for c in t["columns"] if PERSONAL.search(c)]
        out_tables.append({"name": t["name"], "rls_enabled": t["rls"], "policies": len(t["policies"]), "personal_columns": personal,
                           "policy_names": sorted(t["policies"]), "columns": t["columns"],
                           "pol": {n: {k: p[k] for k in ("cmd", "roles", "using", "check")} for n, p in t["policies"].items()},
                           "file": t["file"], "line": t["line"]})
        if not t["rls"]:
            find("PL-008", "critical" if personal or t["vector"] else "high", t["name"], t["file"], t["line"], t["stmt"],
                 "Anyone with the public key can read and change every row through the Supabase API." +
                 (" It stores embeddings for AI search: every user's text is readable, and anyone can add a chunk that your"
                  " AI then reads as context." if t["vector"] else ""))
            continue
        if not t["policies"]:
            find("PL-003", "low", t["name"], t["file"], t["line"], t["stmt"], "Nobody can read or write it through the API; the app may be broken.")
        for pname, p in t["policies"].items():
            anon = bool(p["roles"] & {"anon", "public"})
            reads = p["cmd"] in ("select", "all")
            flagged = False
            if reads and p["using"] is not None:
                signed_in = bool(SIGNED_IN_ONLY.search(p["using"]))
                wide = signed_in or not USER_SCOPED.search(p["using"])
                if wide and anon and not signed_in and personal:
                    find("PL-001", "critical", t["name"], p["file"], p["line"], p["stmt"], "Personal columns: " + ", ".join(personal), subject=pname)
                    flagged = True
                elif wide and (signed_in or "authenticated" in p["roles"]):
                    find("PL-002", "high" if personal else "medium", t["name"], p["file"], p["line"], p["stmt"], subject=pname)
                    flagged = True
            if not flagged and (is_true(p["using"]) or is_true(p["check"])):
                writes = p["cmd"] != "select"
                find("PL-005", "high" if writes and anon else "medium" if writes else "low", t["name"], p["file"], p["line"], p["stmt"],
                     "Anyone it applies to can " + ("change rows." if writes else "read every row."), subject=pname)
            if p["cmd"] == "update" and p["check"] is None:
                find("PL-004", "medium", t["name"], p["file"], p["line"], p["stmt"],
                     "Without WITH CHECK the USING rule decides what a row may be changed into.", subject=pname)
    for name, f in functions.items():
        if f["definer"] and (not f["search_path"] or f["anon"]):
            why = [w for w, on in (("no fixed search_path", not f["search_path"]), ("callable by anon", f["anon"])) if on]
            find("PL-006", "high" if f["anon"] else "medium", None, f["file"], f["line"], f["stmt"], f"Function {name}: " + " and ".join(why), subject=name)
    def per_user(t):  # rows belong to someone: an owner/tenant column, or a policy that scopes rows to the caller
        return (any(MEMBER_USER_COL.match(c) or TENANT_COL.match(c) or OWNER_COL.match(c) for c in t["columns"])
                or any(USER_SCOPED.search(" ".join(e for e in (p["using"], p["check"]) if e)) for p in t["policies"].values()))
    vector_tables = {n for n, t in tables.items() if t["vector"] and per_user(t)}  # shared knowledge bases are public on purpose
    for name, f in functions.items():
        hit = sorted(f["reads"] & vector_tables)
        if not f["definer"] or not hit or f["scoped"] or not VECTOR_OP.search(fn_body(f["stmt"])):
            continue
        callers = sorted({"anon", "authenticated"} - f["revoked"])
        if not callers:
            continue  # only the service role can call it
        how = ("uses auth.uid() only as a parameter default, which the caller can replace with another user's id"
               if f["param_default"] else "never checks auth.uid()")
        detail = (f"Function {name} runs as its owner and searches {', '.join(hit)} (embeddings) but {how}, "
                  f"so {' and '.join(callers)} callers can get other users' chunks; what the caller sends is the only scope")
        find("PL-041", "critical" if "anon" in callers else "high", hit[0], f["file"], f["line"], f["stmt"], detail + ".", subject=name)
    for name, v in views.items():
        if (v["invoker"] and not v["mat"]) or not v["roles"]:
            continue
        bases = [tables[b] for b in sorted(v["bases"]) if b in tables]
        personal = sorted({c for b in bases for c in b["columns"] if PERSONAL.search(c)})
        guarded = [b["name"] for b in bases if b["rls"]]
        who = " and ".join(sorted(v["roles"]))
        kind = "Materialized view" if v["mat"] else "View"
        why = ("stores its rows and cannot use row level security" if v["mat"] else "runs as its owner, without security_invoker")
        sev = "critical" if personal and "anon" in v["roles"] else "high" if personal or guarded else "medium"
        detail = f"{kind} {name} {why}, and {who} can select from it"
        if guarded:
            detail += "; it skips the policies on " + ", ".join(guarded)
        if personal:
            detail += "; personal columns: " + ", ".join(personal)
        find("PL-014", sev, name, v["file"], v["line"], v["stmt"], detail + ".")
    team_joins(tables, functions, find)
    for name, path, line, st in buckets:
        find("PL-007", "medium", None, path, line, st, f"Bucket {name or '(unnamed)'} serves its files to anyone with the link.", subject=name)
    findings.sort(key=lambda x: (RANK[x["severity"]], x["id"], x["file"], x["line"]))
    return out_tables, findings


def join_guarded(expr):
    """True when a membership write rule checks more than 'the row is mine' (an invite, a role, a subquery or a helper)."""
    if expr is None or is_true(expr):
        return False
    if JOIN_GUARD.search(expr):
        return True
    calls = {re.sub(r"\s+", "", c).lower() for c in CALL.findall(expr)}
    return bool(calls - HARMLESS_CALLS)


def team_joins(tables, functions, find):
    """PL-038: a membership table other tables trust for access, where a signed-in user can write their own row.

    Inserting (my id, your team id) or updating my row's team id puts me in your team, and every policy that asks
    'is the caller a member of this row's team' then says yes."""
    helpers = {fn: f["stmt"] for fn, f in functions.items()}
    trusted = {}
    for t in tables.values():
        for p in t["policies"].values():
            text = " ".join(e for e in (p["using"], p["check"]) if e)
            refs = {norm(r)[1] for r in FROM_REL.findall(text)}
            for c in CALL.findall(text):
                fn = norm(c)[1]
                if fn in helpers:
                    refs |= {norm(r)[1] for r in FROM_REL.findall(helpers[fn])}
            for m in refs - {t["name"]}:
                trusted.setdefault(m, set()).add(t["name"])
    for mname, users in sorted(trusted.items()):
        m = tables.get(mname)
        if not m or not m["rls"]:
            continue  # PL-008 already covers a membership table without RLS
        tenant = [c for c in m["columns"] if TENANT_COL.match(c)]
        if not tenant or not any(MEMBER_USER_COL.match(c) for c in m["columns"]):
            continue
        for p in m["policies"].values():
            if not p["roles"] & {"authenticated", "public"} or p["cmd"] not in ("insert", "update", "all"):
                continue
            rule = p["check"] if p["check"] is not None else p["using"]
            if rule is None or join_guarded(rule) or (p["cmd"] == "all" and join_guarded(p["using"])):
                continue
            if not is_true(rule) and not USER_SCOPED.search(rule):
                continue
            personal = sorted({c for u in users if u in tables for c in tables[u]["columns"] if PERSONAL.search(c)})
            verb = {"insert": "insert a row", "update": "change the " + tenant[0] + " on their own row", "all": "insert or change a row"}[p["cmd"]]
            detail = (f"Membership table {mname} decides access to {', '.join(sorted(users))}; any signed-in user can {verb} "
                      f"with another team's {tenant[0]} and then passes those policies")
            if personal:
                detail += "; personal columns behind it: " + ", ".join(personal)
            find("PL-038", "critical" if personal else "high", mname, p["file"], p["line"], p["stmt"], detail + ".")



# ==== stranger-test additions ======================================================================================

VERSION = "0.1.0"
FINDING_URL = "https://patchlabs.dev/findings/{}"
GRANTS_GUIDE = "https://patchlabs.dev/learn/supabase-permission-denied-new-table"
GRANT_CUTOFF = "20261030"  # Supabase stopped automatic grants on new public tables for all projects on 30 Oct 2026
MAX_FILE = 1_000_000
SKIP_DIRS = {"node_modules", "dist", "build", ".git", "vendor", "third_party", "bower_components", ".next", ".nuxt",
             ".output", ".svelte-kit", ".vercel", ".netlify", ".turbo", ".cache", "coverage", ".expo", ".idea",
             ".vscode", "__pycache__", ".venv", "venv", "out", ".yarn", ".pnpm-store", ".deno"}
CLIENT_EXT = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".html"}
SERVER_DIR = re.compile(r"(^|/)(supabase/functions|functions|server|api|backend|scripts|edge)(/|$)", re.I)

TITLES.update({"PL-010": "Service role key in client code",
               "PL-015": "Stored files readable or writable by anyone",
               "PL-019": "Access decided by user_metadata, which users can edit",
               "GRANT-ALL": "Grant to anon or authenticated on every table",
               "GRANT-NEW": "New table has no grant (Supabase change of 30 Oct 2026)"})
FIXES.update({
    "PL-015": "Scope the storage policy to the user's own folder: (storage.foldername(name))[1] = (select auth.uid())::text.",
    "PL-010": "Rotate the key in the Supabase dashboard now (it is public once shipped), move the code that needs it to an "
              "Edge Function or server, and use only the anon / publishable key in the browser.",
    "PL-019": "Read roles from app_metadata (only the server can set it) or from a roles table users cannot write, "
              "never from user_metadata.",
    "GRANT-ALL": "Revoke it and grant per table instead: only the privileges each screen needs, on tables that have RLS on.",
    "GRANT-NEW": "In the migration that creates the table, grant only what the app needs on that one table, "
                 "for example grant select, insert, update, delete on public.<table> to authenticated.",
})
SEVERITIES = ["critical", "high", "medium", "low", "info"]
OWNER_GUESS = ("user_id", "owner_id", "profile_id", "created_by", "author_id", "creator_id", "auth_user_id", "uid")
SELF_TABLES = {"profiles", "profile", "users", "user_profiles", "accounts", "members"}
GRANT_ALL = re.compile(r"^grant\s+(.*?)\s+on\s+all\s+tables\s+in\s+schema\s+(.+?)\s+to\s+(.*)$", F)
DEFAULT_GRANT = re.compile(r"^alter\s+default\s+privileges\b(.*?)\bgrant\s+(.*?)\s+on\s+tables\s+to\s+(.*)$", F)
TABLE_GRANT_TO = re.compile(rf"^grant\s+(.+?)\s+on\s+(?:table\s+)?((?:{NAME})(?:\s*,\s*{NAME})*)\s+to\s+(.*)$", F)
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
SB_SECRET = re.compile(r"\bsb_secret_[A-Za-z0-9_-]{10,}")
PUBLIC_SECRET_VAR = re.compile(r"\b((?:VITE|NEXT_PUBLIC|EXPO_PUBLIC|REACT_APP|PUBLIC|NUXT_PUBLIC)_\w*(?:SERVICE_ROLE|SERVICE_KEY|SECRET_KEY|SB_SECRET)\w*)")
SUPABASE_HINT = re.compile(r"\bauth\.(uid|jwt|role)\s*\(|\bto\s+(anon|authenticated)\b|\bstorage\.objects\b", re.I)


def roles_of(text):
    text = re.sub(r"\b(with\s+grant\s+option|cascade|restrict|granted\s+by\s+\S+)\b", "", text, flags=re.I)
    return {r.strip().strip('"').lower() for r in text.split(",")}


def is_supabase(rel, text):
    """SQL that runs behind the Supabase API: files under supabase/, or SQL using Supabase's auth helpers or roles."""
    return "/supabase/" in "/" + rel or bool(SUPABASE_HINT.search(text))


def collect(root):
    """Returns (sql files, code files) as [(relative path, text)], migrations first in file-name order."""
    sql, code = [], []
    root = os.path.realpath(root)
    if os.path.isfile(root):
        with open(root, encoding="utf-8", errors="replace") as fh:
            return [(os.path.basename(root), fh.read())], []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            low = name.lower()
            ext = os.path.splitext(low)[1]
            is_env = low == ".env" or (low.startswith(".env.") and not low.endswith((".example", ".sample", ".template")))
            if ext != ".sql" and ext not in CLIENT_EXT and not is_env:
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.islink(path) or os.path.getsize(path) > MAX_FILE:
                    continue
                with open(path, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            if b"\x00" in raw[:8192]:
                continue
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            (sql if ext == ".sql" else code).append((rel, raw.decode("utf-8", errors="replace")))
    sql = [f for f in sql if is_supabase(*f)]
    sql.sort(key=lambda f: ("/supabase/migrations/" not in "/" + f[0], f[0]))
    return sql, code


def extra_findings(sql_files, tables):
    """Checks the vendored reader doesn't make: blanket grants, user_metadata in policies, new tables with no grant."""
    found, created, granted, default_grant, ref_cols, views = [], {}, set(), False, {}, []

    def add(fid, severity, table, path, line, stmt, detail):
        found.append({"id": fid, "title": TITLES[fid], "table": table, "file": path, "line": line, "severity": severity,
                      "snippet": snippet(stmt), "detail": detail})

    for path, sql in sql_files:
        dm = re.match(r"(\d{8})", os.path.basename(path))
        date = dm.group(1) if dm else ""
        for line, st in statements(sql):
            if len(st) > MAX_STATEMENT:
                continue
            m = CREATE_TABLE.match(st)
            if m:
                schema, t = norm(m.group(1))
                if schema == "public" and t not in created:
                    created[t] = (date, path, line, st)
                    ref_cols[t] = auth_columns(st)
                    if default_grant:
                        granted.add(t)
                continue
            m = GRANT_ALL.match(st) or DEFAULT_GRANT.match(st)
            if m:
                who = roles_of(m.group(3)) & (API_ROLES | {"public"})
                if who:
                    default = st.lower().startswith("alter")
                    if default:
                        default_grant = True
                    else:
                        granted.update(created)
                    add("GRANT-ALL", "high", None, path, line, st,
                        ("Every table created from now on" if default else "Every table that exists at this point") +
                        f" becomes reachable by {', '.join(sorted(who))}, including tables with RLS off or locked on purpose.")
                continue
            m = CREATE_VIEW.match(st)
            if m:
                schema, v = norm(m.group(2))
                if schema == "public" and not m.group(1) and v not in views:
                    views.append(v)
                continue
            m = TABLE_GRANT_TO.match(st)
            if m:
                if roles_of(m.group(3)) & (API_ROLES | {"public"}):
                    granted.update(norm(nm)[1] for nm in re.findall(NAME, m.group(2)))
                continue
            m = CREATE_POLICY.match(st)
            if m and norm(m.group(2)) == ("storage", "objects"):
                storage_policy(m, path, line, st, found)
                continue
            if m and re.search(r"user_metadata", m.group(3), re.I):
                add("PL-019", "high", norm(m.group(2))[1], path, line, st,
                    "Users can set their own user_metadata with supabase.auth.updateUser(), so they can make this policy say yes.")
                found[-1]["subject"] = m.group(1).strip('"')
    for f in found:
        if f["id"] == "GRANT-ALL":
            f["views"] = list(views)
    for t in tables:
        t["auth_columns"] = ref_cols.get(t["name"], [])
        info = created.get(t["name"])
        if not info or t["name"] in granted or not t["rls_enabled"] or not t["policies"]:
            continue
        date, path, line, st = info
        if date and date >= GRANT_CUTOFF:
            add("GRANT-NEW", "info", t["name"], path, line, st,
                "On Supabase, tables created since 30 Oct 2026 get no grant for anon or authenticated, so the app gets "
                "'42501 permission denied' until you grant what it needs. Grant on this table only, never on all tables.")
    return found


def storage_policy(m, path, line, st, found):
    """PL-015: a storage.objects policy that checks the bucket but not whose file it is."""
    rest = m.group(3)
    cmd = (re.search(r"\bfor\s+(all|select|insert|update|delete)\b", rest, re.I) or [None, "all"])[1].lower()
    roles_m = re.search(r"\bto\s+(.*?)(?=\busing\b|\bwith\s+check\b|$)", rest, re.I | re.S)
    roles = roles_of(roles_m.group(1)) if roles_m else {"public"}
    um, cm = re.search(r"\busing\b", rest, re.I), re.search(r"\bwith\s+check\b", rest, re.I)
    expr = " ".join(e for e in ((balanced(rest, um.end())[0] if um else None), (balanced(rest, cm.end())[0] if cm else None)) if e)
    if not expr or USER_SCOPED.search(expr) or not roles & {"anon", "authenticated", "public"}:
        return
    bucket = re.search(r"bucket_id\s*=\s*'([^']*)'", expr)
    who = "anyone, signed in or not" if roles & {"anon", "public"} else "any signed-in user"
    if cmd == "select":
        sev, what = "medium", f"{who} can list and download every file in the bucket. Fine only if every file is meant to be public."
    else:
        sev = "high"
        what = f"{who} can {'upload, replace or delete files' if cmd == 'all' else cmd + ' files'} anywhere in the bucket, including other users' files."
    found.append({"id": "PL-015", "title": TITLES["PL-015"], "table": None, "file": path, "line": line, "severity": sev,
                  "snippet": snippet(st), "detail": f"Policy on storage.objects checks only the bucket: {what}",
                  "subject": m.group(1).strip('"'), "cmd": cmd, "bucket": bucket.group(1) if bucket else None})


def jwt_role(token):
    try:
        part = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("role")
    except (ValueError, IndexError, AttributeError):
        return None


def mask(s):
    return s[:10] + "…" if len(s) > 10 else s


def key_findings(code_files):
    """PL-010: service role or secret keys where the browser can get them."""
    found = []
    for rel, text in code_files:
        name = rel.rsplit("/", 1)[-1].lower()
        env = name.startswith(".env")
        server = bool(SERVER_DIR.search(rel)) and not env
        for i, line in enumerate(text.splitlines(), 1):
            hits = []
            for m in JWT.finditer(line):
                if jwt_role(m.group(0)) == "service_role":
                    hits.append(("a service_role key", m.group(0)))
            for m in SB_SECRET.finditer(line):
                hits.append(("an sb_secret_ key", m.group(0)))
            for m in PUBLIC_SECRET_VAR.finditer(line):
                hits.append(("a server-only key in a public env variable (" + m.group(1) + ")", None))
            for what, value in hits:
                if server and value:
                    continue  # server code reading its own secret is the right place, if it isn't committed
                where = "an env file in the project (keep it out of git)" if env else "browser code"
                sev = "critical" if not env or value is None or "VITE_" in line or "NEXT_PUBLIC_" in line else "high"
                found.append({"id": "PL-010", "title": TITLES["PL-010"], "table": None, "file": rel, "line": i,
                              "severity": sev, "snippet": mask(value) if value else snippet(line.strip()),
                              "detail": f"Found {what} in {where}. It bypasses every RLS policy for whoever has it."})
    return found


def table_verdicts(t):
    """What each of the three people can do with a table, from its RLS flag and policies."""
    if not t["rls_enabled"]:
        return {"stranger": "reads all, can change all", "second_user": "reads all, can change all", "owner": "everything"}
    reads = {"anon": None, "authenticated": None}
    writes = {"anon": False, "authenticated": False}
    for p in t["pol"].values():
        applies = {r for r in ("anon", "authenticated") if p["roles"] & {r, "public"}}
        expr = p["using"] if p["cmd"] != "insert" else p["check"]
        if expr is None:
            continue
        signed_in = bool(SIGNED_IN_ONLY.search(expr))
        wide = signed_in or not USER_SCOPED.search(expr) or "user_metadata" in expr.lower()
        if signed_in:
            applies.discard("anon")
        for r in applies:
            if p["cmd"] in ("select", "all"):
                reads[r] = "all" if wide or reads[r] == "all" else "scoped"
            if p["cmd"] in ("update", "delete", "all") and wide:
                writes[r] = True
    stranger = "reads all" if reads["anon"] == "all" else "reads nothing"
    second = {"all": "reads all", "scoped": "reads own rows", None: "reads nothing"}[reads["authenticated"]]
    if writes["anon"]:
        stranger += ", can change all"
    if writes["authenticated"]:
        second += ", can change all"
    owner = "locked out" if reads["authenticated"] is None else "reads own"
    return {"stranger": stranger, "second_user": second, "owner": owner}


AUTH_REF = re.compile(rf"^\s*({IDENT})\s+uuid\b.*?\breferences\s+auth\s*\.\s*users\b", re.I | re.S)


def auth_columns(stmt):
    """Columns of a CREATE TABLE that reference auth.users, in order."""
    m = CREATE_TABLE.match(stmt or "")
    body = balanced(stmt, m.end() - 1)[0] if m else None
    return [a.group(1).strip('"').lower() for a in (AUTH_REF.match(p) for p in split_top(body or "")) if a]


def owner_column(t):
    """(column, note): the column that says whose row it is, or (None, None) when it needs a person to decide."""
    for c in OWNER_GUESS:
        if c in t["columns"]:
            return c, None
    refs = t.get("auth_columns") or []
    if "id" in refs:
        return "id", None
    if refs:
        return refs[0], f"-- Owner column guessed from 'references auth.users': {refs[0]}. Check that it says whose row this is."
    if t["name"] in SELF_TABLES and "id" in t["columns"]:
        return "id", f"-- Assumes {t['name']}.id is the user's auth.users id. If it is not, use the real owner column."
    return None, None


def q(name):
    return name if name.startswith("<") or re.match(r"^[a-z_][a-z0-9_]*$", name) else '"' + name.replace('"', '""') + '"'


def owner_policies(t, cmds, col):
    tn, own = "public." + q(t["name"]), f"(select auth.uid()) = {q(col)}"
    out = []
    for cmd in cmds:
        name = f'"{t["name"]}: owner can {cmd}"'
        out.append(f"drop policy if exists {name} on {tn};")
        if cmd == "select" or cmd == "delete":
            out.append(f"create policy {name} on {tn} for {cmd} to authenticated using ({own});")
        elif cmd == "insert":
            out.append(f"create policy {name} on {tn} for insert to authenticated with check ({own});")
        else:
            out.append(f"create policy {name} on {tn} for update to authenticated using ({own}) with check ({own});")
    return out


def folder_policies(bucket, cmds):
    own = f"bucket_id = '{bucket}' and (storage.foldername(name))[1] = (select auth.uid())::text"
    out = []
    for cmd in cmds:
        name = f'"{bucket}: owner can {cmd} own folder"'
        out.append(f"drop policy if exists {name} on storage.objects;")
        if cmd in ("select", "delete"):
            out.append(f"create policy {name} on storage.objects for {cmd} to authenticated using ({own});")
        elif cmd == "insert":
            out.append(f"create policy {name} on storage.objects for insert to authenticated with check ({own});")
        else:
            out.append(f"create policy {name} on storage.objects for update to authenticated using ({own}) with check ({own});")
    return out


def needed_grants(t):
    """Privileges authenticated needs on a table once its fixes are in: what its policies (or the PL-008 fix) allow."""
    if not t["rls_enabled"]:
        return ["select", "insert", "update", "delete"]
    cmds = set()
    for p in t["pol"].values():
        if p["roles"] & {"authenticated", "public"}:
            cmds |= {"select", "insert", "update", "delete"} if p["cmd"] == "all" else {p["cmd"]}
    return [c for c in ("select", "insert", "update", "delete") if c in cmds]


def suggest(f, tables):
    """A draft SQL fix for one finding, or None when the fix needs a decision only a person can make."""
    t = tables.get(f.get("table") or "")
    tn = "public." + q(f["table"]) if f.get("table") else None
    fid, subject = f["id"], f.get("subject")
    if fid in ("PL-008", "PL-001", "PL-002", "PL-005") and t:
        col, note = owner_column(t)
        lines = []
        if fid == "PL-008":
            lines.append(f"alter table {tn} enable row level security;")
            cmds = ["select", "insert", "update", "delete"]
        else:
            p = t["pol"].get(subject or "", {})
            lines.append(f'drop policy if exists "{subject}" on {tn};')
            cmds = ["select", "insert", "update", "delete"] if p.get("cmd") == "all" else [p.get("cmd", "select")]
        if not col:
            lines.append("-- No owner column found. Replace <owner_column> with the uuid column that says whose row it is "
                         "(add one referencing auth.users if there is none).")
            col = "<owner_column>"
        elif note:
            lines.append(note)
        existing = {p["cmd"] for n, p in t["pol"].items() if n != subject and p["using"] is not None and USER_SCOPED.search(p["using"] or "")}
        existing |= {p["cmd"] for n, p in t["pol"].items() if n != subject and p["cmd"] == "insert" and USER_SCOPED.search(p["check"] or "")}
        lines += owner_policies(t, [c for c in cmds if c not in existing], col)
        if fid != "PL-008" and t["personal_columns"]:
            lines.append(f"-- If other users must see some columns (a display name), put those in a separate table, or "
                         f"grant select on just those columns, rather than reopening {', '.join(t['personal_columns'])}.")
        return "\n".join(lines)
    if fid == "PL-004" and t and subject:
        p = t["pol"].get(subject, {})
        if p.get("using"):
            expr = " ".join(p["using"].split())
            return f'alter policy "{subject}" on {tn} with check ({expr});'
    if fid == "PL-019" and t and subject in t["pol"]:
        p = t["pol"][subject]
        parts = [f'alter policy "{subject}" on {tn}']
        for kw, e in (("using", p["using"]), ("with check", p["check"])):
            if e:
                parts.append(f"{kw} ({' '.join(re.sub('user_metadata', 'app_metadata', e, flags=re.I).split())})")
        return (" ".join(parts) + ";\n-- Set the role in app_metadata from the server (service role), never from the browser.")
    if fid == "PL-006" and subject:
        return (f"alter function public.{q(subject)} set search_path = '';\n"
                f"revoke execute on function public.{q(subject)} from public, anon, authenticated;\n"
                f"-- Before granting execute back to authenticated, make the function filter by (select auth.uid()) inside its body,\n"
                f"-- or make it security invoker so the table's policies apply.")
    if fid == "PL-007" and subject:
        b = subject.replace("'", "''")
        return (f"update storage.buckets set public = false where id = '{b}';\n" + "\n".join(folder_policies(b, ["select", "insert"])) +
                "\n-- Serve files with createSignedUrl(path, 60) instead of public URLs. If the bucket really is public "
                "(product images), keep it public and put nothing private in it.")
    if fid == "PL-015" and subject:
        b = (f.get("bucket") or "<bucket>").replace("'", "''")
        cmds = ["select", "insert", "update", "delete"] if f.get("cmd") == "all" else [f.get("cmd") or "select"]
        return "\n".join([f'drop policy if exists "{subject}" on storage.objects;'] + folder_policies(b, cmds) +
                          ["-- Upload paths must start with the user's id: `${user.id}/${file.name}`."])
    if fid == "PL-014" and f.get("table"):
        if "Materialized" in (f.get("detail") or ""):
            return f"revoke select on public.{q(f['table'])} from anon, authenticated;"
        return f"alter view public.{q(f['table'])} set (security_invoker = true);"
    if fid == "GRANT-ALL":
        lines = ["-- Undo the blanket grant, then grant per table only what its policies allow:",
                 "revoke all on all tables in schema public from anon, authenticated;",
                 "alter default privileges in schema public revoke all on tables from anon, authenticated;"]
        for name, tb in sorted(tables.items()):
            cmds = needed_grants(tb)
            if cmds:
                lines.append(f"grant {', '.join(cmds)} on public.{q(name)} to authenticated;")
        for v in f.get("views") or []:
            lines.append(f"grant select on public.{q(v)} to authenticated;  -- with security_invoker on, the caller's policies apply")
        lines.append("-- Grant to anon only on tables logged-out visitors really need, and only with RLS on.")
        return "\n".join(lines)
    if fid == "GRANT-NEW" and tn:
        return f"grant select, insert, update, delete on {tn} to authenticated;  -- keep only what the app's screens need"
    return None


def run(root, with_code=True):
    sql_files, code_files = collect(root)
    if not sql_files:
        return None
    out_tables, findings = analyze(sql_files)
    tables = {t["name"]: t for t in out_tables}
    findings += extra_findings(sql_files, out_tables)
    if with_code:
        findings += key_findings(code_files)
    findings.sort(key=lambda x: (RANK[x["severity"]], x["id"], x["file"], x["line"]))
    for f in findings:
        f["fix"] = FIXES.get(f["id"])
        f["fix_sql"] = suggest(f, tables)
        f["url"] = GRANTS_GUIDE if f["id"].startswith("GRANT") else FINDING_URL.format(f["id"].lower())
    for t in out_tables:
        t["who_can"] = table_verdicts(t)
    return {"tool": "stranger-test", "version": VERSION, "path": root, "sql_files": [p for p, _ in sql_files],
            "tables": [{k: v for k, v in t.items() if k not in ("pol",)} for t in out_tables],
            "findings": findings, "_tables": tables}


def print_report(res, out=None):
    w = (out or sys.stdout).write
    tables = res["tables"]
    w(f"stranger-test {VERSION} · {len(res['sql_files'])} SQL file(s) · {len(tables)} table(s) · "
      "static read of your migrations, nothing connected to\n\n")
    if tables:
        rows = [("TABLE", "RLS", "PERSONAL DATA", "STRANGER (LOGGED OUT)", "SECOND USER", "OWNER")]
        for t in tables:
            v = t["who_can"]
            rows.append((t["name"], "on" if t["rls_enabled"] else "OFF", ", ".join(t["personal_columns"]) or "-",
                         v["stranger"], v["second_user"], v["owner"]))
        widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
        for r in rows:
            w("  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip() + "\n")
        w("\n")
    if not res["findings"]:
        w("No findings. Every table has RLS on and no policy reads as open to strangers.\n")
    for f in res["findings"]:
        where = f"{f['file']}:{f['line']}"
        w(f"{f['severity'].upper():8} {f['id']:9} {f['title']}" + (f" · {f['table']}" if f.get("table") else "") + "\n")
        w(f"         {where}\n")
        if f.get("detail"):
            w(f"         {f['detail']}\n")
        if f.get("fix_sql"):
            w("         fix (draft, review before applying):\n")
            for line in f["fix_sql"].splitlines():
                w(f"           {line}\n")
        elif f.get("fix"):
            w(f"         fix: {f['fix']}\n")
        w(f"         {f['url']}\n\n")
    counts = {s: sum(1 for f in res["findings"] if f["severity"] == s) for s in SEVERITIES}
    w("Summary: " + ", ".join(f"{n} {s}" for s, n in counts.items() if n) + "\n" if res["findings"] else "")
    w("Static reading only: it can't tell data you publish on purpose from a leak, and it can't see changes made in the\n"
      "Supabase dashboard. To rebuild the database in a lab and read it as a stranger, a second user and the owner,\n"
      "use the free check at https://patchlabs.dev\n")


def fix_file(res):
    parts = ["-- Draft fix written by stranger-test " + VERSION + " (https://github.com/manra399/supabase-rules-for-ai).",
             "-- Review every statement before you apply it. Save it as a NEW migration; don't edit applied ones.",
             "-- Then re-run stranger-test, and test the app signed out, as a second user and as the owner.", ""]
    for f in res["findings"]:
        if f.get("fix_sql"):
            parts += [f"-- {f['severity']} {f['id']} {f['title']}" + (f" · {f['table']}" if f.get("table") else "") +
                      f" ({f['file']}:{f['line']})", f["fix_sql"], ""]
    return "\n".join(parts)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="stranger_test.py", description="List Supabase tables a stranger can read or change, "
                                 "from your migration files. Static: nothing is connected to or run.")
    ap.add_argument("path", nargs="?", default=".", help="project folder or a single .sql file (default: .)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of the report")
    ap.add_argument("--fix-sql", metavar="FILE", help="write the draft fixes to FILE as one SQL file to review")
    ap.add_argument("--fail-on", default="high", choices=SEVERITIES + ["never"], help="exit 1 at or above this severity (default: high)")
    ap.add_argument("--no-code", action="store_true", help="skip the key check on client code and .env files")
    ap.add_argument("--version", action="version", version=VERSION)
    a = ap.parse_args(argv)
    res = run(a.path, with_code=not a.no_code)
    if res is None:
        msg = "No Supabase SQL found under " + a.path + " (looked for *.sql under supabase/ or using auth.uid(), anon or authenticated)."
        print(json.dumps({"error": msg}) if a.json else msg)
        return 2
    if a.fix_sql:
        with open(a.fix_sql, "w") as fh:
            fh.write(fix_file(res))
    res.pop("_tables", None)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print_report(res)
        if a.fix_sql:
            print(f"Draft fixes written to {a.fix_sql}")
    if a.fail_on == "never":
        return 0
    limit = RANK[a.fail_on]
    return 1 if any(RANK[f["severity"]] <= limit for f in res["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
