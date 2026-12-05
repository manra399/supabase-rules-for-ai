#!/usr/bin/env python3
"""Writes every tool's rules file from src/rules.md, so they never drift apart.

    python3 build.py           # write the files
    python3 build.py --check   # exit 1 if any file is out of date (CI runs this)
"""
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
TITLE = "Supabase security rules (PatchLabs)"
SOURCE = "Source: https://github.com/manra399/supabase-rules-for-ai (MIT). Keep this block as it is; update it from the repo."
DESCRIPTION = ("Safe Supabase defaults: row level security on every table, owner-scoped policies, per-table grants, "
               "security_invoker views, private storage, no service_role key in client code")

TARGETS = {
    # path: (front matter, heading level for the title)
    ".cursor/rules/supabase-rls.mdc": (f"---\ndescription: {DESCRIPTION}\nglobs:\nalwaysApply: true\n---\n", "#"),
    ".windsurf/rules/supabase-rls.md": ("---\ntrigger: always_on\n---\n", "#"),
    ".github/instructions/supabase-rls.instructions.md": ('---\napplyTo: "**"\n---\n', "#"),
    "snippets/CLAUDE.md": ("", "##"),
    "snippets/AGENTS.md": ("", "##"),
    "snippets/lovable-knowledge.md": ("", "#"),
}


def render(front, level, body):
    return f"{front}{level} {TITLE}\n\n{SOURCE}\n\n{body.strip()}\n"


def main(check=False):
    body = open(os.path.join(ROOT, "src", "rules.md"), encoding="utf-8").read()
    stale = []
    for rel, (front, level) in TARGETS.items():
        want = render(front, level, body)
        path = os.path.join(ROOT, rel)
        have = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        if have == want:
            continue
        if check:
            stale.append(rel)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(want)
        print("wrote", rel)
    if stale:
        print("out of date (run python3 build.py):", ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main("--check" in sys.argv))
