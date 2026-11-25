#!/usr/bin/env python3
"""Audit, check compatibility, print a plan. Installs only with --apply.

  safe_install.py FOLDER [--apply] [--target SKILLS_DIR] [--name NAME] [--json]
                  [--assume-os ..] [--assume-arch ..] [--assume-python ..] [--assume-tools ..]

Default: prints the risk report, the compatibility report and the plan. Changes nothing.
--apply:           runs the non-manual plan steps (adapted commands only, never the repo's own install script),
                   inside FOLDER. Refused if the audit has any HIGH finding.
--apply --target:  also copies FOLDER into TARGET/NAME (NAME from SKILL.md or the folder name).
                   Refused if the destination exists or the audit has a HIGH finding.
--target without --apply only says what it would copy.
Run it on a fresh clone in an empty scratch folder, not on code you already trust.
"""
from __future__ import annotations
import argparse, os, re, shlex, shutil, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit, compat


def skill_name(folder, override):
    if override:
        return override
    p = os.path.join(folder, "SKILL.md")
    if os.path.exists(p):
        m = re.search(r"^name:\s*([A-Za-z0-9._-]+)\s*$", open(p, encoding="utf-8", errors="replace").read(), re.M)
        if m:
            return m.group(1)
    return os.path.basename(os.path.abspath(folder))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--target")
    ap.add_argument("--name")
    ap.add_argument("--assume-os"); ap.add_argument("--assume-arch"); ap.add_argument("--assume-python")
    ap.add_argument("--assume-tools")
    a = ap.parse_args()
    folder = os.path.abspath(a.folder)
    if not os.path.isdir(folder):
        print("ERROR: not a folder: " + a.folder, file=sys.stderr); sys.exit(2)

    findings, files = audit.scan(folder)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("HIGH", "MEDIUM", "LOW")}
    print("== 1. RISK REPORT: %d files, HIGH %d, MEDIUM %d, LOW %d" % (files, counts["HIGH"], counts["MEDIUM"], counts["LOW"]))
    for f in findings:
        print("%-6s %s:%d  [%s] %s" % (f["severity"], f["file"], f["line"], f["rule"], f["message"]))
    print("VERDICT: " + audit.verdict(findings))
    print("")
    print("== 2. COMPATIBILITY")
    res = compat.analyse(folder, compat.detect(a))
    compat.render(res)
    print("")
    blocked = counts["HIGH"] > 0

    if not a.apply:
        if a.target:
            print("TARGET: would copy to %s/%s (dry run: add --apply)" % (a.target, skill_name(folder, a.name)))
        print("DRY RUN: nothing was installed or copied. Add --apply to run the non-manual plan steps.")
        sys.exit(1 if blocked else 0)

    if blocked:
        print("REFUSED: %d HIGH finding(s). Read them, fix or remove the code, and run again." % counts["HIGH"], file=sys.stderr)
        sys.exit(3)
    ran = 0
    for step in res["plan"]:
        if step["manual"]:
            print("SKIP (manual): " + step["cmd"])
            continue
        print("RUN: " + step["cmd"])
        r = subprocess.run(shlex.split(step["cmd"]), cwd=folder)
        if r.returncode != 0:
            print("STOPPED: command failed with exit code %d" % r.returncode, file=sys.stderr)
            sys.exit(4)
        ran += 1
    print("ran %d step(s)" % ran)
    if a.target:
        name = skill_name(folder, a.name)
        dest = os.path.join(os.path.abspath(a.target), name)
        if os.path.exists(dest):
            print("REFUSED: %s already exists. Remove it yourself or pick --name." % dest, file=sys.stderr)
            sys.exit(5)
        os.makedirs(os.path.abspath(a.target), exist_ok=True)
        shutil.copytree(folder, dest, ignore=shutil.ignore_patterns(".git", ".venv", "node_modules", "__pycache__"))
        print("COPIED to " + dest)


if __name__ == "__main__":
    main()
