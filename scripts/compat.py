#!/usr/bin/env python3
"""Compatibility check and adapted install plan. Never installs anything by itself.

  compat.py FOLDER [--json] [--assume-os Darwin] [--assume-arch x86_64]
                   [--assume-python 3.9] [--assume-tools uv,git,brew]

The --assume flags let you check a plan for another machine, and make tests repeatable.
"""
from __future__ import annotations
import argparse, json, os, platform, re, shlex, shutil, sys

HERE = os.path.dirname(os.path.abspath(__file__))
RULES = json.load(open(os.path.join(HERE, "..", "references", "compat-rules.json"), encoding="utf-8"))
TOOLS = ["brew", "apt-get", "dnf", "nvidia-smi", "uv", "node", "npm", "git", "ffmpeg", "docker"]
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__"}
APT_RX = re.compile(r"\b(?:sudo\s+)?(apt-get|apt|dpkg|yum|dnf)\s+(?:-\S+\s+)*install\s+(?:-\S+\s+)*([^\n;&|#]+)")
BREW_RX = re.compile(r"\bbrew\s+install\s+([^\n;&|#]+)")
PIP_RX = re.compile(r"\b(?:pip3?|python3?\s+-m\s+pip|uv\s+pip)\s+install\s+([^\n;&|#]+)")
VER_RX = re.compile(r"(>=|<=|==|~=|>|<)\s*(\d+)\.(\d+)")


def detect(a):
    sysname = a.assume_os or platform.system()
    arch = a.assume_arch or platform.machine()
    py = a.assume_python or "%d.%d" % sys.version_info[:2]
    tools = set(a.assume_tools.split(",")) if a.assume_tools is not None else {t for t in TOOLS if shutil.which(t)}
    return {"os": sysname, "arch": arch, "python": py, "tools": sorted(t for t in tools if t)}


def pyver(s):
    m = re.match(r"(\d+)\.(\d+)", s)
    return (int(m.group(1)), int(m.group(2)))


def read(path):
    try:
        return open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return ""


def walk(folder):
    for root, dirs, names in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for n in sorted(names):
            yield os.path.join(root, n)


def code_lines(path):
    """(lineno, text) for install-relevant lines: shell scripts whole, markdown code fences only."""
    text = read(path)
    ext = os.path.splitext(path)[1].lower()
    base = os.path.basename(path)
    if ext in (".sh", ".bash", ".zsh") or base in ("Makefile", "Dockerfile"):
        return list(enumerate(text.splitlines(), 1))
    if ext in (".md", ".markdown", ".rst", ".txt") and not base.startswith("requirements"):
        out, fence = [], False
        for i, l in enumerate(text.splitlines(), 1):
            if l.strip().startswith("```"):
                fence = not fence
                continue
            if fence:
                out.append((i, l))
        return out
    return []


def python_requirement(folder):
    specs = []
    for p in walk(folder):
        b = os.path.basename(p)
        t = read(p) if b in ("pyproject.toml", "setup.py", "setup.cfg", ".python-version") or b.lower().startswith("readme") or b == "SKILL.md" else ""
        if not t:
            continue
        rel = os.path.relpath(p, folder)
        if b == ".python-version":
            m = re.match(r"\s*(\d+)\.(\d+)", t)
            if m:
                specs.append((rel, 1, [(">=", int(m.group(1)), int(m.group(2)))], t.strip()))
            continue
        for i, l in enumerate(t.splitlines(), 1):
            if re.search(r"requires-python|python_requires", l):
                vs = [(op, int(x), int(y)) for op, x, y in VER_RX.findall(l)]
                if vs:
                    specs.append((rel, i, vs, l.strip()))
            else:
                m = re.search(r"\bpython\s*(?:version\s*)?(>=|≥)?\s*(3\.\d+)\+?(?!\.\d)", l, re.I)
                if m and re.search(r"require|need|support|version|\+", l, re.I) and b.lower().startswith(("readme", "skill")):
                    x, y = m.group(2).split(".")
                    specs.append((rel, i, [(">=", int(x), int(y))], l.strip()))
    return specs


def satisfies(ver, vs):
    for op, x, y in vs:
        t = (x, y)
        ok = {">=": ver >= t, ">": ver > t, "<=": ver <= t, "<": ver < t, "==": ver == t, "~=": ver >= t and ver[0] == x}[op]
        if not ok:
            return False
    return True


def req_name(line):
    m = re.match(r"\s*([A-Za-z0-9_.\-]+)", line)
    return m.group(1).lower().replace("_", "-") if m else ""


def analyse(folder, env):
    sysname, arch, tools = env["os"], env["arch"], set(env["tools"])
    mac = sysname == "Darwin"
    intel_mac = mac and arch in ("x86_64", "i386")
    have_py = pyver(env["python"])
    issues, plan = [], []
    cuda_rx = [re.compile(r, re.I) for r in RULES["cuda_markers"]["regexes"]]
    torch_pkgs = set(RULES["torch_intel_mac"]["packages"])
    pins = RULES["known_pins"]

    def issue(sev, rel, ln, text, why, fix):
        issues.append({"severity": sev, "file": rel, "line": ln, "text": text.strip()[:140], "why": why, "fix": fix})

    # ---- python version
    specs = python_requirement(folder)
    all_vs = [v for _, _, vs, _ in specs for v in vs]
    target_py = RULES["default_python"]
    if all_vs:
        cands = [RULES["default_python"]] + [c for c in ("3.13", "3.11", "3.10", "3.9") if c != RULES["default_python"]]
        target_py = next((c for c in cands if satisfies(pyver(c), all_vs)), RULES["default_python"])
        for rel, ln, vs, txt in specs:
            if not satisfies(have_py, vs):
                issue("FAIL", rel, ln, txt, "needs a Python newer or different than %s" % env["python"],
                      "uv venv --python %s .venv" % target_py if "uv" in tools else "install Python %s (uv or pyenv), then make a venv" % target_py)
    # ---- requirements files
    adapted, dropped, torch_seen = [], [], False
    for p in walk(folder):
        b = os.path.basename(p)
        rel = os.path.relpath(p, folder)
        if b.startswith("requirements") and b.endswith(".txt"):
            for i, l in enumerate(read(p).splitlines(), 1):
                s = l.split("#")[0].strip()
                if not s:
                    continue
                if s.startswith("-"):  # index options
                    if any(r.search(s) for r in cuda_rx) and "nvidia-smi" not in tools:
                        issue("FAIL", rel, i, l, "CUDA package index but no NVIDIA GPU found (nvidia-smi missing)",
                              "drop this option and use CPU builds")
                        dropped.append(s)
                    elif not s.startswith(("-r", "-c")):
                        adapted.append(s)
                    continue
                name = req_name(s)
                if name in torch_pkgs and intel_mac:
                    torch_seen = True
                    issue("FAIL", rel, i, l, "no recent PyTorch wheels for macOS Intel (last: %s)" % RULES["torch_intel_mac"]["last_version_with_macos_x86_64_wheels"],
                          RULES["torch_intel_mac"]["advice"])
                    dropped.append(s)
                    continue
                if any(r.search(s) for r in cuda_rx) and "nvidia-smi" not in tools:
                    issue("FAIL", rel, i, l, "CUDA-only package but no NVIDIA GPU found (nvidia-smi missing)", RULES["cuda_markers"]["advice"])
                    dropped.append(s)
                    continue
                adapted.append(s)
                if intel_mac and name in pins and name != "_note" and name != "verified":
                    for pin in pins[name]:
                        if req_name(pin) not in [req_name(x) for x in adapted]:
                            issue("WARN", rel, i, l, "known to need a pin on Intel Mac builds (unverified)", "add %s" % pin)
                            adapted.append(pin)
    adapted_names = {req_name(x) for x in adapted}
    if torch_seen:
        adapted += ["torch==2.2.2", "numpy<2"]
    # ---- shell / doc install lines
    sys_pkgs, manual = [], []
    for p in walk(folder):
        rel = os.path.relpath(p, folder)
        for ln, line in code_lines(p):
            m = APT_RX.search(line)
            if m:
                pk = [x for x in m.group(2).split() if not x.startswith("-")]
                if mac:
                    mapped = [RULES["apt_to_brew"].get(x, x) for x in pk]
                    mapped = [x for x in mapped if x]
                    issue("FAIL", rel, ln, line, "%s does not exist on macOS" % m.group(1),
                          ("brew install " + " ".join(mapped)) if "brew" in tools else
                          "Homebrew not found: install %s another way, or skip if the package is only for building" % (" ".join(mapped) or "nothing needed"))
                    if "brew" in tools and mapped:
                        sys_pkgs += mapped
                    elif mapped:
                        manual.append("system packages (no Homebrew): " + " ".join(mapped))
                elif m.group(1) not in tools and "apt-get" not in tools and m.group(1) in ("apt", "apt-get"):
                    issue("FAIL", rel, ln, line, "apt not available on this machine", "use this system's package manager")
                else:
                    manual.append("run yourself (needs sudo): " + line.strip())
            m = BREW_RX.search(line)
            if m and "brew" not in tools:
                issue("FAIL", rel, ln, line, "Homebrew not found", "install the package another way or skip")
            m = PIP_RX.search(line)
            if m and "-r" not in m.group(1).split() and not re.search(r"\.venv|venv|virtualenv", read(p)):
                issue("WARN", rel, ln, line, "pip install without a virtual environment", "use `uv venv` then `uv pip install` (see plan)")
            if re.search(r"\bnvidia-smi\b|\bnvcc\b|CUDA_VISIBLE_DEVICES", line) and "nvidia-smi" not in tools:
                issue("WARN", rel, ln, line, "script expects an NVIDIA GPU", RULES["cuda_markers"]["advice"])
            if re.search(r"\bpip3?\s+install\b[^\n]*(\+cu\d{2,3}|whl/cu\d{2,3})", line) and "nvidia-smi" not in tools:
                issue("FAIL", rel, ln, line, "CUDA wheels but no NVIDIA GPU found", RULES["cuda_markers"]["advice"])
    # ---- plan
    has_py = bool(adapted) or any(os.path.basename(p) in ("pyproject.toml", "setup.py") for p in walk(folder))
    if sys_pkgs:
        plan.append({"cmd": "brew install " + " ".join(sorted(set(sys_pkgs))), "manual": False, "why": "system packages mapped from apt names"})
    if has_py:
        if "uv" in tools:
            plan.append({"cmd": "uv venv --python %s .venv" % target_py, "manual": False, "why": "isolated Python %s environment" % target_py})
            if adapted:
                plan.append({"cmd": "uv pip install --python .venv/bin/python " + " ".join(shlex.quote(x) for x in adapted), "manual": False,
                             "why": "adapted requirements (CUDA and Intel-incompatible entries removed or pinned)"})
        else:
            plan.append({"cmd": "python3 -m venv .venv  # uv not found: install uv first for a specific Python version", "manual": True,
                         "why": "no uv on this machine"})
    if os.path.exists(os.path.join(folder, "package.json")) and "npm" in tools:
        plan.append({"cmd": "npm install --ignore-scripts", "manual": False, "why": "skips package.json install hooks"})
    for m_ in sorted(set(manual)):
        plan.append({"cmd": m_, "manual": True, "why": "not run automatically"})
    for d in dropped:
        plan.append({"cmd": "# removed: %s" % d, "manual": True, "why": "not installable here, see FAIL above"})
    return {"env": env, "issues": issues, "plan": plan, "target_python": target_py}


def render(res):
    e = res["env"]
    print("ENVIRONMENT: %s %s, python %s, tools: %s" % (e["os"], e["arch"], e["python"], ", ".join(e["tools"]) or "none"))
    fails = [i for i in res["issues"] if i["severity"] == "FAIL"]
    print("COMPATIBILITY: %d FAIL, %d WARN" % (len(fails), len(res["issues"]) - len(fails)))
    for i in res["issues"]:
        print("%-5s %s:%d  %s" % (i["severity"], i["file"], i["line"], i["why"]))
        print("      > %s" % i["text"])
        print("      fix: %s" % i["fix"])
    print("PLAN (nothing runs without --apply):")
    for n, s in enumerate(res["plan"], 1):
        print("  %d. %s%s" % (n, "[manual] " if s["manual"] else "", s["cmd"]))
    if not res["plan"]:
        print("  (no install steps found)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--assume-os"); ap.add_argument("--assume-arch"); ap.add_argument("--assume-python")
    ap.add_argument("--assume-tools")
    a = ap.parse_args()
    if not os.path.isdir(a.folder):
        print("ERROR: not a folder: " + a.folder, file=sys.stderr); sys.exit(2)
    res = analyse(a.folder, detect(a))
    print(json.dumps(res, indent=2)) if a.json else render(res)
    sys.exit(1 if any(i["severity"] == "FAIL" for i in res["issues"]) else 0)


if __name__ == "__main__":
    main()
