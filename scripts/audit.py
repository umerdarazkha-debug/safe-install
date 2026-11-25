#!/usr/bin/env python3
"""Static risk scan of a folder. Never executes anything from it.

  audit.py FOLDER [--json]

Prints HIGH / MEDIUM / LOW findings as file:line. Exit code 1 if any HIGH, 0 otherwise, 2 on bad input.
A clean scan is not a guarantee. It is a regex scan, so read the code that matters.
"""
from __future__ import annotations
import argparse, json, os, re, sys

SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__"}
DOC_EXT = {".md", ".markdown", ".txt", ".rst"}
BIN_OK_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".woff", ".woff2", ".ttf", ".otf", ".pdf", ".mp4", ".mp3", ".wav", ".zip"}
MAGIC = {b"\x7fELF": "ELF executable", b"MZ": "Windows executable", b"\xcf\xfa\xed\xfe": "Mach-O executable",
         b"\xca\xfe\xba\xbe": "Mach-O/Java binary", b"\xce\xfa\xed\xfe": "Mach-O executable"}
OK_HOSTS = {"github.com", "raw.githubusercontent.com", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
            "npmjs.com", "huggingface.co", "astral.sh", "docs.python.org", "pytorch.org", "download.pytorch.org"}
PROFILE = r"(?:~|\$HOME|\$\{HOME\}|/Users/\w+|/home/\w+)/(?:\.zshrc|\.zprofile|\.zshenv|\.bashrc|\.bash_profile|\.profile|\.ssh/|\.claude/settings|\.claude/hooks|Library/LaunchAgents|\.config/autostart|\.gitconfig)"
NET = re.compile(r"\b(curl|wget)\b|requests\.(get|post|put)|urlopen\(|httpx\.|\bfetch\(|axios|http\.client|\bnc\s+-|socket\.connect")
URL = re.compile(r"https?://([A-Za-z0-9.\-]+)")
SEND = re.compile(r"(curl|wget)\b[^\n]*(\s-d\b|--data|\s-F\b|--upload-file|-X\s*(POST|PUT))|requests\.(post|put)|\.sendall\(")
SECRET = re.compile(r"os\.environ|getenv\(|\$\{?[A-Z_]*(API_KEY|SECRET|TOKEN|PASSWORD)\b|~/\.aws|\.ssh/id_|id_rsa|id_ed25519|"
                    r"security find-generic-password|\.env\b|keychain", re.I)

# (id, severity, regex, message)
RULES = [
    ("pipe-to-shell", "HIGH", re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?python3?\b"),
     "downloads and runs code in one step (curl or wget piped to a shell)"),
    ("eval-download", "HIGH", re.compile(r"\beval\s+[\"']?\$\(\s*(curl|wget)\b|\bsource\s+<\(\s*(curl|wget)\b|\bbash\s+<\(\s*(curl|wget)\b"),
     "evaluates downloaded code"),
    ("b64-exec", "HIGH", re.compile(r"base64\s+(-d|--decode|-D)[^\n]*\|\s*(ba|z)?sh\b|\beval\b[^\n]*base64|base64[^\n]*\beval\b|"
                                    r"(exec|eval)\s*\([^\n]*(b64decode|decompress|fromhex)|b64decode\([^\n]*\)[^\n]*(exec|eval)\b"),
     "runs base64 or compressed decoded text as code"),
    ("write-profile", "HIGH", re.compile(r"(>>?|\btee\b(\s+-a)?|\bcp\b[^\n]*|\bmv\b[^\n]*|\bln\s+-s\w*[^\n]*)\s*[\"']?" + PROFILE + r"|open\([^)\n]*" + PROFILE + r"[^)\n]*[\"'](w|a)"),
     "writes to a shell profile, SSH, Claude settings or LaunchAgents path outside its own folder"),
    ("persistence", "HIGH", re.compile(r"\blaunchctl\s+(load|bootstrap)\b|\bcrontab\s+-|\bsystemctl\s+(--user\s+)?enable\b|/etc/cron"),
     "installs a background job or login item"),
    ("rm-home", "HIGH", re.compile(r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+(?:\S+\s+)*?(?:~/?|\$HOME/?|\$\{HOME\}/?|/|/\*|\*)(?=\s|$|;|&)"),
     "rm -rf on home or root"),
    ("rm-var", "MEDIUM", re.compile(r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+[^\n;&|]*\$\{?\w+"),
     "rm -rf on a variable (an empty variable can widen the path)"),
    ("sudo", "MEDIUM", re.compile(r"(^|[;&|\s])sudo\s"), "uses sudo"),
    ("eval-var", "MEDIUM", re.compile(r"\beval\s+[\"']?\$"), "eval of a variable or command substitution"),
    ("read-ssh", "MEDIUM", re.compile(r"~/\.ssh|\$HOME/\.ssh|id_rsa|id_ed25519"), "touches SSH keys"),
    ("insecure-flag", "MEDIUM", re.compile(r"--trusted-host|--no-check-certificate|curl\s+[^\n]*\s-k\b|--insecure|--break-system-packages|NODE_TLS_REJECT_UNAUTHORIZED=0"),
     "turns off a safety check"),
    ("pip-url", "MEDIUM", re.compile(r"\bpip3?\s+install\b[^\n]*(git\+|https?://)"), "installs a package straight from a URL"),
    ("chmod-777", "MEDIUM", re.compile(r"\bchmod\s+(-R\s+)?0?777\b"), "chmod 777"),
    ("obf-b64", "MEDIUM", re.compile(r"[\"'][A-Za-z0-9+/]{120,}={0,2}[\"']"), "long base64-like string"),
    ("obf-hex", "MEDIUM", re.compile(r"(\\x[0-9a-fA-F]{2}){8,}|\$'(\\x[0-9a-fA-F]{2}){6,}"), "hex-escaped string"),
    ("obf-chr", "MEDIUM", re.compile(r"(chr\(\d+\)\s*[+,]\s*){5,}|join\(\s*chr\("), "string built from character codes"),
    ("secret-read", "LOW", SECRET, "reads an environment variable, key file or .env"),
]
RULE_IDS = {r[0] for r in RULES}


def classify_file(path):
    ext = os.path.splitext(path)[1].lower()
    try:
        with open(path, "rb") as f:
            head = f.read(8192)
    except OSError:
        return "unreadable", None
    for m, name in MAGIC.items():
        if head.startswith(m) and ext not in BIN_OK_EXT:
            return "binary-exec", name
    if b"\x00" in head:
        return ("binary-ok" if ext in BIN_OK_EXT else "binary-blob"), None
    return "text", None


def bump(sev, down=True):
    order = ["LOW", "MEDIUM", "HIGH"]
    return order[max(0, order.index(sev) - 1)] if down else sev


def scan_text(path, rel, kind):
    out = []
    in_doc = os.path.splitext(path)[1].lower() in DOC_EXT
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return out, False, False
    has_secret = has_send = False
    ignore_file = os.path.basename(path) in (".gitignore", ".dockerignore", ".npmignore", ".claudeignore")
    if ignore_file:
        return out, False, False  # ignore lists name secret files to keep them OUT; never a risk
    for n, line in enumerate(lines, 1):
        if len(line) > 4000:
            line = line[:4000]
        printed = bool(re.match(r"\s*(echo|printf)\b", line)) or line.lstrip().startswith("#")
        for rid, sev, rx, msg in RULES:
            if rx.search(line):
                note = ""
                if in_doc:
                    sev, note = bump(sev), " (in documentation, not run by the script itself)"
                elif printed and rid in ("sudo", "secret-read"):
                    sev, note = bump(sev), " (only printed or commented, not run)"
                if rid == "secret-read":
                    has_secret = True
                out.append({"file": rel, "line": n, "severity": sev, "rule": rid, "message": msg + note, "text": line.strip()[:140]})
        if NET.search(line):
            hosts = sorted(set(URL.findall(line)))
            sends = bool(SEND.search(line))
            has_send = has_send or sends
            bad = [h for h in hosts if h not in OK_HOSTS and not any(h.endswith("." + o) for o in OK_HOSTS)]
            piped = any(o["file"] == rel and o["line"] == n and o["rule"] in ("pipe-to-shell", "eval-download") for o in out)
            if piped:
                pass  # already HIGH
            else:
                sev = "MEDIUM" if (bad or sends) else "LOW"
                if in_doc:
                    sev = bump(sev)
                what = "network call to %s" % (", ".join(hosts) if hosts else "unknown host (URL built at run time)")
                if sends:
                    what += "; sends data out"
                out.append({"file": rel, "line": n, "severity": sev, "rule": "network", "message": what, "text": line.strip()[:140]})
    if has_secret and has_send and not in_doc:
        out.append({"file": rel, "line": 1, "severity": "HIGH", "rule": "exfil-pattern",
                    "message": "file reads secrets/keys and also sends data over the network", "text": ""})
    return out, has_secret, has_send


def scan_package_json(path, rel):
    out = []
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
        data = json.loads("\n".join(lines))
    except (OSError, ValueError):
        return out
    for hook in ("preinstall", "install", "postinstall", "prepare", "prepublish"):
        cmd = (data.get("scripts") or {}).get(hook)
        if not cmd:
            continue
        ln = next((i for i, l in enumerate(lines, 1) if '"%s"' % hook in l), 1)
        risky = re.search(r"curl|wget|node\s+-e|eval|base64|\bsh\b|bash|powershell", cmd)
        out.append({"file": rel, "line": ln, "severity": "HIGH" if risky else "MEDIUM", "rule": "npm-hook",
                    "message": "package.json %s hook runs automatically on npm install" % hook, "text": cmd[:140]})
    return out


def scan(folder):
    findings, files = [], 0
    for root, dirs, names in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for nme in sorted(names):
            p = os.path.join(root, nme)
            rel = os.path.relpath(p, folder)
            if os.path.islink(p):
                findings.append({"file": rel, "line": 1, "severity": "MEDIUM", "rule": "symlink",
                                 "message": "symbolic link (may point outside the folder)", "text": os.readlink(p)})
                continue
            files += 1
            kind, name = classify_file(p)
            if kind == "binary-exec":
                findings.append({"file": rel, "line": 1, "severity": "HIGH", "rule": "binary-exec",
                                 "message": "compiled executable (%s) cannot be reviewed as text" % name, "text": ""})
            elif kind == "binary-blob":
                findings.append({"file": rel, "line": 1, "severity": "MEDIUM", "rule": "binary-blob",
                                 "message": "binary file of unknown type", "text": ""})
            elif kind == "text":
                f, _, _ = scan_text(p, rel, kind)
                findings += f
                if nme == "package.json":
                    findings += scan_package_json(p, rel)
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["file"], f["line"]))
    return findings, files


def verdict(findings):
    s = {f["severity"] for f in findings}
    if "HIGH" in s:
        return "HIGH RISK: do not install or run anything until you have read the HIGH items"
    if "MEDIUM" in s:
        return "REVIEW: read the MEDIUM items before installing"
    return "LOW RISK: no HIGH or MEDIUM findings (static scan only, not a guarantee)"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not os.path.isdir(a.folder):
        print("ERROR: not a folder: " + a.folder, file=sys.stderr); sys.exit(2)
    findings, files = scan(a.folder)
    if a.json:
        print(json.dumps({"files": files, "verdict": verdict(findings), "findings": findings}, indent=2))
    else:
        counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("HIGH", "MEDIUM", "LOW")}
        print("RISK REPORT: %d files scanned, HIGH %d, MEDIUM %d, LOW %d" % (files, counts["HIGH"], counts["MEDIUM"], counts["LOW"]))
        for f in findings:
            print("%-6s %s:%d  [%s] %s" % (f["severity"], f["file"], f["line"], f["rule"], f["message"]))
            if f["text"]:
                print("         > " + f["text"])
        print("VERDICT: " + verdict(findings))
    sys.exit(1 if any(f["severity"] == "HIGH" for f in findings) else 0)


if __name__ == "__main__":
    main()
