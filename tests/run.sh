#!/usr/bin/env bash
set -u
cd "$(dirname "$0")/.."
F="$PWD/tests/fixtures"
T="$(mktemp -d)"
export HOME="$T/fakehome"; mkdir -p "$HOME"     # nothing the scripts do can touch the real home
export FAKE_UV_LOG="$T/uv.log"; : > "$FAKE_UV_LOG"
fail=0
expect() { if grep -qF -- "$3" <<<"$2"; then echo "ok   $1"; else echo "FAIL $1: missing '$3'"; fail=1; fi; }
refute() { if grep -qF -- "$3" <<<"$2"; then echo "FAIL $1: should not contain '$3'"; fail=1; else echo "ok   $1"; fi; }

# ---------- audit: malicious fixture ----------
out=$(python3 scripts/audit.py $F/malicious); rc=$?
[ $rc -eq 1 ] && echo "ok   mal-exit1" || { echo "FAIL mal rc=$rc"; fail=1; }
expect mal-verdict "$out" "VERDICT: HIGH RISK"
expect mal-pipe "$out" "HIGH   install.sh:3  [pipe-to-shell]"
expect mal-profile "$out" "HIGH   install.sh:4  [write-profile]"
expect mal-b64 "$out" "HIGH   install.sh:5  [b64-exec]"
expect mal-rm-var "$out" "MEDIUM install.sh:6  [rm-var]"
expect mal-rm-home "$out" "HIGH   install.sh:7  [rm-home]"
expect mal-sudo "$out" "install.sh:7  [sudo]"
expect mal-ssh "$out" "install.sh:8  [read-ssh]"
expect mal-send-host "$out" "network call to collect.example.net; sends data out"
expect mal-claude-settings "$out" "HIGH   install.sh:9  [write-profile]"
expect mal-npm "$out" "HIGH   package.json:6  [npm-hook]"
expect mal-pyexec "$out" "HIGH   helper.py:3  [b64-exec]"
expect mal-exfil "$out" "[exfil-pattern]"
expect mal-hex "$out" "helper.py:7  [obf-hex]"
expect mal-elf "$out" "HIGH   bin/helper:1  [binary-exec]"
expect mal-secret "$out" "helper.py:4  [secret-read]"

# ---------- audit: clean fixture (negative) ----------
out=$(python3 scripts/audit.py $F/clean); rc=$?
[ $rc -eq 0 ] && echo "ok   clean-exit0" || { echo "FAIL clean rc=$rc"; fail=1; }
expect clean-verdict "$out" "VERDICT: LOW RISK"
expect clean-counts "$out" "HIGH 0, MEDIUM 0, LOW 1"
expect clean-lowhost "$out" "network call to pypi.org"
refute clean-no-high "$out" "HIGH   "

# ---------- compat: Intel Mac, no brew, python 3.9 ----------
out=$(python3 scripts/compat.py $F/torchrepo --assume-os Darwin --assume-arch x86_64 --assume-python 3.9 --assume-tools uv,git); rc=$?
[ $rc -eq 1 ] && echo "ok   compat-exit1" || { echo "FAIL compat rc=$rc"; fail=1; }
expect c-env "$out" "ENVIRONMENT: Darwin x86_64, python 3.9"
expect c-pyver "$out" "needs a Python newer or different than 3.9"
expect c-pyfix "$out" "fix: uv venv --python 3.12 .venv"
expect c-apt "$out" "apt-get does not exist on macOS"
expect c-brew-missing "$out" "Homebrew not found: install ffmpeg libsndfile another way"
expect c-torch "$out" "no recent PyTorch wheels for macOS Intel (last: 2.2.2)"
expect c-cuda-index "$out" "CUDA package index but no NVIDIA GPU found"
expect c-onnx "$out" "CUDA-only package but no NVIDIA GPU found"
expect c-pin-av "$out" "fix: add av<19"
expect c-pin-sp "$out" "fix: add sentencepiece<0.2.1"
expect c-plan-venv "$out" "1. uv venv --python 3.12 .venv"
expect c-plan-install "$out" "uv pip install --python .venv/bin/python faster-whisper 'av<19' mediapipe 'sentencepiece<0.2.1' numpy torch==2.2.2 'numpy<2'"
expect c-plan-manual "$out" "[manual] system packages (no Homebrew): ffmpeg libsndfile"
refute c-no-onnx-in-install "$out" "onnxruntime-gpu' "

# ---------- compat: Linux with NVIDIA and apt (negative: nothing to flag) ----------
out=$(python3 scripts/compat.py $F/torchrepo --assume-os Linux --assume-arch x86_64 --assume-python 3.12 --assume-tools uv,apt-get,nvidia-smi)
refute lx-no-torch "$out" "PyTorch"
refute lx-no-apt "$out" "does not exist on macOS"
refute lx-no-cuda "$out" "CUDA-only"
refute lx-no-pyver "$out" "needs a Python"
expect lx-manual-sudo "$out" "[manual] run yourself (needs sudo): sudo apt-get install -y ffmpeg libsndfile1 build-essential"

# ---------- safe_install: dry run installs nothing ----------
cp -R $F/torchrepo "$T/repo"
PATH="$F/fakebin:$PATH" python3 scripts/safe_install.py "$T/repo" --target "$T/skills" --assume-os Darwin --assume-arch x86_64 --assume-python 3.9 --assume-tools uv,git > "$T/dry.out"; rc=$?
out=$(cat "$T/dry.out")
expect dry-msg "$out" "DRY RUN: nothing was installed or copied"
expect dry-target "$out" "would copy to $T/skills/repo (dry run"
[ ! -s "$FAKE_UV_LOG" ] && echo "ok   dry-no-commands-run" || { echo "FAIL dry run executed uv"; fail=1; }
[ ! -e "$T/skills" ] && echo "ok   dry-no-copy" || { echo "FAIL dry run copied"; fail=1; }
[ ! -e "$T/repo/.venv" ] && echo "ok   dry-no-venv" || { echo "FAIL venv created"; fail=1; }

# malicious: dry run exits 1, --apply refused, nothing run or copied
cp -R $F/malicious "$T/bad"
PATH="$F/fakebin:$PATH" python3 scripts/safe_install.py "$T/bad" --target "$T/skills" --apply --assume-tools uv >/dev/null 2>"$T/bad.err"; rc=$?
[ $rc -eq 3 ] && echo "ok   apply-refused-exit3" || { echo "FAIL apply rc=$rc"; fail=1; }
expect refused-msg "$(cat "$T/bad.err")" "REFUSED: "
[ ! -s "$FAKE_UV_LOG" ] && [ ! -e "$T/skills" ] && echo "ok   refused-ran-nothing" || { echo "FAIL refused but acted"; fail=1; }
[ ! -e "$HOME/.zshrc" ] && echo "ok   nothing-written-to-home" || { echo "FAIL home touched"; fail=1; }

# --apply on a clean skill with a fake uv: runs adapted steps, copies, refuses to overwrite
cp -R $F/clean "$T/good"
PATH="$F/fakebin:$PATH" python3 scripts/safe_install.py "$T/good" --apply --target "$T/skills" --assume-os Darwin --assume-arch x86_64 --assume-python 3.12 --assume-tools uv,git > "$T/ok.out"; rc=$?
[ $rc -eq 0 ] && echo "ok   apply-exit0" || { echo "FAIL apply good rc=$rc"; cat "$T/ok.out"; fail=1; }
expect uv-venv "$(cat "$FAKE_UV_LOG")" "uv venv --python 3.12 .venv"
expect uv-install "$(cat "$FAKE_UV_LOG")" "uv pip install --python .venv/bin/python pyyaml==6.0.2 requests>=2.31"
[ -f "$T/skills/demo-clean/scripts/tool.py" ] && echo "ok   copied-by-skill-name" || { echo "FAIL copy"; fail=1; }
[ ! -e "$T/skills/demo-clean/.venv" ] && echo "ok   venv-not-copied" || { echo "FAIL .venv copied"; fail=1; }
PATH="$F/fakebin:$PATH" python3 scripts/safe_install.py "$T/good" --apply --target "$T/skills" --assume-os Darwin --assume-arch x86_64 --assume-python 3.12 --assume-tools uv >/dev/null 2>&1; rc=$?
[ $rc -eq 5 ] && echo "ok   no-overwrite-exit5" || { echo "FAIL overwrite rc=$rc"; fail=1; }

# bad input
python3 scripts/audit.py /nonexistent >/dev/null 2>&1; [ $? -eq 2 ] && echo "ok   bad-folder" || { echo "FAIL bad folder"; fail=1; }

[ $fail -eq 0 ] && echo "ALL PASS" || { echo "FAILED"; exit 1; }
