# safe-install

People paste "install this skill" commands from strangers. This skill reads the code first, tells you what it does, and checks that the install steps can work on your machine.

## What it does

1. Risk report (`scripts/audit.py`): scans every file without running it. Findings are HIGH, MEDIUM or LOW with `file:line`.
2. Compatibility (`scripts/compat.py`): reads OS, CPU, Python, and which of brew, apt-get, nvidia-smi, uv are present. Flags `apt-get` on a Mac, CUDA wheels without a GPU, a Python version the repo does not support, and PyTorch on an Intel Mac. Proposes adapted commands (`uv venv --python 3.12`, pins, CPU builds).
3. Plan and install (`scripts/safe_install.py`): prints the plan. Runs the adapted steps only with `--apply`, refuses if there is a HIGH finding, and copies into a skills folder only with `--apply --target`.

## Install

```bash
git clone https://github.com/umerdarazkha-debug/safe-install ~/.claude/skills/safe-install
```

Copy to `~/.claude/skills/safe-install/`. Python 3.9+ standard library only. Install steps use `uv` if you have it.

## Use

Ask Claude: "Is github.com/someone/skill safe? Check it, then install it." Or run `python3 scripts/safe_install.py FOLDER`.

## Limits

A regex scan can miss things. Read the findings and the code. Some compatibility rules are unverified and say so in `references/compat-rules.json`.

## Tests

`bash tests/run.sh`. Fixtures are fake: a malicious-looking installer (never executed), a clean skill, and a torch/CUDA requirements repo. A fake `uv` records calls so tests can check that nothing runs without `--apply`.

## Who made this

Built by [Umer Daraz Khan](https://umerdarazkha-debug.github.io/), an SEO and AI search consultant. More free tools are on [my site](https://umerdarazkha-debug.github.io/#tools).

## License

MIT
