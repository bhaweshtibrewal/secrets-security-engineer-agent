#!/usr/bin/env python3
"""Secrets Security Engineer Agent. Never prints a secret value.

  python3 secret_gate.py scan [PATH ...] [--staged] [--skip GLOB]   exit 1 on any hit
  python3 secret_gate.py config-check [ROOT] [--max-csv-rows N]     env files, ignore rule, placeholders, data files
  python3 secret_gate.py compare --a-env NAME --b-env NAME          prints MATCH or DIFFER
  python3 secret_gate.py compare --prompt                           hidden input for both values
  python3 secret_gate.py clipboard-check [--pending REGEX]          prints counts only

Standard library only. Exit codes: 0 clean, 1 problem found, 2 usage error.
"""
from __future__ import annotations

import argparse
import fnmatch
import getpass
import hashlib
import hmac
import os
import pathlib
import re
import shutil
import subprocess
import sys

DASHES = "-" * 5
RULES = [
    ("aws-access-key-id", re.compile(r"\b(" + "AK" + "IA" + r"|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("stripe-live-key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}")),
    ("google-api-key", re.compile(r"\b" + "AI" + r"za[0-9A-Za-z_\-]{35}")),
    ("private-key", re.compile(DASHES + r"BEGIN [A-Z ]*PRIVATE KEY" + DASHES)),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    # Prefixes are split into pieces so this file never holds a full key shape.
    ("anthropic-api-key", re.compile(r"\b" + "sk-" + "ant-" + r"[A-Za-z0-9_-]{32,}")),
    ("openai-api-key", re.compile(r"\b" + "sk-" + r"(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}" + "T3Blbk" + "FJ" + r"[A-Za-z0-9_-]{20,}"
                                  r"|\b" + "sk-" + "proj-" + r"[A-Za-z0-9_-]{40,}")),
    ("huggingface-token", re.compile(r"\b" + "hf" + "_" + r"[A-Za-z0-9]{34,}\b")),
    ("groq-api-key", re.compile(r"\b" + "gs" + "k_" + r"[A-Za-z0-9]{48,}\b")),
    ("npm-token", re.compile(r"\b" + "np" + "m_" + r"[A-Za-z0-9]{36}\b")),
    ("pypi-token", re.compile(r"\b" + "py" + "pi-" + "AgEIcHlwaS5vcmc" + r"[A-Za-z0-9_-]{50,}")),
    ("sendgrid-api-key", re.compile(r"\b" + "S" + "G\\." + r"[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("mailgun-api-key", re.compile(r"\b" + "ke" + "y-" + r"[0-9a-f]{32}\b")),
    ("twilio-api-key", re.compile(r"\b" + "S" + "K" + r"[0-9a-f]{32}\b")),
    ("telegram-bot-token", re.compile(r"\b\d{8,10}:" + "AA" + r"[A-Za-z0-9_-]{33}\b")),
    ("database-url-password", re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://[^:/\s@]+:([^@\s/]+)@")),
    ("generic-assignment", re.compile(
        r"(?i)\b[\w.-]*(api[_-]?key|secret|token|passwd|password|pwd)\b\s*[:=]\s*[\"']?([^\s\"'#,;]{12,})")),
]
PLACEHOLDER = re.compile(
    r"(?i)^(<.*>|\$\{.*\}|\$[A-Z_]+|x{4,}|\*{4,}|.*(example|changeme|change-me|placeholder|dummy|your[-_]?|"
    r"redacted|sample|fake|todo|replace).*)$")
GROUP_RULES = {"generic-assignment", "database-url-password"}
WEAK_PLACEHOLDERS = {"pass", "password", "passwd", "pwd", "secret", "user", "admin", "root", "postgres"}
DATA_DIRS = {"exports", "export", "raw", "dumps", "dump", "crm-exports", "data-pulls"}
DATA_SUFFIXES = (".csv", ".tsv", ".xlsx", ".jsonl", ".parquet")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist")
MAX_BYTES = 2 * 1024 * 1024


def mask(value: str) -> str:
    return value[:4] + "****" if len(value) > 4 else "****"


def scan_text(text: str):
    """Yield (line number, rule, masked value) for each hit."""
    for no, line in enumerate(text.splitlines(), 1):
        for rule, rx in RULES:
            for m in rx.finditer(line):
                value = m.group(m.lastindex or 0) if rule in GROUP_RULES else m.group(0)
                if rule in GROUP_RULES and (PLACEHOLDER.match(value) or value.lower() in WEAK_PLACEHOLDERS):
                    continue
                yield no, rule, mask(value)


def iter_files(paths, skip):
    for base in paths:
        p = pathlib.Path(base)
        items = [p] if p.is_file() else (f for f in p.rglob("*") if f.is_file())
        for f in items:
            if SKIP_DIRS.intersection(f.parts) or any(fnmatch.fnmatch(str(f), g) for g in skip):
                continue
            yield f


def read_text(f: pathlib.Path):
    try:
        if f.stat().st_size > MAX_BYTES:
            return None
        data = f.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:4096]:
        return None
    return data.decode("utf-8", "replace")


def staged_files():
    out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
                         capture_output=True, text=True, check=True).stdout
    return [ln for ln in out.splitlines() if ln]


def staged_texts():
    """Yield (path, staged content) with None for a file that is not read, so a secret edited out of the working copy is still caught."""
    for name in staged_files():
        data = subprocess.run(["git", "show", ":" + name], capture_output=True, check=True).stdout
        if b"\0" in data[:4096] or len(data) > MAX_BYTES:
            yield name, None
            continue
        yield name, data.decode("utf-8", "replace")


def cmd_scan(args, out) -> int:
    if args.staged:
        try:
            items = list(staged_texts())
        except (OSError, subprocess.CalledProcessError):
            print("scan --staged needs a git repo with git on the path", file=out)
            return 2
    else:
        items = ((f, read_text(f)) for f in iter_files(args.paths or ["."], args.skip or []))
    hits, unread = 0, []
    for f, text in items:
        if text is None:
            unread.append(str(f))
            continue
        for no, rule, masked in scan_text(text):
            hits += 1
            print(f"{f}:{no} | {rule} | {masked}", file=out)
    print(f"{hits} hit(s)", file=out)
    if unread:
        more = f" and {len(unread) - 20} more" if len(unread) > 20 else ""
        print(f"not read (binary, over {MAX_BYTES // 1024 // 1024} MB or no access), {len(unread)} file(s): " + ", ".join(unread[:20]) + more, file=out)
    if not hits:
        print("no known key shape found in the files read. This is not proof that there is no secret", file=out)
    return 1 if hits else 0


def tracked_files(root: pathlib.Path):
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True, text=True, check=True).stdout
        return [root / ln for ln in out.splitlines() if ln]
    except (OSError, subprocess.CalledProcessError):
        return list(iter_files([root], []))


def is_env_file(name: str) -> bool:
    return name == ".env" or (name.startswith(".env.") and not name.endswith(EXAMPLE_SUFFIXES))


def cmd_config_check(args, out) -> int:
    root = pathlib.Path(args.root)
    problems = []
    files = tracked_files(root)
    for f in files:
        if is_env_file(f.name):
            problems.append(f"{f}: real env file is in the repo; remove it and rotate its keys")
        elif f.name.endswith(EXAMPLE_SUFFIXES) and (".env" in f.name or "config" in f.name.lower()):
            text = read_text(f) or ""
            for no, line in enumerate(text.splitlines(), 1):
                if "=" not in line or line.lstrip().startswith("#"):
                    continue
                value = line.split("=", 1)[1].strip().strip("\"'")
                if len(value) >= 12 and not PLACEHOLDER.match(value):
                    problems.append(f"{f}:{no}: example value looks real ({mask(value)}); use a placeholder")
            for no, rule, masked in scan_text(text):
                if rule != "generic-assignment":
                    problems.append(f"{f}:{no}: {rule} in an example file ({masked})")
    warnings = []
    for f in files:
        rel = f.relative_to(root) if f.is_absolute() and root in f.parents else f
        parts = {p.lower() for p in pathlib.PurePath(rel).parts[:-1]}
        if parts & DATA_DIRS:
            warnings.append(f"{rel}: tracked file in a data folder; raw data belongs in a git-ignored folder")
        elif f.name.lower().endswith(DATA_SUFFIXES[:2]) and f.is_file():
            try:
                with open(f, encoding="utf-8", errors="ignore") as fh:
                    rows = sum(1 for _ in fh)
            except OSError:
                rows = 0
            if rows > args.max_csv_rows:
                warnings.append(f"{rel}: tracked data file with {rows} rows; check it holds no personal data")
    ignore = root / ".gitignore"
    rules = ignore.read_text(encoding="utf-8").splitlines() if ignore.is_file() else []
    if not any(r.strip() in (".env", ".env*", ".env.*", "*.env", ".env.local") for r in rules):
        problems.append(f"{ignore}: no ignore rule for .env files")
    for p in problems:
        print(p, file=out)
    for w in warnings:
        print(f"warning: {w}", file=out)
    print(f"{len(problems)} problem(s), {len(warnings)} warning(s)", file=out)
    return 1 if problems else 0


def digest(value: str) -> bytes:
    return hashlib.sha256(value.strip().encode("utf-8")).digest()


def cmd_compare(args, out, ask=getpass.getpass, env=os.environ) -> int:
    if args.prompt:
        a, b = ask("first value (hidden): "), ask("second value (hidden): ")
    elif args.a_env and args.b_env:
        missing = [n for n in (args.a_env, args.b_env) if not env.get(n)]
        if missing:
            print(f"empty or unset: {', '.join(missing)}", file=out)
            return 2
        a, b = env[args.a_env], env[args.b_env]
    else:
        print("give --prompt or both --a-env and --b-env", file=out)
        return 2
    same = hmac.compare_digest(digest(a), digest(b))
    print("MATCH" if same else "DIFFER", file=out)
    return 0 if same else 1


def read_clipboard():
    for cmd in (["pbpaste"], ["wl-paste", "-n"], ["xclip", "-selection", "clipboard", "-o"],
                ["powershell", "-NoProfile", "-Command", "Get-Clipboard"]):
        if shutil.which(cmd[0]):
            try:
                return subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
            except (OSError, subprocess.SubprocessError):
                return None
    return None


def cmd_clipboard(args, out, reader=read_clipboard) -> int:
    text = reader()
    if text is None:
        print("clipboard: not readable on this system", file=out)
        return 2
    lines = text.splitlines()
    pending = sum(1 for ln in lines if re.search(args.pending, ln)) if args.pending else 0
    secretish = sum(1 for _ in scan_text(text))
    print(f"clipboard: {len(lines)} line(s), {pending} pending match(es), {secretish} secret-shaped", file=out)
    if secretish:
        print("clipboard holds a secret-shaped value: clear it after use", file=out)
    return 1 if (pending or secretish) else 0


def build_parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("paths", nargs="*")
    s.add_argument("--staged", action="store_true")
    s.add_argument("--skip", action="append")
    c = sub.add_parser("config-check")
    c.add_argument("root", nargs="?", default=".")
    c.add_argument("--max-csv-rows", type=int, default=200, help="warn on a tracked CSV or TSV longer than this")
    m = sub.add_parser("compare")
    m.add_argument("--a-env")
    m.add_argument("--b-env")
    m.add_argument("--prompt", action="store_true")
    k = sub.add_parser("clipboard-check")
    k.add_argument("--pending", help="regex for a line you must not overwrite (for example a waiting command)")
    return p


# Self-setup: project facts from .crew/ (a flag you type wins, then the saved key, then the built-in default).
CREW_SLUG = "secrets-security-engineer-agent"
CREW_KEYS = {'max_tracked_csv_rows': ('--max-csv-rows', 'config-check')}


def _read_crew_keys(path):
    """Read `key: value` lines above the first `## ` heading of a .crew/ file. Missing file: no keys."""
    import re as _re
    keys = {}
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return keys
    for line in text.splitlines():
        if line.startswith("## "):
            break
        m = _re.match(r"^\s*(?:[-*]\s+)?([A-Za-z0-9_]+):\s*(.+?)\s*$", line)
        if m:
            keys[m.group(1).lower()] = m.group(2)
    return keys


def _with_crew_profile(argv):
    """Take out --profile PATH (default .crew/profile.md) and fill flags the user did not type from the saved keys."""
    import os as _os
    path, rest, i = _os.path.join(".crew", "profile.md"), [], 0
    while i < len(argv):
        a = argv[i]
        if a == "--profile" and i + 1 < len(argv):
            path, i = argv[i + 1], i + 2
            continue
        if a.startswith("--profile="):
            path, i = a.split("=", 1)[1], i + 1
            continue
        rest.append(a)
        i += 1
    keys = _read_crew_keys(path)
    keys.update(_read_crew_keys(_os.path.join(_os.path.dirname(path) or ".", CREW_SLUG + ".md")))
    for key, (flag, sub) in CREW_KEYS.items():
        if key not in keys or (sub and sub not in rest) or "-h" in rest or "--help" in rest:
            continue
        if any(x == flag or x.startswith(flag + "=") for x in rest):
            continue
        rest += [flag, keys[key]]
    return rest


def main(argv=None, out=sys.stdout) -> int:
    argv = _with_crew_profile(sys.argv[1:] if argv is None else list(argv))
    args = build_parser().parse_args(argv)
    if args.cmd == "scan":
        return cmd_scan(args, out)
    if args.cmd == "config-check":
        return cmd_config_check(args, out)
    if args.cmd == "compare":
        return cmd_compare(args, out)
    return cmd_clipboard(args, out)


if __name__ == "__main__":
    sys.exit(main())
