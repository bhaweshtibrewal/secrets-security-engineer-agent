#!/usr/bin/env python3
"""Secrets Security Engineer Agent. Never prints a secret value.

  python3 secret_gate.py scan [PATH ...] [--staged] [--skip GLOB]   exit 1 on any hit
  python3 secret_gate.py config-check [ROOT] [--max-csv-rows N]     env files, ignore rule, placeholders, data files
  python3 secret_gate.py compare --a-env NAME --b-env NAME          prints MATCH or DIFFER
  python3 secret_gate.py compare --prompt                           hidden input for both values
  python3 secret_gate.py clipboard-check [--pending REGEX]          prints counts only

What it does not see: binary files, files over 2 MB, the skipped folders (.git, node_modules, virtual environments, dist,
build), the git history, a key split over lines or encoded, a key in a format with no rule and a pass phrase with spaces.
Standard library only. Exit codes: 0 clean, 1 problem found, 2 usage error or nothing could be read.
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
        r"(?i)(api[_-]?key|secret|token|passwd|password|pwd)\b\s*[:=]\s*[\"']?([^\s\"'#,;]{12,})")),
]
# Names the rule above does not reach: a word after it (SECRET_KEY, AWS_SECRET_ACCESS_KEY) and a quoted name (JSON).
NAME = (r"(?i)(?:api[_-]?key|access[_-]?key|private[_-]?key|encryption[_-]?key|signing[_-]?key|secret|token|passwd|"
        r"password|passphrase|pwd)(?:[_-]?(?:access|private|signing|encryption|shared)?[_-]?key(?:[_-]?base)?|"
        r"[_-]?(?:value|prod|production|live|dev|staging|test|\d+))?")
MORE_NAMES = [re.compile(NAME + r"[\"']?\]?\s*(?::=|=>|[:=])\s*[\"'`]([^\s\"'`]{12,})[\"'`]"),
              re.compile(NAME + r"\s*[:=]\s*(?=[^\s\"'#,;]*\d)([^\s\"'#,;`]{12,})")]
# A value read from somewhere else is not a secret: os.environ.get(...), process.env.X, settings.api.key[...]
CODE_VALUE = re.compile(r"(?i)^(?:(?:process|import\.meta)\.env\b|os\.(?:environ|getenv)\b|[a-z_]\w*(?:\.\w+)+[(\[]|"
                        r"(?:getenv|env|[a-z]+_[a-z_]+)\()")
PLACEHOLDER = re.compile(
    r"(?i)^(<.*>|\$\{.*\}|\{\{.*|\$[A-Z_]+|x{4,}|\*{4,}|"
    r".*(?<![a-z0-9])(example|changeme|change[-_]me|placeholder|dummy|your|redacted|sample|fake|todo|replace)(?![a-z0-9]).*|"
    r"(example|changeme|placeholder|dummy|your|redacted|sample|fake|todo|replace)[a-z]*|.*EXAMPLEKEY)$")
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
        seen = set()
        for rule, rx in RULES + [("generic-assignment", rx) for rx in MORE_NAMES]:
            for m in rx.finditer(line):
                if rule == "generic-assignment":
                    if m.start(m.lastindex) in seen or CODE_VALUE.match(m.group(m.lastindex)):
                        continue
                    seen.add(m.start(m.lastindex))
                value = m.group(m.lastindex or 0) if rule in GROUP_RULES else m.group(0)
                if rule in GROUP_RULES and (PLACEHOLDER.match(value) or value.lower() in WEAK_PLACEHOLDERS):
                    continue
                yield no, rule, mask(value)


def iter_files(paths, skip, left_out=None):
    """Every file below the paths. A skipped folder counts only below the given path. left_out gets what was not walked."""
    left_out = [] if left_out is None else left_out
    for base in paths:
        p = pathlib.Path(base)
        if p.is_file():
            yield p
            continue
        for folder, dirs, names in os.walk(p, onerror=lambda e: left_out.append(f"{e.filename} (no access)")):
            here = pathlib.Path(folder)
            for d in sorted(dirs):
                if d in SKIP_DIRS and d != ".git":
                    left_out.append(f"{here / d}/")
                elif d not in SKIP_DIRS and (here / d).is_symlink():
                    left_out.append(f"{here / d}/ (link to a folder)")
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(names):
                f = here / name
                if any(fnmatch.fnmatch(str(f), g) for g in skip):
                    left_out.append(f"{f} (--skip)")
                elif f.is_file():
                    yield f


def decode(data: bytes):
    """Text, or None for a binary or very large file. UTF-16 with a mark is text."""
    if len(data) > MAX_BYTES:
        return None
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if b"\0" in data[:4096]:
        return None
    return data.decode("utf-8-sig", "replace")


def read_text(f: pathlib.Path):
    try:
        if f.stat().st_size > MAX_BYTES:
            return None
        return decode(f.read_bytes())
    except OSError:
        return None


def staged_files():
    """(files with new content, number of deleted files). A renamed file counts as new content."""
    names = lambda kind: [os.fsdecode(n) for n in subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--no-renames", "-z", "--diff-filter=" + kind],
        capture_output=True, check=True).stdout.split(b"\0") if n]
    return names("ACMTUXB"), len(names("D"))


def staged_texts(names):
    """Yield (path, staged content) with None for a file that is not read, so a secret edited out of the working copy is still caught."""
    for name in names:
        got = subprocess.run(["git", "show", ":" + name], capture_output=True)
        yield name, decode(got.stdout) if got.returncode == 0 else None


def shorten(names):
    return ", ".join(names[:20]) + (f" and {len(names) - 20} more" if len(names) > 20 else "")


def cmd_scan(args, out) -> int:
    left_out = []
    if args.staged:
        try:
            names, deleted = staged_files()
        except (OSError, subprocess.CalledProcessError):
            print("scan --staged needs a git repo with git on the path", file=out)
            return 2
        if not names and not deleted:
            print("nothing is staged: nothing was checked", file=out)
            return 2
        if not names:
            print(f"only deleted files are staged ({deleted}): there is no new content to check", file=out)
            return 0
        items = staged_texts(names)
    else:
        paths = args.paths or ["."]
        absent = [p for p in paths if not pathlib.Path(p).exists()]
        if absent:
            print("no such file or folder: " + ", ".join(absent) + ". Nothing was checked", file=out)
            return 2
        items = ((f, read_text(f)) for f in iter_files(paths, args.skip or [], left_out))
    read = 0
    hits, unread = 0, []
    for f, text in items:
        if text is None:
            unread.append(str(f))
            continue
        read += 1
        for no, rule, masked in scan_text(text):
            hits += 1
            print(f"{f}:{no} | {rule} | {masked}", file=out)
    if read:
        print(f"{hits} hit(s)", file=out)
        print(f"read {read} file(s)", file=out)
    else:
        print("no file was read: this is not a clean result", file=out)
    if unread:
        print(f"not read (binary, over {MAX_BYTES // 1024 // 1024} MB or no access), {len(unread)} file(s): " + shorten(unread), file=out)
    if left_out:
        print(f"skipped, {len(left_out)}: " + shorten(left_out), file=out)
    if not hits and read:
        print("no known key shape found in the files read. This is not proof that there is no secret", file=out)
    if not read and not args.staged:
        return 2
    return 1 if hits else 0


def tracked_files(root: pathlib.Path):
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
        return [root / os.fsdecode(n) for n in out.split(b"\0") if n]
    except (OSError, subprocess.CalledProcessError):
        return list(iter_files([root], []))


def is_env_file(name: str) -> bool:
    name = name.lower()
    return (name.startswith(".env.") or name.endswith(".env")) and not is_env_example(name)


def is_env_example(name: str) -> bool:
    """.env.example, example.env, prod.example.env"""
    name = name.lower()
    return ".env" in name and (name.endswith(EXAMPLE_SUFFIXES) or bool(
        re.search(r"(?:^|[._-])(?:example|sample|template)[._-]", name)))


def cmd_config_check(args, out) -> int:
    root = pathlib.Path(args.root)
    if not root.is_dir():
        print(f"no such folder: {root}. Nothing was checked", file=out)
        return 2
    problems, warnings = [], []
    files = tracked_files(root)
    if not files:
        print(f"{root} holds no tracked file: nothing was checked", file=out)
        return 2
    for f in files:
        if is_env_file(f.name):
            problems.append(f"{f}: real env file is in the repo; remove it and rotate its keys")
        elif is_env_example(f.name) or (f.name.lower().endswith(EXAMPLE_SUFFIXES) and "config" in f.name.lower()):
            text = read_text(f)
            if text is None:
                warnings.append(f"{f}: example file could not be read, so its values were not checked")
                continue
            for no, line in enumerate(text.splitlines(), 1):
                if "=" not in line or line.lstrip().startswith("#"):
                    continue
                value = line.split("=", 1)[1].strip().strip("\"'")
                if len(value) >= 12 and not PLACEHOLDER.match(value):
                    problems.append(f"{f}:{no}: example value looks real ({mask(value)}); use a placeholder")
            for no, rule, masked in scan_text(text):
                if rule != "generic-assignment" or "=" not in text.splitlines()[no - 1]:
                    problems.append(f"{f}:{no}: {rule} in an example file ({masked})")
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
                warnings.append(f"{rel}: data file could not be read, so its rows were not counted")
            if rows > args.max_csv_rows:
                warnings.append(f"{rel}: tracked data file with {rows} rows; check it holds no personal data")
    ignore = root / ".gitignore"
    rules = [r.strip() for r in ignore.read_text(encoding="utf-8-sig", errors="replace").splitlines()] if ignore.is_file() else []
    covers = {pre + r for pre in ("", "/", "**/") for r in (".env", ".env*", "*.env")}
    last = next((r for r in reversed(rules) if r in covers or r.lstrip("!") in covers), "")
    if last not in covers:
        problems.append(f"{ignore}: no ignore rule for .env files")
    for p in problems:
        print(p, file=out)
    for w in warnings:
        print(f"warning: {w}", file=out)
    print(f"{len(problems)} problem(s), {len(warnings)} warning(s)", file=out)
    print(f"checked {len(files)} file(s) by name", file=out)
    return 1 if problems else 0


def digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).digest()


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
    if not a.strip() or not b.strip():
        print("one of the values is empty: nothing was compared", file=out)
        return 2
    same = hmac.compare_digest(digest(a), digest(b))
    trimmed = hmac.compare_digest(digest(a.strip()), digest(b.strip()))
    print("MATCH" if same else "DIFFER only by white space at the start or the end" if trimmed else "DIFFER", file=out)
    return 0 if same else 1


def read_clipboard():
    for cmd in (["pbpaste"], ["wl-paste", "-n"], ["xclip", "-selection", "clipboard", "-o"],
                ["powershell", "-NoProfile", "-Command", "Get-Clipboard"]):
        if shutil.which(cmd[0]):
            try:
                got = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=5)
                return got.stdout if got.returncode == 0 else None
            except (OSError, subprocess.SubprocessError):
                return None
    return None


def cmd_clipboard(args, out, reader=read_clipboard) -> int:
    try:
        re.compile(args.pending or "")
    except re.error as exc:
        print(f"--pending is not a valid pattern: {exc}", file=out)
        return 2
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
