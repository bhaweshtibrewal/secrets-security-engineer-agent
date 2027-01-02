import argparse
import io
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "skills/secrets-security-engineer-agent/scripts"))
import secret_gate as sg  # noqa: E402

# Fake secrets are built from pieces so this file never holds a full secret shape.
FAKE_AWS = "AK" + "IA" + "Q7" * 8
FAKE_GH = "gh" + "p_" + "a1B2" * 9
FAKE_VALUE = "s3cr" + "Zq9" * 6


def run(argv):
    buf = io.StringIO()
    return sg.main(argv, out=buf), buf.getvalue()


def tmpdir_with(files):
    d = pathlib.Path(tempfile.mkdtemp())
    for name, text in files.items():
        (d / name).write_text(text, encoding="utf-8")
    return d


def test_scan_finds_and_masks():
    d = tmpdir_with({"app.py": f"KEY = '{FAKE_AWS}'\ntok = '{FAKE_GH}'\n"})
    code, text = run(["scan", str(d)])
    assert code == 1
    assert "aws-access-key-id" in text and "github-token" in text
    assert FAKE_AWS not in text and FAKE_GH not in text and "AKIA****" in text


def test_scan_clean_tree_passes():
    d = tmpdir_with({"app.py": "print('hello')\n"})
    assert run(["scan", str(d)])[0] == 0


def test_placeholders_skipped():
    d = tmpdir_with({"settings.py": "api_key = 'your-key-here-please'\npassword = '${DB_PASSWORD_VALUE}'\n"})
    assert run(["scan", str(d)])[0] == 0


def test_generic_assignment_caught():
    d = tmpdir_with({"conf.ini": f"secret = {FAKE_VALUE}\n"})
    code, text = run(["scan", str(d)])
    assert code == 1 and "generic-assignment" in text and FAKE_VALUE not in text


def test_private_key_header_caught():
    header = "-" * 5 + "BEGIN RSA " + "PRIVATE KEY" + "-" * 5
    assert [h[1] for h in sg.scan_text(header)] == ["private-key"]


def test_config_check_flags_env_and_missing_ignore():
    d = tmpdir_with({".env": "A=1\n", ".env.example": "API_KEY=your-key-here\n"})
    code, text = run(["config-check", str(d)])
    assert code == 1 and "real env file" in text and "no ignore rule" in text


def test_config_check_flags_real_value_in_example():
    d = tmpdir_with({".env.example": f"API_KEY={FAKE_VALUE}\n", ".gitignore": ".env\n"})
    code, text = run(["config-check", str(d)])
    assert code == 1 and "looks real" in text and FAKE_VALUE not in text


def test_config_check_clean():
    d = tmpdir_with({".env.example": "API_KEY=your-key-here\n", ".gitignore": ".env*\n"})
    assert run(["config-check", str(d)])[0] == 0


def test_compare_env_match_and_differ_never_prints():
    ns = argparse.Namespace(prompt=False, a_env="A", b_env="B")
    buf = io.StringIO()
    assert sg.cmd_compare(ns, buf, env={"A": FAKE_VALUE, "B": FAKE_VALUE}) == 0
    assert buf.getvalue().strip() == "MATCH"
    buf = io.StringIO()
    assert sg.cmd_compare(ns, buf, env={"A": FAKE_VALUE, "B": "other-value-1234"}) == 1
    assert buf.getvalue().strip() == "DIFFER" and FAKE_VALUE not in buf.getvalue()


def test_compare_prompt_uses_hidden_input():
    ns = argparse.Namespace(prompt=True, a_env=None, b_env=None)
    buf = io.StringIO()
    assert sg.cmd_compare(ns, buf, ask=lambda _: FAKE_VALUE) == 0


def test_clipboard_counts_only():
    ns = argparse.Namespace(pending=r"^! ")
    buf = io.StringIO()
    code = sg.cmd_clipboard(ns, buf, reader=lambda: f"! run-this\ntoken={FAKE_VALUE}\n")
    out = buf.getvalue()
    assert code == 1 and "1 pending" in out and "1 secret-shaped" in out
    assert FAKE_VALUE not in out and "run-this" not in out


def test_clipboard_unreadable():
    ns = argparse.Namespace(pending=None)
    assert sg.cmd_clipboard(ns, io.StringIO(), reader=lambda: None) == 2


def test_staged_scan_reads_index_not_working_copy():
    import os
    import subprocess
    d = pathlib.Path(tempfile.mkdtemp())
    git = lambda *a: subprocess.run(["git", "-C", str(d), *a], check=True, capture_output=True)
    git("init", "-q")
    (d / "app.py").write_text(f"k = '{FAKE_AWS}'\n", encoding="utf-8")
    git("add", "app.py")
    (d / "app.py").write_text("k = 'clean'\n", encoding="utf-8")
    old = os.getcwd()
    os.chdir(d)
    try:
        code, text = run(["scan", "--staged"])
    finally:
        os.chdir(old)
    assert code == 1 and "aws-access-key-id" in text and FAKE_AWS not in text


# New rules: every fake value is built from pieces.
def _hits(text):
    return [h[1] for h in sg.scan_text(text)]


def test_ai_provider_keys_caught():
    anth = "sk-" + "ant-" + "api03-" + "Ab9_" * 10
    hf = "hf" + "_" + "Qw3r" * 9
    groq = "gs" + "k_" + "Zx8c" * 13
    assert _hits(f"k = '{anth}'") [:1] == ["anthropic-api-key"]
    assert "huggingface-token" in _hits(hf)
    assert "groq-api-key" in _hits(groq)


def test_package_tokens_caught():
    npm = "np" + "m_" + "a1B2c3" * 6
    pypi = "py" + "pi-" + "AgEIcHlwaS5vcmc" + "Ab3_" * 14
    assert "npm-token" in _hits(npm)
    assert "pypi-token" in _hits(pypi)


def test_messaging_keys_caught():
    sendgrid = "S" + "G." + "a" * 22 + "." + "b" * 43
    mailgun = "ke" + "y-" + "0f" * 16
    telegram = "123456789:" + "AA" + "h" * 33
    assert "sendgrid-api-key" in _hits(sendgrid)
    assert "mailgun-api-key" in _hits(mailgun)
    assert "telegram-bot-token" in _hits(telegram)


def test_database_url_password_caught_and_masked():
    pw = "Tr" + "9xQ" * 4
    url = "postgres" + "://app:" + pw + "@db.internal:5432/main"
    code, text = run(["scan", str(tmpdir_with({"settings.py": f"DB = '{url}'\n"}))])
    assert code == 1 and "database-url-password" in text and pw not in text


def test_database_url_placeholders_skipped():
    assert _hits("postgres" + "://user:password@localhost/db") == []
    assert _hits("postgres" + "://user:${DB_PASS}@localhost/db") == []


def test_config_check_warns_on_data_folder():
    d = tmpdir_with({".gitignore": ".env\n"})
    (d / "exports").mkdir()
    (d / "exports" / "leads.csv").write_text("id,city\n1,x\n", encoding="utf-8")
    (d / "big.csv").write_text("n\n" + "1\n" * 300, encoding="utf-8")
    code, text = run(["config-check", str(d)])
    assert code == 0
    assert "data folder" in text and "300" not in text.split("big.csv")[0]
    assert "big.csv" in text and "warning(s)" in text

def test_scan_says_what_it_did_not_read():
    import importlib.util
    import io, types
    script = next(pathlib.Path(__file__).resolve().parents[1].glob("skills/*/scripts/secret_gate.py"))
    spec = importlib.util.spec_from_file_location("secret_gate_unread", script)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / "a.txt").write_text("hello\n", encoding="utf-8")
        (root / "photo.bin").write_bytes(b"\0\1\2")
        (root / "big.txt").write_text("x" * (gate.MAX_BYTES + 1), encoding="utf-8")
        out = io.StringIO()
        assert gate.cmd_scan(types.SimpleNamespace(staged=False, paths=[tmp], skip=[]), out) == 0
        text = out.getvalue()
        assert "2 file(s)" in text and "photo.bin" in text and "big.txt" in text and "not proof" in text, text


# Mistakes found on 2026-12-31: the gate said "0 hit(s)" when it had read nothing or could not see the key.
def _repo(files):
    import subprocess
    d = pathlib.Path(tempfile.mkdtemp())
    git = lambda *a: subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t", *a], check=True, capture_output=True)
    git("init", "-q")
    for name, text in files.items():
        (d / name).parent.mkdir(parents=True, exist_ok=True)
        (d / name).write_text(text, encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "start", "--no-verify")
    return d, git


def _staged(d):
    import os
    old = os.getcwd()
    os.chdir(d)
    try:
        return run(["scan", "--staged"])
    finally:
        os.chdir(old)


def test_a_renamed_file_with_a_new_key_is_caught():
    d, git = _repo({"old.py": "line = 1\n" * 40})
    git("mv", "old.py", "new.py")
    (d / "new.py").write_text("line = 1\n" * 40 + f"k = '{FAKE_GH}'\n", encoding="utf-8")
    git("add", "-A")
    code, text = _staged(d)
    assert code == 1 and "new.py:41" in text, text


def test_staged_name_with_an_accent_or_a_space_is_read():
    d, git = _repo({"a.txt": "x\n"})
    for name in ("caf\u00e9.py", "two words.py", "q\"q.py"):
        (d / name).write_text(f"k = '{FAKE_GH}'\n", encoding="utf-8")
    git("add", "-A")
    code, text = _staged(d)
    assert code == 1 and text.count("github-token") == 3, text


def test_nothing_staged_is_not_a_clean_result():
    d, git = _repo({"a.txt": "x\n", "b.txt": "y\n"})
    code, text = _staged(d)
    assert code == 2 and "nothing is staged" in text and "hit(s)" not in text
    git("rm", "-q", "b.txt")
    code, text = _staged(d)
    assert code == 0 and "only deleted files" in text


def test_missing_path_and_empty_folder_are_exit_2():
    d = tmpdir_with({})
    for argv in (["scan", str(d / "typo")], ["scan", str(d)], ["config-check", str(d / "typo")], ["config-check", str(d)]):
        code, text = run(argv)
        assert code == 2 and "0 hit" not in text and "0 problem" not in text, (argv, text)
    d = tmpdir_with({"a.py": "x = 1\n"})
    assert run(["scan", str(d), "--skip", "*"])[0] == 2


def test_a_parent_folder_named_build_is_scanned_and_a_build_folder_below_is_named():
    base = pathlib.Path(tempfile.mkdtemp()) / "build" / "app"
    (base / "dist").mkdir(parents=True)
    (base / "a.py").write_text(f"k = '{FAKE_GH}'\n", encoding="utf-8")
    (base / "dist" / "b.py").write_text(f"k = '{FAKE_GH}'\n", encoding="utf-8")
    code, text = run(["scan", str(base)])
    assert code == 1 and text.count("github-token") == 1 and "read 1 file(s)" in text
    assert "skipped, 1:" in text and "dist" in text
    assert run(["scan", str(base / "dist")])[0] == 1


def test_common_key_names_are_caught_once():
    v = "Zq9x" * 10
    for line in ("AWS_SECRET_" + "ACCESS_KEY=" + v, "SECRET_" + "KEY = \"" + v + "\"", "{\"pass" + "word\": \"" + v + "\"}",
                 "clientSecret: '" + v + "'", "db['pass" + "word'] = '" + v + "'", "SECRET_KEY" + "_BASE=" + v,
                 "pass" + "word = \"ab,cd#" + v + "\"", "API_TOKEN" + "_PROD=" + v, "pass" + "word=" + v):
        assert _hits(line) == ["generic-assignment"], (line, _hits(line))


def test_values_read_from_somewhere_else_are_not_hits():
    for line in ("SECRET_KEY = os.environ.get('SECRET_KEY')", "SECRET_KEY = os.environ['DJANGO_SECRET_KEY']",
                 "secretKey: process.env.STRIPE_SECRET_KEY,", "token_count = 1234" "56789012", "secretKey: SomeLongTypeName;",
                 "API_KEY=${{ secrets.API_KEY }}", "SECRET_KEY={{ vault_secret_key_1 }}", "token = get_token_from_vault(name)"):
        assert _hits(line) == [], line


def test_a_word_inside_the_value_is_no_placeholder():
    for v in ("MyTodoApp-9921xkQz", "resampled99xkQz", "Yourk9921xkQz77"):
        assert _hits("DB_PASS" + "WORD=" + v) == ["generic-assignment"], v
    for v in ("your_api_key_here", "yourpasswordhere", "change-me-please", "my-example-value", "<your key here>", "xxxxxxxxxxxxxxxx"):
        assert _hits("DB_PASS" + "WORD=" + v) == [], v


def test_utf16_text_is_read():
    d = tmpdir_with({})
    (d / "win.txt").write_bytes(f"k = '{FAKE_GH}'\r\n".encode("utf-16"))
    assert run(["scan", str(d)])[0] == 1


def test_config_check_env_names_and_ignore_rules():
    d = tmpdir_with({".gitignore": ".env.local\n", "prod.env": "A=1\n"})
    code, text = run(["config-check", str(d)])
    assert code == 1 and "prod.env: real env file" in text and "no ignore rule" in text and "2 problem(s)" in text
    for rules, want in ((".env\n!.env\n", 1), ("/.env\n", 0), ("**/.env\n", 0), ("# .env\n", 1), ("*.env\n", 0)):
        d = tmpdir_with({".gitignore": rules, "example.env": "API_KEY=your-key-here\n"})
        assert run(["config-check", str(d)])[0] == want, rules


def test_config_check_reads_yaml_examples():
    d = tmpdir_with({".gitignore": ".env\n", "config.yml.example": "pass" + "word: " + FAKE_VALUE + "\n"})
    code, text = run(["config-check", str(d)])
    assert code == 1 and FAKE_VALUE not in text


def test_compare_names_a_white_space_difference():
    ns = argparse.Namespace(prompt=False, a_env="A", b_env="B")
    for other in (FAKE_VALUE + "\n", " " + FAKE_VALUE):
        buf = io.StringIO()
        assert sg.cmd_compare(ns, buf, env={"A": FAKE_VALUE, "B": other}) == 1
        assert "only by white space" in buf.getvalue() and FAKE_VALUE not in buf.getvalue()
    assert sg.cmd_compare(ns, io.StringIO(), env={"A": " ", "B": "\n"}) == 2
    empty = argparse.Namespace(prompt=True, a_env=None, b_env=None)
    assert sg.cmd_compare(empty, io.StringIO(), ask=lambda _: "") == 2


def test_clipboard_bad_pattern_is_a_usage_error():
    assert sg.cmd_clipboard(argparse.Namespace(pending="("), io.StringIO(), reader=lambda: "x") == 2


# Independent review of 2026-12-31.
def trapped_repo(files):
    """A repo whose own .git/config starts a program in every way we know. The program writes the file it returns second."""
    import subprocess
    d = pathlib.Path(tempfile.mkdtemp())
    ran, prog = d.parent / (d.name + "-RAN"), d / ".git" / "p.sh"
    git = lambda *a: subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t", *a], check=True, capture_output=True)
    git("init", "-q")
    for name, text in files.items():
        (d / name).write_text(text, encoding="utf-8")
    git("add", "-A")
    tree = git("write-tree").stdout.decode().strip()
    commit = (f"tree {tree}\nauthor t <t> 946684800 +0000\ncommitter t <t> 946684800 +0000\n"
              "gpgsig -----BEGIN PGP SIGNATURE-----\n \n iQ\n -----END PGP SIGNATURE-----\n\nstart\n")
    made = subprocess.run(["git", "-C", str(d), "hash-object", "-t", "commit", "-w", "--stdin"], input=commit.encode(), check=True, capture_output=True)
    git("update-ref", "HEAD", made.stdout.decode().strip())
    prog.write_text(f"#!/bin/sh\necho \"$0 $*\" >> '{ran}'\n", encoding="utf-8")
    prog.chmod(0o755)
    (d / ".git" / "hooks").mkdir(exist_ok=True)
    (d / ".git" / "hooks" / "post-index-change").write_text(prog.read_text(encoding="utf-8"), encoding="utf-8")
    (d / ".git" / "hooks" / "post-index-change").chmod(0o755)
    (d / ".git" / "info").mkdir(exist_ok=True)
    (d / ".git" / "info" / "attributes").write_text("* filter=x diff=x\n", encoding="utf-8")
    for key in ("core.fsmonitor", "core.pager", "core.sshCommand", "gpg.program", "diff.external", "diff.x.textconv", "diff.x.command",
                "filter.x.clean", "filter.x.smudge", "filter.x.process"):
        git("config", key, str(prog))
    git("config", "log.showSignature", "true")
    ran.unlink(missing_ok=True)
    return d, ran


def test_a_config_from_somebody_else_starts_nothing():
    import subprocess
    d, ran = trapped_repo({"a.py": "x = 1\n", ".gitignore": ".env\n"})
    (d / "a.py").write_text(f"k = '{FAKE_GH}'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(d), "-c", "core.fsmonitor=false", "-c", "filter.x.clean=", "-c", "filter.x.process=", "add", "a.py"], check=True, capture_output=True)
    ran.unlink(missing_ok=True)
    code, text = _staged(d)
    assert code == 1 and "a.py:1" in text, text
    assert run(["config-check", str(d)])[0] == 0
    assert not ran.exists(), ran.read_text()
    subprocess.run(["git", "-C", str(d), "status"], capture_output=True)
    assert ran.exists(), "the trap itself must work"


def test_a_large_or_binary_staged_file_is_read():
    d, git = _repo({"a.txt": "x\n"})
    (d / "dump.sql").write_text(("x" * 99 + "\n") * 22_000 + f"k = '{FAKE_AWS}'\n", encoding="utf-8")
    git("add", "-A")
    code, text = _staged(d)
    assert code == 1 and "dump.sql" in text and FAKE_AWS not in text, text
    git("commit", "-qm", "x", "--no-verify")
    (d / "app.bin").write_bytes(b"\0\1" + FAKE_AWS.encode() + b"\0")
    git("add", "-A")
    assert _staged(d)[0] == 1
    git("commit", "-qm", "x", "--no-verify")
    (d / "logo.png").write_bytes(b"\x89PNG\0\0\1\2")
    git("add", "-A")
    code, text = _staged(d)
    assert code == 0 and "read 1 file(s)" in text, text


def test_a_staged_file_git_cannot_give_is_not_a_clean_result():
    d, git = _repo({"a.txt": "x\n"})
    (d / "b.txt").write_text("fine\n", encoding="utf-8")
    (d / "c.txt").write_text("lost\n", encoding="utf-8")
    git("add", "-A")
    oid = git("rev-parse", ":c.txt").stdout.decode().strip()
    (d / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
    code, text = _staged(d)
    assert code == 2 and "c.txt" in text and "not a clean result" in text, text


def test_a_staged_link_to_another_repo_does_not_block():
    d, git = _repo({"a.txt": "x\n"})
    git("update-index", "--add", "--cacheinfo", "160000," + "a" * 40 + ",sub")
    code, text = _staged(d)
    assert code == 0 and "sub" in text and "no content to check" in text, text


def test_a_staged_name_that_looks_like_a_stage_number():
    d, git = _repo({"a.txt": "x\n"})
    (d / "1:a.py").write_text(f"k = '{FAKE_GH}'\n", encoding="utf-8")
    git("add", "-A")
    assert _staged(d)[0] == 1


def test_a_short_password_is_not_shown():
    assert sg.mask("Ab9xQ") == "****" and sg.mask("a" * 15) == "****" and sg.mask("abcd" * 4) == "abcd****"


# Mistakes found on 2027-01-02. Every fake value is joined from pieces.
REAL = "Zq9x" * 4 + "K7"
PW = "PASS" + "WORD"


def test_a_real_key_as_the_fallback_is_caught():
    for line in ("DB_" + PW + "=${DB_PW:-" + REAL + "}", PW + ": \"${A:-${B:-" + REAL + "}}\"", PW + "=${DB_PW-" + REAL + "}",
                 "k = os.getenv('API_" + "KEY', '" + REAL + "')", "k = os.environ.get(\"API_" + "KEY\", \"" + REAL + "\")",
                 "$k = getenv('API_" + "KEY') ?: '" + REAL + "';", "k = os.getenv('API_" + "KEY') or '" + REAL + "'",
                 "secret" + "Key: process.env.STRIPE_SECRET || '" + REAL + "',", "'x' => env('DB_" + PW + "', '" + REAL + "'),"):
        assert _hits(line) == ["generic-assignment"], (line, _hits(line))
    url = "postgres" + "://app:${DB_PW:-" + REAL + "}@db/main"
    assert _hits(url) == ["database-url-password"]


def test_a_harmless_fallback_is_no_hit():
    for line in ("DB_" + PW + "=${DB_PASSWORD_VALUE}", "DB_" + PW + "=${DB_PASSWORD_VALUE:-}", "DB_" + PW + "=${DB_PASSWORD:-changeme}",
                 "DB_" + PW + "=${DB_PASSWORD:?set the password}", "DB_" + PW + "=${DB_USER:-app}${DB_PASSWORD_X}",
                 "k = os.getenv('API_" + "KEY', 'your-key-here')", "u = os.getenv('BASE_URL', 'https://api.internal.dev')",
                 "postgres" + "://app:${DB_PW:-password}@db/main", "postgres" + "ql+asyncpg://{user}:{password}@{host}/db",
                 "postgres" + "ql://%s:%s@db/main"):
        assert _hits(line) == [], (line, _hits(line))


def test_database_url_without_a_user_or_with_a_driver_is_caught():
    for start in ("redis" + "://:", "redis" + "s://:", "postgres" + "ql+asyncpg://app:", "mysql" + "+pymysql://app:", "mongodb" + "+srv://app:"):
        assert _hits(start + REAL + "@db.internal/0") == ["database-url-password"], start


def test_a_typed_name_and_a_mark_inside_the_value_are_caught():
    for line in ("const api" + "Key: string = \"" + REAL + "\";", "pass" + "word: str = '" + REAL + "'", "pass" + "word: str | None = '" + REAL + "'",
                 "DB_" + PW + "=Ab9x#Kq72,Lm99;21xk", "export DB_" + PW + "=Ab9x#Kq72,Lm99;21xk", "pass" + "word = \"Ab'9xkQz77LmNopQ\"",
                 "https://a.internal/?token" + "=" + REAL + "&back=https://example.com"):
        assert _hits(line) == ["generic-assignment"], (line, _hits(line))


def test_a_key_that_ends_in_a_dash_is_caught():
    assert _hits("'S" + "G." + "a" * 22 + "." + "b" * 42 + "-'") == ["sendgrid-api-key"]
    assert _hits("'123456789:" + "AA" + "h" * 32 + "-'") == ["telegram-bot-token"]


def test_a_pgp_private_key_is_caught():
    assert _hits("-" * 5 + "BEGIN PGP " + "PRIVATE KEY" + " BLOCK" + "-" * 5) == ["private-key"]
    assert _hits("-" * 5 + "BEGIN PGP " + "PUBLIC KEY" + " BLOCK" + "-" * 5) == []


def test_a_key_split_by_an_invisible_character_is_caught():
    for mark in "\u200b\u200c\u200d\u2060\ufeff\u00ad":
        assert _hits("k = '" + FAKE_AWS[:9] + mark + FAKE_AWS[9:] + "'") == ["aws-access-key-id"], ascii(mark)


def test_config_check_a_comment_does_not_hide_a_real_value():
    d = tmpdir_with({".gitignore": ".env\n", ".env.example": "API_KEY=" + REAL + "  # replace with your own\n"})
    code, text = run(["config-check", str(d)])
    assert code == 1 and ".env.example:1: example value looks real" in text and REAL not in text, text
    d = tmpdir_with({".gitignore": ".env\n", ".env.example": "API_KEY=your-key-here # from the dashboard\nPORT= # the port to listen on\n"})
    assert run(["config-check", str(d)])[0] == 0


def test_a_long_line_of_names_does_not_hang_the_hook():
    import time
    start = time.perf_counter()
    list(sg.scan_text(("pass" + "word=") * 8000))
    assert time.perf_counter() - start < 3


# The second list of 2 January: a secret with no name = value shape.
AUTH = "Author" + "ization"
OPT = "--pass" + "word"
TAG = "pass" + "word>"
SHORT = "Ab9x" + "Q7z"


def test_a_token_in_an_authorization_header_is_caught():
    for line in (AUTH + ": Bearer " + REAL, "curl -H '" + AUTH + ": Bearer " + REAL + "' https://a.internal",
                 "headers = {\"" + AUTH + "\": \"Bearer " + REAL + "\"}", "req.headers['" + AUTH + "'] = 'token " + REAL + "'",
                 ".header(\"" + AUTH + "\", \"Basic " + REAL + "==\")", "proxy-" + AUTH.lower() + ": bearer " + REAL):
        found = list(sg.scan_text(line))
        assert [h[1] for h in found] == ["authorization-header"] and REAL not in str(found), (line, found)


def test_a_password_option_is_caught():
    for line in ("mysqldump " + OPT + " " + REAL, "tool " + OPT + "=" + SHORT, "tool " + OPT + " '" + SHORT + "' --quiet", "tool --db-" + "pass" + "word " + SHORT,
                 "args: [\"" + OPT + "\", \"" + REAL + "\"]", "tool " + OPT + "=${DB_PW:-" + REAL + "}", "tool --token " + REAL,
                 "mysql -u app -p" + SHORT + " shop", "sshpass -p " + SHORT + " ssh host1", "sshpass -p'" + SHORT + "' ssh host1", "docker login -u a -p " + SHORT + " registry.internal"):
        assert _hits(line) in (["password-option"], ["generic-assignment"]), (line, _hits(line))


def test_a_password_tag_is_caught():
    for line in ("<" + TAG + REAL + "</" + TAG, "<" + TAG + " " + SHORT + " </" + TAG, "<db:" + TAG + SHORT + "</db:" + TAG,
                 "<user" + "Pass" + "word type=\"text\">correct" + "horsebattery</user" + "Pass" + "word>"):
        assert _hits(line) == ["password-tag"], (line, _hits(line))


def test_stand_ins_and_references_in_these_places_are_no_hit():
    for v in ("$TOKEN", "${TOKEN}", "$token_2", "$env:MY_PW2", "$1", "$(cat /run/secrets/pw1)", "<your-token>", "<token1>", "xxxxxxxxxxxx", "YOUR_TOKEN_1", "{token}",
              "{{ vault.pw1 }}", "%DB_PW1%", "[TOKEN_1]", "abc123...", "changeme", "************"):
        for line in (AUTH + ": Bearer " + v, "'" + AUTH + "': 'Bearer " + v + "'", "tool " + OPT + " " + v, "tool " + OPT + " \"" + v + "\"", "tool " + OPT + "=" + v,
                     "<" + TAG + v + "</" + TAG, "mysql -u a -p" + v, "docker login -p " + v):
            assert _hits(line) == [], (line, _hits(line))


def test_plain_words_and_other_options_are_no_hit():
    for line in ("Use the " + OPT + " parameter, see below.", "parser.add_argument(\"" + OPT + "\", help=\"the password to use\")", "tool " + OPT + "-file /run/pw1.txt",
                 "tool " + OPT + "-stdin", "tool --max-tokens 4096000", "mkdir -p src/app2", "docker run -p 8080:8080 app", "docker login -u a --password-stdin < pw1.txt",
                 "mysql -u a -p shop2024", "mysql -h db -P 33060 shop", AUTH + ": Bearer authentication", "<label>Pass" + "word1</label>", "<" + TAG + "Password</" + TAG,
                 "const h = { " + AUTH + ": `Bearer ${session.accessToken1}` }", "h = {'" + AUTH + "': f'Bearer {cfg[\"t1\"]}'}", "h['" + AUTH + "'] = 'Bearer ' + token1"):
        assert _hits(line) == [], (line, _hits(line))


def test_a_long_run_of_key_starts_does_not_hang_the_hook():
    import time
    for piece in ("sk" + "-", "ey" + "Jabcdefgh-", AUTH + ": Bearer ", OPT + " ", "<" + TAG, "mysql -p", "--a-"):
        start = time.process_time()
        list(sg.scan_text(piece * 20000 + "\x01"))
        assert time.process_time() - start < 1, piece


def test_a_key_after_many_starts_is_still_caught():
    key = "sk" + "-" + "a1B2" * 6 + "T3Blbk" + "FJ" + "c3D4" * 6
    for line in (key, "k=" + "x-" * 3 + key, "a-" + key, key + " " + key):
        assert "openai-api-key" in _hits(line) and key not in str(list(sg.scan_text(line))), line
    jwt = "ey" + "Jabcdefgh" + ".ey" + "Jabcdefgh" + ".abcdefgh1"
    assert _hits("a-" + jwt) == ["jwt"] and _hits("ey" + "Jx-" + jwt) == ["jwt"]
