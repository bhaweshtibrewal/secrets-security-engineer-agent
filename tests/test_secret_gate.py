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
    assert sg.cmd_compare(ns, buf, env={"A": FAKE_VALUE, "B": FAKE_VALUE + "\n"}) == 0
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
