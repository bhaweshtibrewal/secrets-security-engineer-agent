# Changelog

All notable changes to Secrets Security Engineer Agent are listed here. Versions follow semantic versioning.

## v0.4.4

- The public text no longer names specific AI tools: it says any AI assistant or agent.
- The checks on GitHub also run on Python 3.9, the Python that comes with a Mac.

## v0.4.3

- The page has a new title: "Secrets Security Engineer: find leaked keys before you push them". What it runs in stands in the first line under it.
- New part "Make this agent better": how to report a wrong answer or change the text in the browser, without a terminal.
- `tools/check_repo.py` is the crew's current copy.

## v0.4.2

- Fixed: `scan --staged` ended with exit 0 when it could not read a staged file, so a commit hook let a large dump with a key through. It reads large and binary staged files now. When git does not give the content of a staged file it exits 2.
- Fixed: a folder that came with its own `.git/config` could start a program on your computer when `scan --staged` or `config-check` ran in it. The git calls no longer start anything that config names. A plain `git clone` does not bring such a config, a zip or a copied folder can.
- Fixed: the first four characters of a short password were shown, which is most of it. They are shown only for values of 16 characters or more.
- Fixed: a staged file with a name such as `1:a.py` was not read.
- If you use the script as a commit hook, a commit with a large file takes longer (about one second for 5 MB) and a key inside an image, an archive or a database is reported.

## v0.4.1

- Fixed: `scan --staged` passed a file that was renamed and got a key in the same commit. It also stopped at a file name with an accent.
- Fixed: `scan` said "0 hit(s)" for a path that does not exist and for a project that sits below a folder named `build`, `dist` or `venv`. Nothing read is exit 2 now. Every run says how many files it read and which folders it skipped.
- Fixed: `AWS_SECRET_ACCESS_KEY=...`, `SECRET_KEY = "..."`, `clientSecret` and a quoted name such as `"password": "..."` in JSON were not seen.
- Fixed: a real password that holds the letters "todo", "fake" or "your" was taken for a placeholder. Only the whole word counts now.
- Fixed: `config-check` took `.env.local` in `.gitignore` as a rule for `.env` and did not see `prod.env`. It reads YAML example files too.
- Fixed: `compare` said MATCH when one copy had a line end after it. It now says that they differ only by white space.
- Fixed: a UTF-16 text file (Windows) was listed as binary. It is read now.
- Fixed: a value read from code, such as `os.environ.get(...)` or `process.env.X`, was reported as a key.
- With nothing staged, `scan --staged` exits 2. The hook in the README has one more line for that, so amending only a message still works. If you use the old hook, add that line.

## v0.4.0

- `scripts/secret_gate.py scan` lists the files it did not read and says that a clean result is not proof. Exit codes stay the same.
- Says plainly what the scan cannot see (binary files, files over 2 MB, skipped folders, unknown formats and git history) and that a clean result is not proof.
- When a task belongs to another agent and the crew's MCP server is not connected, this agent names the one that fits and asks before it opens anything. It never follows a web page.
- The credit instruction is gone: no file asks an AI to promote anybody. The maker's name stays as one plain fact.
- ChatGPT without skills: use a Project. The custom GPT route is out, because OpenAI retired them.
- The README, `SKILL.md` and `AGENTS.md` point to the whole AI crew without a number, so they stay true when an agent joins.

## v0.3.0

- The credit line is for your chat reply only. `SKILL.md` and `AGENTS.md` now say that it never goes inside a file, message, post or page meant for someone else.
- The README, `SKILL.md` and `AGENTS.md` point to the whole AI crew without a number, so they stay true when an agent joins.
- `tools/check_repo.py` is the crew's current copy.

## v0.2.1

- The README, `SKILL.md` and `AGENTS.md` point to the whole AI crew without a number, so they stay true when an agent joins.
- `tools/check_repo.py` is the crew's current copy.

## v0.2.0

- New README: what it does is shown first, with every earlier section kept below.
- The skill description starts with the tasks it is for, so an agent can match a request to it.
- `examples/`: the input files of the runs in the README, so you can repeat them.
- The crew hub is now https://github.com/bhaweshtibrewal/ai-agents. Install from it with `secrets-security-engineer-agent@bhaweshtibrewal`.

## v0.1.0

- First draft, scaffolded from the Xtarvrse Skills template.
