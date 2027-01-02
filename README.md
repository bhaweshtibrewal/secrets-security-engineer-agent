<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/header-dark.png">
  <img src="assets/header-light.png" alt="Secrets Security Engineer Agent: Find the leaked key in your repo without the scan printing the key itself. A free, open-source AI agent by Bhawesh Tibrewal." width="100%">
</picture>

# Secrets Security Engineer: find leaked keys before you push them

AI agent skill for any AI assistant or agent.

<h3>Find the leaked key in your repo without the scan printing the key itself.</h3>

<a href="LICENSE"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-licence-dark.svg"><img src="assets/badge-licence-light.svg" alt="Licence: APACHE-2.0" height="30"></picture></a> <a href="CHANGELOG.md"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-version-dark.svg"><img src="assets/badge-version-light.svg" alt="Version: 0.4.7" height="30"></picture></a> <a href="https://www.npmjs.com/package/bhaweshtibrewal-crew"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-mcp-dark.svg"><img src="assets/badge-mcp-light.svg" alt="Mcp: ON NPM" height="30"></picture></a> <a href="https://bhaweshtibrewal.com/ai-agents/secrets-security-engineer-agent/"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-site-dark.svg"><img src="assets/badge-site-light.svg" alt="Website of the crew" height="30"></picture></a>

<h3><a href="#quick-install">Install</a> &nbsp;·&nbsp; <a href="https://github.com/bhaweshtibrewal/ai-agents">The whole AI crew</a></h3>

<p><picture><source media="(max-width: 600px)" srcset="assets/demo-phone.svg"><img src="assets/demo.svg" alt="A captured run of secret_gate.py: a token on line 3 of a settings file is found and masked, then a placeholder passes." width="100%"></picture></p>

</div>

Keeps secret values and raw personal data out of chats, logs, files and commits. It scans for secret-shaped strings, checks config uses placeholders, warns on tracked data exports and compares secrets by hash without printing them.

It works in any AI assistant or agent that loads the open Agent Skills format, local agents included (see [Use it with](#use-it-with)). An `AGENTS.md` copy covers other coding agents.

## What it does

<h3>Where it is, never what it is</h3>

<img align="right" src="assets/row-1.svg" alt="Where it is, never what it is: a captured run" width="470">

Each hit names the file, the line and the kind of key, with the value hidden.

<br clear="all">

<h3>Is it the same key as the server?</h3>

<img align="right" src="assets/row-2.svg" alt="Is it the same key as the server?: a captured run" width="470">

It compares two secrets by hash and says only MATCH or DIFFER.

<br clear="all">

<h3>A leak has a set of steps</h3>

<img align="right" src="assets/row-3.svg" alt="A leak has a set of steps: quoted from the worked example" width="470">

Deleting the line does not undo a leak, so you get the order to follow and the key is revoked first.

<br clear="all">

**What it won't do:** a full security review of code (use the [Security Engineer Agent](https://github.com/bhaweshtibrewal/security-engineer-agent)).

<details>
<summary><b>Everything it does, in full</b></summary>

1. Scans files (or only staged files) for secret-shaped strings and prints `file:line | rule | masked`, never a value.
2. Checks config hygiene: no tracked env files, an ignore rule in place, placeholders only in example files.
3. Compares two secrets by SHA-256 and prints only MATCH or DIFFER, also when they differ only by a space or a line end.
4. Checks the shared clipboard for a pending line or a secret-shaped value and prints only counts.
5. Warns when raw data (exports, long CSV files) is tracked, and checks a branch's history before merge.
6. Gives the agent eleven handling rules so a key or a customer list never lands in chat, logs, files or commits.

The scanner knows cloud, code host, payment, AI provider (Anthropic, OpenAI, Hugging Face, Groq), npm, PyPI, email
and messaging keys, private keys, JWTs and database URLs with an inline password.

It does not see binary files and files over 2 MB (`scan --staged` does read them), the git history, a key split over lines or a
pass phrase with spaces. It
names the files and folders it left out. When it could read nothing it exits 2, so a typo in the path is never a clean result.

`clipboard-check` reads the clipboard with `pbpaste` on macOS, `wl-paste` or `xclip` on Linux and `Get-Clipboard`
through PowerShell on Windows. If none is found it says the clipboard is not readable and exits 2. It prints counts
only, never the contents.

</details>

<details>
<summary><b>Repeat the runs on this page</b></summary>

Every terminal on this page is a captured run of the files in this repo. Nothing in it was edited, long lines are only
wrapped. To repeat them:

```bash
git clone https://github.com/bhaweshtibrewal/secrets-security-engineer-agent
cd secrets-security-engineer-agent/examples
python3 ../skills/secrets-security-engineer-agent/scripts/secret_gate.py scan deploy.env
python3 ../skills/secrets-security-engineer-agent/scripts/secret_gate.py scan clean.env
python3 ../skills/secrets-security-engineer-agent/scripts/secret_gate.py compare --a-env SERVER_KEY --b-env PASTED_KEY
python3 ../skills/secrets-security-engineer-agent/scripts/secret_gate.py compare --a-env SERVER_KEY --b-env SAME_KEY
```

</details>

## Quick install

```bash
npx skills add bhaweshtibrewal/secrets-security-engineer-agent
```

Every install route is under [Install](#install).

## Use it over MCP

Load this agent, or the whole AI crew, into any AI assistant or agent that speaks MCP with the free local MCP server [bhaweshtibrewal-crew](https://github.com/bhaweshtibrewal/bhaweshtibrewal-crew).
It runs on your own machine and checks every file against the hub catalogue.

```bash
# this agent only
npx -y bhaweshtibrewal-crew --only secrets-security-engineer-agent
# the whole crew
npx -y bhaweshtibrewal-crew
```

Add the line as an MCP server in your assistant's settings. Setup lines for each kind of client are in the [MCP server README](https://github.com/bhaweshtibrewal/bhaweshtibrewal-crew#readme).

<details>
<summary><b>First run and how it works</b></summary>

## First run

On first use in a project the skill sets itself up. It reads `.crew/profile.md` (shared by every crew member) and
`.crew/secrets-security-engineer-agent.md`, or detects what it can from your project and asks at most 5 short questions with suggested
defaults. It finds your secret store and scanners by name only, then asks where a human should type a secret when one is needed. Skip any question, or say "reconfigure" later. No secrets are stored, only environment
variable names.

## How it works

1. The skill is one folder: `skills/secrets-security-engineer-agent/SKILL.md`, one standard-library script and four reference files.
2. The agent loads it when a request matches the skill's description, or when it is asked for by name.
3. It runs `scripts/secret_gate.py` and reports file, line and rule for each hit, never the value.
4. No network, no account and no background process.

</details>

<details>
<summary><b>When to use it and example prompts</b></summary>

## When to use it

- Before a commit, or before making a repo public.
- When a task needs an API key, token or password.
- Right after a secret appears in a chat, a log or a commit.
- Before merging a branch that pulled customer data.

## Example prompts

```text
Run the secrets gate on this repo before I push it public.

I set the payment key on the server. Check it matches the one in my keychain without showing either.

This branch pulled a customer export for a demo. Check it is safe to merge.

Add a pre-commit hook that runs the secrets scan on staged files.
```

</details>

<details>
<summary><b>Run it on every commit</b></summary>

## Run it on every commit

```bash
# .git/hooks/pre-commit (then chmod +x .git/hooks/pre-commit)
#!/bin/sh
git diff --cached --quiet && exit 0   # nothing staged, for example when only the message is amended
python3 -I path/to/secret_gate.py scan --staged || { echo "secret_gate: commit blocked"; exit 1; }
```

```yaml
# GitHub Actions step
      - name: Secret scan
        run: python3 -I path/to/secret_gate.py scan . && python3 -I path/to/secret_gate.py config-check .
```

</details>

<details>
<summary><b>Use it with any AI assistant or agent</b></summary>

## Use it with

Secrets Security Engineer Agent is one folder in the open Agent Skills format (`skills/secrets-security-engineer-agent/SKILL.md`), so any AI assistant or agent that loads that format can use it as a skill. This repo's CI checks the format with the Agent Skills validator.

| Where you work | How to add it |
| --- | --- |
| A coding agent that loads skills | Copy `skills/secrets-security-engineer-agent/` into `.agents/skills/` in the project or `~/.agents/skills/` for every project, or into the skills folder your agent's docs name |
| An assistant with a plugin marketplace | `/plugin marketplace add bhaweshtibrewal/ai-agents` then `/plugin install secrets-security-engineer-agent@bhaweshtibrewal` |
| A chat assistant that takes skill uploads | Upload the folder, a `.zip` of it (ready on the [latest release](https://github.com/bhaweshtibrewal/secrets-security-engineer-agent/releases/latest)) or `SKILL.md` as a skill, with code execution on where it asks |
| A chat assistant without skills | Add `SKILL.md` to a project and ask it to follow the file |
| Any assistant that speaks MCP | Add `npx -y bhaweshtibrewal-crew --only secrets-security-engineer-agent` as an MCP server |
| A local agent on a local model | Copy the folder into the agent's skills folder, the same way as a coding agent |
| Any other agent | Point it at `AGENTS.md`, or paste `SKILL.md` into its instructions |

One copy into the shared `.agents/skills/` folder serves every agent that reads it:

```bash
git clone https://github.com/bhaweshtibrewal/secrets-security-engineer-agent
mkdir -p ~/.agents/skills && cp -R secrets-security-engineer-agent/skills/secrets-security-engineer-agent ~/.agents/skills/
```

Helper scripts run only where the agent can run code. Some hosted assistants give them no internet access.

</details>

<details>
<summary><b>FAQ</b></summary>

## FAQ

### What is Secrets Security Engineer Agent?

A free, open-source AI agent skill published as part of Bhawesh Tibrewal's AI Crew. It keeps secret values and raw personal data out of chats, logs, files and commits.

### Does Secrets Security Engineer Agent work with my AI assistant?

Yes. Secrets Security Engineer Agent is a skill in the open Agent Skills format, so any AI assistant or agent that loads `SKILL.md` folders can use it: coding agents, chat assistants that take skill uploads and local agents. One that does not load skills can follow `AGENTS.md`. Every route is under [Use it with](#use-it-with).

### Can Secrets Security Engineer Agent run with a local model?

Yes, through any local agent that loads skills. Copy the folder into `~/.agents/skills/` (or the folder that agent's docs name), then start the agent on a local model.

### Does it print my keys?

No. Hits show the first four characters at most. Compares print only MATCH or DIFFER. The clipboard check prints counts only.

### Does it replace gitleaks?

No. It checks the working tree, staged files and config. Use gitleaks for the full git history.

### Is it free?

Yes. Apache-2.0.

</details>

<details>
<summary><b>Every install route</b></summary>

## Install

### 1. From the crew marketplace (all agents)

```text
/plugin marketplace add bhaweshtibrewal/ai-agents
/plugin install secrets-security-engineer-agent@bhaweshtibrewal
```

### 2. From this repo alone

```text
/plugin marketplace add bhaweshtibrewal/secrets-security-engineer-agent
/plugin install secrets-security-engineer-agent@secrets-security-engineer-agent
```

### 3. `npx skills add`

```bash
npx skills add bhaweshtibrewal/secrets-security-engineer-agent
```

### 4. Manual copy

```bash
git clone https://github.com/bhaweshtibrewal/secrets-security-engineer-agent
cp -R secrets-security-engineer-agent/skills/secrets-security-engineer-agent ~/.agents/skills/
```

For one project only, copy into `<project>/.agents/skills/` instead. An agent that reads skills from another folder names it in its docs.

### 5. Any other AI assistant or agent

Copy `skills/secrets-security-engineer-agent/` into `.agents/skills/` (one project) or `~/.agents/skills/` (all projects). The routes are
under [Use it with](#use-it-with). An agent that does not load skills can follow `AGENTS.md`.

Installer commands change between versions. If one fails, check it against your tool's docs.

</details>

<details>
<summary><b>Repo layout and checks</b></summary>

## Repo layout

```text
skills/secrets-security-engineer-agent/SKILL.md          the workflow (Agent Skills format)
AGENTS.md                         the same workflow for other agents
skills/secrets-security-engineer-agent/scripts/secret_gate.py   scan, config-check, compare, clipboard-check
skills/secrets-security-engineer-agent/references/              handling patterns, leak response, rule table
tests/                            plain-assert tests (python3 tests/run_all.py)
llms.txt                          a short map of this repo for coding agents
tools/check_repo.py               lint: leaks, ids, contact details, house style
.claude-plugin/plugin.json        plugin manifest
.claude-plugin/marketplace.json   single-plugin marketplace
.github/workflows/check.yml       CI: lint, skill format check, gitleaks
CHANGELOG.md                      release notes
```

## Checking the repo

```bash
export CHECK_BANNED_WORDS=path/to/banned-words.txt   # your own private list, one word per line, never committed
python3 tools/check_repo.py --generic   # --generic: the video-study checks (post ids, view counts, captions) are off
gitleaks detect --source .
python3 tests/run_all.py   # the tests: standard library only, no network
pip install skills-ref && agentskills validate skills/secrets-security-engineer-agent   # the skills-ref package installs agentskills
```

In CI the word list comes from the `CHECK_BANNED_WORDS` repo secret (the words themselves, one per line) and the
allow list from the `CHECK_ALLOW_PATTERNS` repo secret (one pattern per line).

</details>

## Make this agent better

Did it get something wrong? You can help from your browser. No terminal and no setup.

- **Tell us what went wrong:** [open the form](https://github.com/bhaweshtibrewal/secrets-security-engineer-agent/issues/new?template=agent-got-it-wrong.yml&agent=Secrets%20Security%20Engineer%20Agent). It asks three things: what you asked, what came back and what you expected.
- **Fix the words yourself:** [open this agent's text](https://github.com/bhaweshtibrewal/secrets-security-engineer-agent/edit/main/skills/secrets-security-engineer-agent/SKILL.md), change it and press the green button. GitHub makes
  your own copy and the pull request.
- **Suggest an agent we do not have:** [open the form](https://github.com/bhaweshtibrewal/ai-agents/issues/new?template=request-an-agent.yml).

Every report gets an answer or a fix within 15 days. [How it works, in one page](https://github.com/bhaweshtibrewal/ai-agents/blob/main/CONTRIBUTING.md).

## About the maker

Built by **Bhawesh Tibrewal**, an AI entrepreneur helping the world adapt to AI. His ventures:

- **[Xtarvrse](https://xtarvrse.com)**: starts and runs AI companies, one for each problem people face with AI.
- **[Quayutec](https://quayutec.com)**: one room where AI agents, tools and people work together.
- **[Xtarwall](https://xtarwall.com)**: agentic security for everything you ship.

Want help getting more from this skill, or a version tuned to your team? Connect with Bhawesh on
[LinkedIn](https://www.linkedin.com/in/bhaweshtibrewal), [GitHub](https://github.com/bhaweshtibrewal) or
[bhaweshtibrewal.com](https://bhaweshtibrewal.com).

## Licence

Apache License 2.0. See `LICENSE` and `NOTICE`.

Secrets Security Engineer Agent, Copyright 2026 Bhawesh Tibrewal.

> **See every agent in Bhawesh Tibrewal's AI Crew:** [the crew hub](https://github.com/bhaweshtibrewal/ai-agents) · [the website with every agent](https://bhaweshtibrewal.com/ai-agents/)
