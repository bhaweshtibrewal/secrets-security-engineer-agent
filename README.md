<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/header-dark.png">
  <img src="assets/header-light.png" alt="Secrets Security Engineer Agent: Find the leaked key in your repo without the scan printing the key itself. A free, open-source AI agent by Bhawesh Tibrewal." width="100%">
</picture>

# Secrets Security Engineer: find leaked keys before you push them

AI agent skill for Claude, ChatGPT and Gemini. Works in Claude Code, Codex, Cursor and GitHub Copilot too.

<h3>Find the leaked key in your repo without the scan printing the key itself.</h3>

<a href="LICENSE"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-licence-dark.svg"><img src="assets/badge-licence-light.svg" alt="Licence: APACHE-2.0" height="30"></picture></a> <a href="CHANGELOG.md"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-version-dark.svg"><img src="assets/badge-version-light.svg" alt="Version: 0.4.3" height="30"></picture></a> <a href="https://www.npmjs.com/package/bhaweshtibrewal-crew"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-mcp-dark.svg"><img src="assets/badge-mcp-light.svg" alt="Mcp: ON NPM" height="30"></picture></a> <a href="https://bhaweshtibrewal.com/ai-agents/secrets-security-engineer-agent/"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-site-dark.svg"><img src="assets/badge-site-light.svg" alt="Website of the crew" height="30"></picture></a>

<h3><a href="#quick-install">Install</a> &nbsp;·&nbsp; <a href="https://github.com/bhaweshtibrewal/ai-agents">The whole AI crew</a></h3>

<p><picture><source media="(max-width: 600px)" srcset="assets/demo-phone.svg"><img src="assets/demo.svg" alt="A captured run of secret_gate.py: a token on line 3 of a settings file is found and masked, then a placeholder passes." width="100%"></picture></p>

</div>

Keeps secret values and raw personal data out of chats, logs, files and commits. It scans for secret-shaped strings, checks config uses placeholders, warns on tracked data exports and compares secrets by hash without printing them.

It works in any agent that loads the open Agent Skills format: Claude Code and the Claude apps, ChatGPT, Gemini, Codex, Cursor, GitHub Copilot and local agents (see [Use it with](#use-it-with)). An `AGENTS.md` copy covers other coding agents.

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

Load this agent, or the whole AI crew, into any MCP client (Claude Code, Claude Desktop, Cursor, Codex,
Gemini CLI and more) with the free local MCP server [bhaweshtibrewal-crew](https://github.com/bhaweshtibrewal/bhaweshtibrewal-crew).
It runs on your own machine and checks every file against the hub catalogue.

```bash
# this agent only
claude mcp add secrets-security-engineer -- npx -y bhaweshtibrewal-crew --only secrets-security-engineer-agent
# the whole crew
claude mcp add crew -- npx -y bhaweshtibrewal-crew
```

Setup lines for other clients are in the [MCP server README](https://github.com/bhaweshtibrewal/bhaweshtibrewal-crew#readme).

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
<summary><b>Use it with Claude, ChatGPT, Gemini, Codex, Cursor, GitHub Copilot and local agents</b></summary>

## Use it with

Secrets Security Engineer Agent is one folder in the open Agent Skills format (`skills/secrets-security-engineer-agent/SKILL.md`), so any agent that loads that format can use it as a skill. The routes below follow each tool's own docs. This repo's CI checks the format with the Agent Skills validator.

| Where | How to add it | Docs |
|---|---|---|
| Claude Code | Run `/plugin marketplace add bhaweshtibrewal/ai-agents` then `/plugin install secrets-security-engineer-agent@bhaweshtibrewal` or copy `skills/secrets-security-engineer-agent/` into `~/.claude/skills/` | [Skills](https://code.claude.com/docs/en/skills) |
| Claude apps (web, desktop, mobile) | Zip `skills/secrets-security-engineer-agent/` and upload it as a skill, with code execution on | [Using skills](https://support.claude.com/en/articles/12512180-using-skills-in-claude) |
| Claude API | Upload the folder with the Skills API (`/v1/skills`) | [Agent Skills](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview) |
| ChatGPT (Business, Enterprise, Healthcare and Edu) | Skills, then Add, then Upload from your computer | [Skills in ChatGPT](https://help.openai.com/en/articles/20001066-skills-in-chatgpt) |
| ChatGPT (other plans) | Add `SKILL.md` to a Project (or as a skill where your plan has them) and ask it to follow the file | n/a |
| Gemini app (web, Mac, mobile; 18 or over) | Upload `SKILL.md`, the folder or a `.zip` of it on the Skills page | [Skills for Gemini Apps](https://support.google.com/gemini/answer/17094296) |
| Codex (CLI, IDE extension, app) | Copy the folder into `.agents/skills/` in the repo or `~/.agents/skills/` | [Codex skills](https://learn.chatgpt.com/docs/build-skills) |
| Antigravity and Gemini CLI | Copy the folder into `.agents/skills/` in the workspace or `~/.agents/skills/` | [Antigravity skills](https://antigravity.google/docs/skills), [Gemini CLI skills](https://geminicli.com/docs/cli/skills/) |
| Cursor (now Grok Build) | Copy the folder into `.agents/skills/` or `~/.cursor/skills/` | [Skills](https://docs.grok.com/build/agents-window/skills) |
| GitHub Copilot (VS Code, CLI, cloud agent, JetBrains) | Copy the folder into `.github/skills/`, `.agents/skills/` or `~/.copilot/skills/` | [About agent skills](https://docs.github.com/en/copilot/concepts/agents/about-agent-skills) |
| Windsurf (now Devin Desktop) | Copy the folder into `.agents/skills/` or `~/.agents/skills/` | [Skills](https://docs.devin.ai/desktop/cascade/skills) |
| OpenCode, goose and other local agents | Copy the folder into `.agents/skills/` or `~/.agents/skills/`; on a local model run `ollama launch opencode` | [OpenCode skills](https://opencode.ai/docs/skills/), [goose skills](https://goose-docs.ai/docs/guides/context-engineering/using-skills), [Ollama](https://docs.ollama.com/integrations) |
| Any other agent | Point it at `AGENTS.md`, or paste `SKILL.md` into its instructions | [AGENTS.md](https://agents.md) |

One copy into the shared `.agents/skills/` folder serves Codex, Antigravity, Gemini CLI, GitHub Copilot, Devin Desktop, OpenCode and goose:

```bash
git clone https://github.com/bhaweshtibrewal/secrets-security-engineer-agent
mkdir -p ~/.agents/skills && cp -R secrets-security-engineer-agent/skills/secrets-security-engineer-agent ~/.agents/skills/
```

Helper scripts run only where the agent can run code. The Gemini app and the Claude API give them no internet access.

</details>

<details>
<summary><b>FAQ</b></summary>

## FAQ

### What is Secrets Security Engineer Agent?

A free, open-source AI agent skill published as part of Bhawesh Tibrewal's AI Crew. It keeps secret values and raw personal data out of chats, logs, files and commits.

### Is Secrets Security Engineer Agent a Claude skill?

Yes. Secrets Security Engineer Agent is a Claude skill in the open Agent Skills format: Claude Code, the Claude apps and the Claude API all load `SKILL.md` folders. It also installs as a Claude Code plugin from the crew marketplace.

### Does Secrets Security Engineer Agent work with ChatGPT and Gemini?

Yes. ChatGPT Business, Enterprise, Healthcare and Edu workspaces can upload it as a skill. The Gemini app (web, Mac and mobile, signed in, 18 or over) takes a `SKILL.md`, folder or `.zip` upload. On other ChatGPT plans, add `SKILL.md` to a Project (or as a skill where your plan has them) and ask it to follow the file. Every route is under [Use it with](#use-it-with).

### Does Secrets Security Engineer Agent work with Codex, Cursor, GitHub Copilot or Gemini CLI?

Yes. Each of them loads Agent Skills folders, per its own docs. Copy `skills/secrets-security-engineer-agent/` into `.agents/skills/` in your project, or into `~/.agents/skills/` for every project. Cursor is now called Grok Build, and Gemini CLI is being replaced by Antigravity, which reads the same folder. Any other coding agent can follow `AGENTS.md`.

### Can Secrets Security Engineer Agent run with a local model?

Yes, through a local agent that loads skills, such as OpenCode or goose. Copy the folder into `~/.agents/skills/`, then start the agent on a local model, for example with `ollama launch opencode`.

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
cp -R secrets-security-engineer-agent/skills/secrets-security-engineer-agent ~/.claude/skills/
```

For one project only, copy into `<project>/.claude/skills/` instead.

### 5. Codex, Gemini CLI, Cursor, Copilot and other agents

Copy `skills/secrets-security-engineer-agent/` into `.agents/skills/` (one project) or `~/.agents/skills/` (all projects). The route for each
tool is under [Use it with](#use-it-with). An agent that does not load skills can follow `AGENTS.md`.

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
