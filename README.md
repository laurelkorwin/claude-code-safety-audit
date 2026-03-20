# claude-code-safety-audit

Audit and redact Claude Code session transcripts. Two tools that help you understand what Claude did across your sessions — what left your machine, what sensitive files were accessed, and what secrets ended up in your transcripts.

<img src="images/stats_header.png" width="700" alt="Safety audit report header showing scan summary and stats">

## Install

**Option 1: Ask Claude to install it**

In any Claude Code session, give it the URL for this repo and ask it to install the skills globally:

```
Install the safety-audit and redact skills from https://github.com/laurelkorwin/claude-code-safety-audit
```

**Option 2: Clone and copy manually**

```bash
git clone https://github.com/laurelkorwin/claude-code-safety-audit.git
cd claude-code-safety-audit

# Per-project
cp -r .claude/skills/safety-audit /path/to/your/project/.claude/skills/
cp -r .claude/skills/redact /path/to/your/project/.claude/skills/

# Or global (available from any project)
cp -r .claude/skills/safety-audit ~/.claude/skills/
cp -r .claude/skills/redact ~/.claude/skills/
```

Requires Python 3.8+. No external dependencies. Works in Claude Code CLI and Cowork.

## Safety Audit

Generates an HTML report of flagged tool calls across your Claude Code sessions. Focuses on actions that matter: things that left your machine, and things that accessed sensitive data.

### Quick start

```
/safety-audit all                     # everything, current project only
/safety-audit all global              # everything, all projects on this machine
/safety-audit external                # just network activity
/safety-audit scope                   # just scope creep
/safety-audit all ea64ad16            # drill into a specific session
/safety-audit all global claude-internal  # include Claude's ~/.claude/ housekeeping
```

By default, the audit scans only sessions from the current project directory. Add `global` to scan sessions across all projects on your machine. If you don't pass category flags, it will ask which categories to include.

### What it flags

**External** — actions that crossed your machine boundary:
- Network requests (WebFetch)
- Web searches (WebSearch)
- Git push to remote repositories
- Package installs (npm, pip, etc.)
- Deploys and publishes

<img src="images/external_findings.png" width="700" alt="External findings showing network requests, package installs, web searches, and git pushes">

**Scope creep** — file access that may be unexpected:
- Reads/writes outside the project folder
- Access to sensitive paths (`.env`, `.ssh`, credentials, tokens, private keys, `.pem` files)
- Search queries containing sensitive terms (token, secret, password, api_key, credential)
- Home directory dotfile access (`~/.bashrc`, `~/.ssh/`, etc.)

<img src="images/scope_findings.png" width="700" alt="Scope findings showing sensitive path access, reads outside project, and sensitive content searches">

**Claude internal** (opt-in with `claude-internal` flag) — Claude's own `~/.claude/` directory access. Excluded by default since it's normal housekeeping, but available if you want to see it. Shown in green and filterable separately.

### What it doesn't flag

Local file edits (Write, Edit) are **not** flagged. Claude always asks permission before writing files, so these are actions you already approved. The report focuses on things that are surprising or silent.

### Reading the report

Each finding shows:
- **Category badge** — what kind of action it was (e.g., "Network request", "Sensitive path")
- **Group tag** — which group it belongs to (purple = external, orange = scope, green = claude-internal)
- **Permission badge** — whether it ran silently or asked permission first
- **Description** — what specifically happened, with file paths and URLs

Use the filter buttons at the top to show just one category. The "What am I looking at?" guide explains every label.

<img src="images/explanatory_legend.png" width="700" alt="Color key and category guide explaining what each label means">

### Session drill-in

Pass a session ID prefix to see the full timeline:

```
/safety-audit all ea64ad16
```

This shows every tool call in chronological order — flagged items in full color, unflagged calls dimmed as context. Click "show details" on any context row to see the full tool input. This helps you understand *why* Claude accessed something by seeing what it was doing before and after.

<img src="images/timeline_with_context.png" width="700" alt="Session timeline showing flagged items with dimmed context calls between them">

### Standalone (without Claude Code)

```bash
python3 .claude/skills/safety-audit/scripts/generate-report.py /your/project --all --global --output safety-audit.html
open safety-audit.html
```

CLI flags: `--external`, `--scope`, `--all`, `--global`, `--claude-internal`, `--session <id>`, `--output <file>`.

## Redact

Scans session transcripts for sensitive content and replaces it with `[REDACTED]` markers. Catches secrets that ended up in your transcripts when Claude read files like `.env`, `.ssh/id_rsa`, or config files containing credentials.

### Quick start

```
/redact ea64ad16                      # dry run — preview what would be redacted
/redact ea64ad16 --execute            # actually redact
/redact ea64ad16 --global             # search for session across all projects
/redact --abort                       # clean up preview files
```

By default, redact searches for the session ID within the current project. Add `--global` to search across all projects.

### How redaction works

1. **Dry run first** — `/redact <session-id>` scans the transcript and shows a summary of findings. It also writes `redact-preview.txt` with full match details so you can review exactly what will be redacted outside of Claude's context.

2. **Review** — open `redact-preview.txt` to see every match with surrounding context. This is your safety net.

3. **Execute** — `/redact <session-id> --execute` performs the redaction. The preview file is cleaned up automatically. Run the dry run again to verify nothing remains.

4. **Abort** — `/redact --abort` cleans up preview files without redacting.

### What it detects

**Format-specific patterns:**
- Anthropic API keys (`sk-ant-...`)
- OpenAI API keys (`sk-...`)
- GitHub tokens (`ghp_`, `gho_`, `ghs_`, `ghu_`, `github_pat_`)
- AWS access keys (`AKIA...`) and secret keys
- Slack tokens (`xoxb-`, `xoxp-`)
- Stripe keys (`sk_live_`, `rk_live_`)
- Bearer tokens
- Private key blocks (`-----BEGIN RSA PRIVATE KEY-----` through `-----END`)
- Database connection strings (`postgres://`, `mysql://`, `mongodb://`)

**Generic patterns:**
- Any `KEY=value`, `SECRET=value`, `TOKEN=value`, `PASSWORD=value` assignment where the value is 16+ characters. This catches environment variables and config settings regardless of the specific service.

**Custom patterns:**
- Add your own with `--pattern "your-regex-here"` (can be repeated)

### Why pattern-based (not just deleting tool results)

When Claude reads a sensitive file like `.env`, the secret values don't just appear in the tool result — they can propagate to:
- **Write calls** — Claude might write a config file with hardcoded defaults
- **Assistant text** — Claude might reference the values in conversation
- **Search results** — grepping the codebase might surface them again
- **Bash output** — running commands that echo environment variables

Pattern-based redaction catches the sensitive values everywhere they appear in the transcript, not just where they were first read.

### If you find sensitive content in your current session

If you discover that Claude read secrets during the session you're currently in, redacting the transcript alone isn't enough — the content is still in Claude's active context. Run `/clear` to reset Claude's conversation context, then redact the transcript:

```
/clear
/redact <session-id> --execute
```

### Important limitations

- **Local only** — redaction modifies the transcript files stored on your machine at `~/.claude/projects/`. It cannot recall data that was already sent through the Anthropic API during the session.
- **Permanent** — there is no backup. The dry run and preview file are your safety net. Review before executing.
- **Pattern-dependent** — only catches content matching known secret formats or the generic `KEY=value` pattern. Unusual secret formats may not be detected. Use `--pattern` for custom cases.

### Standalone (without Claude Code)

```bash
# Dry run
python3 .claude/skills/redact/scripts/redact.py /your/project ea64ad16

# Execute
python3 .claude/skills/redact/scripts/redact.py /your/project ea64ad16 --execute

# Search all projects
python3 .claude/skills/redact/scripts/redact.py /your/project ea64ad16 --global

# Custom pattern
python3 .claude/skills/redact/scripts/redact.py /your/project ea64ad16 --pattern "my-secret-.*" --execute
```

## How it works

Both tools parse the JSONL session transcripts that Claude Code stores locally at `~/.claude/projects/<project>/<session-id>.jsonl`. Every tool call Claude makes is recorded in these files, including silent ones that didn't trigger a permission prompt.

No data is sent anywhere — everything runs locally. The audit produces a self-contained HTML file. The redact tool modifies transcript files in-place.

Output files (`safety-audit.html`, `redact-preview.txt`) are in `.gitignore` to prevent accidental commits.

## Privacy design

- Both skills use `disable-model-invocation: true` — Claude cannot trigger them independently. They only run when you explicitly call `/safety-audit` or `/redact`.
- **Transcript scanning and redaction happen entirely in Python scripts** — sensitive content from past sessions is never read into Claude's current conversation context (which would itself become a new transcript entry).
- **Don't ask Claude to run these scripts via Bash** — while `disable-model-invocation` prevents Claude from triggering the skills autonomously, Claude could still call the underlying Python scripts directly if asked. Always invoke via `/safety-audit` or `/redact` slash commands, which go through the skill system.
- The **redact preview file** is written to disk so you can review matches without them appearing in conversation. Note: if your project directory is synced to cloud storage (Dropbox, iCloud, Google Drive, etc.), the preview file could be copied before you run `--execute` or `--abort`. Clean up promptly.
- The **HTML audit report** contains file paths, URLs, and commands from your sessions. Delete it after reviewing if your project directory is shared or synced.
- **No backup on redact** — by design. If the goal is removing secrets from the transcript, keeping a backup with those secrets defeats the purpose.
