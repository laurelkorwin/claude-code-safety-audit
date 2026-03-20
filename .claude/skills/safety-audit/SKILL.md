---
name: safety-audit
description: Generate an HTML safety audit of flagged tool calls across sessions. Shows network requests, package installs, out-of-scope reads/writes, sensitive path access, and other actions that touch private data or the outside world.
disable-model-invocation: true
argument-hint: "[flags] [session-id]"
---

Generate a safety audit showing flagged tool calls for this project.

## Steps

1. Parse `$ARGUMENTS` for flags and an optional session ID (UUID prefix). Flags the user can pass:

   Category flags:
   - `external` — network requests, package installs, git push, deploys
   - `scope` — out-of-scope reads/writes, sensitive path access, silent reads
   - `all` — all of the above

   Modifier flags:
   - `global` — scan sessions from ALL projects on the machine, not just the current one
   - `claude-internal` — include Claude's own `~/.claude/` access in scope findings (excluded by default since it's normal housekeeping)

   They can combine them freely (e.g. `/safety-audit external scope`, `/safety-audit all global`).

   If the argument looks like a UUID prefix (hex characters, 4+ chars), treat it as a session filter.

   If no category flags are provided, ask the user using AskUserQuestion which categories to include. Explain:

   **External** — actions that crossed the machine boundary: network requests, package installs, git push, deploys. Focused on the highest-risk actions.

   **Scope** — file reads and writes that targeted paths outside the project folder, accessed sensitive paths (like `.env`, `.ssh`, credentials, tokens), or happened silently without a permission prompt. Also flags whether each access was mentioned by the user or looks incidental. By default, Claude's own `~/.claude/` accesses are excluded — add `claude-internal` to include them.

   **All** — everything above.

   Also ask if they want to scan just this project or all projects (`global`).

2. Build the command flags and run the report generator:
   ```bash
   python3 "$CLAUDE_PROJECT_DIR/.claude/skills/safety-audit/scripts/generate-report.py" "$CLAUDE_PROJECT_DIR" <flags> --output safety-audit.html
   ```
   Map the user's chosen categories to CLI flags: `--external`, `--scope`, or `--all`.
   If the user specified `global`, add `--global`.
   If the user specified `claude-internal`, add `--claude-internal`.
   If the user specified a session ID, add `--session <id>`.

3. Open the report:
   ```bash
   open safety-audit.html
   ```

4. Tell the user:
   - The report is at `safety-audit.html` in the project root
   - How many sessions were scanned and how many flagged calls were found
   - If global was used: how many projects were scanned
   - If scope was included: how many scope findings were found and a brief summary of severity breakdown
   - They can filter to a specific session by running `/safety-audit <session-id-prefix>`
   - They can scan all projects with `/safety-audit <flags> global`
   - They can include Claude's own `~/.claude/` access with `claude-internal`
   - The file is self-contained HTML they can share or archive
   - Remind them that `safety-audit.html` contains action metadata (URLs, file paths, commands) — review before sharing
