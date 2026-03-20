---
name: redact
description: Scan Claude session transcripts for sensitive content (API keys, tokens, passwords, secrets) and optionally redact them. Dry-run by default — shows what would be redacted without changing anything.
disable-model-invocation: true
argument-hint: "<session-id> [--execute] [--pattern regex] [--abort]"
---

Scan a session transcript for sensitive content and optionally redact it.

## Steps

1. Parse `$ARGUMENTS` for:
   - A session ID (required — UUID or prefix)
   - `--execute` — actually perform the redaction (without this, it's a dry run)
   - `--pattern <regex>` — additional custom pattern to match
   - `--global` — search across all projects, not just the current one
   - `--abort` — clean up preview files without redacting (no session ID needed)

2. Run the redaction script:
   ```bash
   python3 "$CLAUDE_PROJECT_DIR/.claude/skills/redact/scripts/redact.py" "$CLAUDE_PROJECT_DIR" <session-id> [flags]
   ```
   Map arguments: `--execute`, `--pattern`, `--global`, `--abort`.

   IMPORTANT: Do NOT read the session JSONL file directly. The script handles all transcript access in Python without exposing content to the conversation context.

3. Display the script output to the user. The script will show:
   - In dry-run mode: a summary of what was found and what *would* be redacted
   - In execute mode: a summary of what was redacted and a confirmation

4. Remind the user:
   - Dry run is the default — nothing changes until they run with `--execute`
   - `--execute` performs the redaction immediately after showing the scan summary
   - Redaction is permanent with no backup — the dry run is the safety net
   - Redaction is local only — it doesn't un-send data that already went through the API
