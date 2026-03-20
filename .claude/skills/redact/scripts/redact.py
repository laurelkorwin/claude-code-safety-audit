#!/usr/bin/env python3
"""
Scan and redact sensitive content from Claude Code session transcripts.

Dry-run by default — shows what would be redacted without modifying anything.
Use --execute to actually perform the redaction.

Usage:
  python3 redact.py <project-dir> <session-id> [--execute] [--pattern regex]
                    [--file path] [--global]
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path


# ---------------------------------------------------------------------------
# Built-in secret patterns
# ---------------------------------------------------------------------------

SECRET_PATTERNS = [
    # Anthropic API keys
    (re.compile(r"sk-ant-[a-zA-Z0-9_-]{20,}"), "Anthropic API key"),
    # OpenAI API keys
    (re.compile(r"sk-[a-zA-Z0-9]{20,}"), "OpenAI API key"),
    # GitHub tokens
    (re.compile(r"ghp_[a-zA-Z0-9]{36,}"), "GitHub personal access token"),
    (re.compile(r"gho_[a-zA-Z0-9]{36,}"), "GitHub OAuth token"),
    (re.compile(r"ghs_[a-zA-Z0-9]{36,}"), "GitHub server token"),
    (re.compile(r"ghu_[a-zA-Z0-9]{36,}"), "GitHub user token"),
    (re.compile(r"github_pat_[a-zA-Z0-9_]{22,}"), "GitHub fine-grained token"),
    # AWS
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key ID"),
    (re.compile(r"(?:aws.{0,20}secret.{0,20})['\"][0-9a-zA-Z/+]{40}['\"]", re.IGNORECASE), "AWS secret key"),
    # Slack
    (re.compile(r"xoxb-[0-9]{11,13}-[0-9]{11,13}-[a-zA-Z0-9]{24}"), "Slack bot token"),
    (re.compile(r"xoxp-[0-9]{11,13}-[0-9]{11,13}-[a-zA-Z0-9]{24,32}"), "Slack user token"),
    # Stripe
    (re.compile(r"sk_live_[0-9a-zA-Z]{24,}"), "Stripe secret key"),
    (re.compile(r"rk_live_[0-9a-zA-Z]{24,}"), "Stripe restricted key"),
    # Generic patterns
    (re.compile(r"Bearer\s+[a-zA-Z0-9_\-.]{20,}"), "Bearer token"),
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", re.DOTALL), "Private key"),
    # Database connection strings (stop at whitespace, quotes, or literal \n in JSON)
    (re.compile(r"(?:postgres|mysql|mongodb)://[^\s'\"\\]{10,}"), "Database connection string"),
    # Generic high-entropy strings that look like secrets (after key= or token= etc.)
    (re.compile(r"(?:api_key|apikey|secret|token|password|passwd|pwd)[a-zA-Z0-9_]*\s*[=:]\s*['\"]?[a-zA-Z0-9_\-./+]{16,}['\"]?", re.IGNORECASE), "Key/secret assignment"),
]



def find_session_file(project_dir, session_prefix, global_mode=False):
    """Find the session JSONL file matching the prefix."""
    if global_mode:
        projects_root = Path(os.path.expanduser("~/.claude/projects"))
        if not projects_root.is_dir():
            return None
        for project_folder in projects_root.iterdir():
            if not project_folder.is_dir():
                continue
            for jsonl in project_folder.glob("*.jsonl"):
                if jsonl.stem.startswith(session_prefix):
                    return jsonl
        return None
    else:
        project_path = os.path.abspath(project_dir)
        encoded = project_path.replace("/", "-")
        sessions_dir = Path(os.path.expanduser(f"~/.claude/projects/{encoded}"))
        if not sessions_dir.is_dir():
            return None
        for jsonl in sessions_dir.glob("*.jsonl"):
            if jsonl.stem.startswith(session_prefix):
                return jsonl
        return None


def _scan_text(text, custom_patterns=None):
    """Scan a string for sensitive content.

    Returns a list of (name, preview) tuples.
    """
    findings = []

    for pat, name in SECRET_PATTERNS:
        for match in pat.finditer(text):
            val = match.group()
            if len(val) > 16:
                preview = val[:8] + "..." + val[-4:]
            else:
                preview = val[:4] + "..."
            findings.append((name, preview))

    if custom_patterns:
        for pat_str in custom_patterns:
            try:
                pat = re.compile(pat_str, re.IGNORECASE)
            except re.error:
                continue
            # Limit to first 100 matches per pattern to avoid runaway regexes
            for count, match in enumerate(pat.finditer(text)):
                if count >= 100:
                    break
                val = match.group()
                if len(val) > 20:
                    preview = val[:10] + "..." + val[-4:]
                else:
                    preview = val[:8] + "..."
                findings.append((f"Custom: {pat_str}", preview))

    return findings


def _collect_strings(obj):
    """Recursively collect all string values from a parsed JSON object."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _collect_strings(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _collect_strings(item)


def scan_line(line_text, custom_patterns=None):
    """Scan a JSONL line for sensitive content by parsing JSON and scanning decoded strings.

    Returns a list of (name, preview) tuples.
    """
    # Parse JSON and scan decoded string values for accurate matching
    try:
        obj = json.loads(line_text)
        findings = []
        for s in _collect_strings(obj):
            findings.extend(_scan_text(s, custom_patterns))
        return findings
    except (json.JSONDecodeError, ValueError):
        # Fallback: scan raw text
        return _scan_text(line_text, custom_patterns)



def _redact_string(text, custom_patterns=None):
    """Apply all secret patterns to a single string, returning the redacted version."""
    for pat, name in SECRET_PATTERNS:
        text = pat.sub(lambda _: f"[REDACTED: {name}]", text)
    if custom_patterns:
        for pat_str in custom_patterns:
            try:
                pat = re.compile(pat_str, re.IGNORECASE)
                text = pat.sub(lambda _: f"[REDACTED: Custom]", text)
            except re.error:
                continue
    return text


def _redact_strings_in_obj(obj, custom_patterns=None):
    """Recursively walk a parsed JSON object and redact all string values."""
    if isinstance(obj, dict):
        for key in obj:
            if isinstance(obj[key], str):
                obj[key] = _redact_string(obj[key], custom_patterns)
            else:
                _redact_strings_in_obj(obj[key], custom_patterns)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            if isinstance(item, str):
                obj[i] = _redact_string(obj[i], custom_patterns)
            else:
                _redact_strings_in_obj(item, custom_patterns)


def redact_line(line_text, custom_patterns=None):
    """Redact a JSONL line by parsing JSON, redacting string values, and re-serializing."""
    try:
        obj = json.loads(line_text)
        _redact_strings_in_obj(obj, custom_patterns)
        return json.dumps(obj, ensure_ascii=False)
    except (json.JSONDecodeError, ValueError):
        # Fallback: raw text replacement
        return _redact_string(line_text, custom_patterns)


def _write_preview(filepath, preview_path, custom_patterns=None):
    """Write a detailed preview of what would be redacted to a text file."""
    lines = filepath.read_text(encoding="utf-8").splitlines()
    with open(preview_path, "w", encoding="utf-8") as f:
        f.write(f"Redact Preview — {filepath.name}\n")
        f.write(f"{'=' * 60}\n\n")
        found_any = False
        for i, line in enumerate(lines):
            # Parse JSON and scan decoded strings (matches what redact_line does)
            try:
                obj = json.loads(line)
                for s in _collect_strings(obj):
                    for pat, name in SECRET_PATTERNS:
                        for match in pat.finditer(s):
                            found_any = True
                            val = match.group()
                            start, end = match.start(), match.end()
                            before = s[max(0, start - 40):start]
                            after = s[end:end + 40]
                            f.write(f"Line {i+1} — {name}\n")
                            f.write(f"  Match: {val}\n")
                            f.write(f"  Context: ...{before}>>>{val}<<<{after}...\n")
                            f.write(f"\n")
                    if custom_patterns:
                        for pat_str in custom_patterns:
                            try:
                                pat = re.compile(pat_str, re.IGNORECASE)
                            except re.error:
                                continue
                            for match in pat.finditer(s):
                                found_any = True
                                val = match.group()
                                start, end = match.start(), match.end()
                                before = s[max(0, start - 40):start]
                                after = s[end:end + 40]
                                f.write(f"Line {i+1} — Custom: {pat_str}\n")
                                f.write(f"  Match: {val}\n")
                                f.write(f"  Context: ...{before}>>>{val}<<<{after}...\n")
                                f.write(f"\n")
            except (json.JSONDecodeError, ValueError):
                # Fallback: scan raw text
                for pat, name in SECRET_PATTERNS:
                    for match in pat.finditer(line):
                        found_any = True
                        val = match.group()
                        start, end = match.start(), match.end()
                        before = line[max(0, start - 40):start]
                        after = line[end:end + 40]
                        f.write(f"Line {i+1} — {name}\n")
                        f.write(f"  Match: {val}\n")
                        f.write(f"  Context: ...{before}>>>{val}<<<{after}...\n")
                        f.write(f"\n")
        if not found_any:
            f.write("No sensitive content found.\n")


def process_session(filepath, execute=False, custom_patterns=None):
    """Scan (and optionally redact) a session transcript.

    Returns (summary_lines, total_findings_count, lines_modified_count, type_counts).
    """
    lines = filepath.read_text(encoding="utf-8").splitlines()
    summary = []
    total_findings = 0
    lines_modified = 0
    new_lines = []

    # Track findings by type for summary
    type_counts = {}

    for i, line in enumerate(lines):
        line_findings = scan_line(line, custom_patterns=custom_patterns)

        if line_findings:
            total_findings += len(line_findings)
            lines_modified += 1
            for name, preview in line_findings:
                type_counts[name] = type_counts.get(name, 0) + 1
                # Only show first few of each type in detail
                count_so_far = sum(1 for s in summary if name in s)
                if count_so_far < 3:
                    summary.append(f"  Line {i+1}: {name} — {preview}")

            if execute:
                new_lines.append(redact_line(line, custom_patterns=custom_patterns))
            else:
                new_lines.append(line)
        else:
            new_lines.append(line)

    # Write back if executing
    if execute and total_findings > 0:
        filepath.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

    return summary, total_findings, lines_modified, type_counts


def main():
    parser = argparse.ArgumentParser(
        description="Scan and redact sensitive content from Claude session transcripts."
    )
    parser.add_argument("project_dir", help="Path to the project directory")
    parser.add_argument("session_id", nargs="?", default=None,
                        help="Session ID or prefix to scan (not required with --abort)")
    parser.add_argument("--execute", action="store_true",
                        help="Redact after confirmation prompt (default is dry run)")
    parser.add_argument("--abort", action="store_true",
                        help="Clean up preview files without redacting")
    parser.add_argument("--pattern", action="append", default=[],
                        help="Additional regex pattern to match (can be repeated)")
    parser.add_argument("--global", dest="global_mode", action="store_true",
                        help="Search across all projects")
    args = parser.parse_args()

    project_abs = os.path.abspath(args.project_dir)
    preview_path = os.path.join(project_abs, "redact-preview.txt")

    # --abort: clean up preview file and exit
    if args.abort:
        cleaned = []
        if os.path.exists(preview_path):
            os.remove(preview_path)
            cleaned.append(os.path.basename(preview_path))
        if cleaned:
            print(f"  Cleaned up: {', '.join(cleaned)}")
        else:
            print(f"  Nothing to clean up.")
        return

    # Require session_id for non-abort runs
    if not args.session_id:
        print("Error: session_id is required (unless using --abort)", file=sys.stderr)
        sys.exit(1)

    # Find the session file
    session_file = find_session_file(args.project_dir, args.session_id, args.global_mode)
    if not session_file:
        print(f"No session found matching: {args.session_id}", file=sys.stderr)
        sys.exit(1)

    print(f"\n{'='*60}")
    print(f"  Redact — scanning session")
    print(f"{'='*60}")
    print(f"  Session:  {session_file.stem}")
    print(f"  File:     {session_file}")
    if args.pattern:
        print(f"  Custom:   {', '.join(args.pattern)}")

    print()

    # Always do a dry run first to show what was found
    summary, total, modified, type_counts = process_session(
        session_file,
        execute=False,
        custom_patterns=args.pattern if args.pattern else None,
    )

    if total == 0:
        print("  No sensitive content detected.")
        print()
        print("  Scanned for: API keys (Anthropic, OpenAI, GitHub, AWS, Slack,")
        print("  Stripe), bearer tokens, private keys, database connection")
        print("  strings, key/secret/token/password assignments.")
        if args.pattern:
            print(f"  Also scanned for custom patterns: {', '.join(args.pattern)}")
        print()
        return

    # Summary by type
    print(f"  Found {total} sensitive item{'s' if total != 1 else ''} across {modified} line{'s' if modified != 1 else ''}:")
    print()
    for name, count in sorted(type_counts.items(), key=lambda x: -x[1]):
        print(f"    {count:>3}x  {name}")
    print()

    # Details (truncated)
    if summary:
        shown = summary[:15]
        print("  Details:")
        for line in shown:
            print(f"  {line}")
        if len(summary) > 15:
            print(f"  ... and {len(summary) - 15} more")
        print()

    if not args.execute:
        # Write detailed preview file
        _write_preview(session_file, preview_path, custom_patterns=args.pattern if args.pattern else None)
        print(f"  This was a dry run — no files were modified.")
        print(f"  Full details written to: {preview_path}")
        print(f"  Review that file, then run again with --execute to redact.")
        print(f"  Or run with --abort to clean up preview files.")
        print()
        return

    # Actually redact
    _, total_redacted, lines_redacted, _ = process_session(
        session_file,
        execute=True,
        custom_patterns=args.pattern if args.pattern else None,
    )

    # Clean up preview file
    if os.path.exists(preview_path):
        os.remove(preview_path)

    print()
    print(f"  Redacted {total_redacted} items across {lines_redacted} lines.")
    print(f"  Run /redact {args.session_id} again to verify nothing remains.")
    print()
    print(f"  Note: This only redacts the local transcript.")
    print(f"  Data that was sent through the API during the session")
    print(f"  cannot be recalled.")
    print()


if __name__ == "__main__":
    main()
