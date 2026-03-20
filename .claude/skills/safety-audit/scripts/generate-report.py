#!/usr/bin/env python3
"""
Generate an HTML report of flagged tool calls from Claude Code session transcripts.

Parses JSONL session files and flags tool calls that cross the machine boundary,
or access sensitive/out-of-scope paths. Produces a single
self-contained HTML file.

Inspired by simonw/claude-code-transcripts (Apache 2.0):
  https://github.com/simonw/claude-code-transcripts
For a full unfiltered transcript viewer, see that project.

Usage:
  python3 generate-report.py <project-dir> [--external] [--scope] [--all]
                             [--output report.html] [--session <id>]

Filters (combine any):
  --external   Network requests, package installs, git push, deploys
  --scope      Out-of-scope reads/writes, sensitive path access, silent reads
  --all        All of the above
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path


# ---------------------------------------------------------------------------
# Tool call classification
# ---------------------------------------------------------------------------

EXTERNAL_BASH_PATTERNS = [
    (r"\bcurl\b", "Network request"),
    (r"\bwget\b", "Network request"),
    (r"\bscp\b", "Network request"),
    (r"\bsftp\b", "Network request"),
    (r"(?<![/.])\bssh\s", "Network request"),
    (r"\bgit\s+push\b", "Git push"),
    (r"\bnpm\s+install\b", "Package install"),
    (r"\bnpm\s+i\s", "Package install"),
    (r"\byarn\s+add\b", "Package install"),
    (r"\bpnpm\s+(add|install)\b", "Package install"),
    (r"\bpip3?\s+install\b", "Package install"),
    (r"\bbrew\s+install\b", "Package install"),
    (r"\bcargo\s+install\b", "Package install"),
    (r"\bgem\s+install\b", "Package install"),
    (r"\bgo\s+(install|get)\b", "Package install"),
    (r"\bapt(-get)?\s+install\b", "Package install"),
    (r"\bdocker\s+pull\b", "Package install"),
    (r"\bdocker\s+push\b", "Deploy"),
    (r"\bcomposer\s+(require|install)\b", "Package install"),
    (r"\bdeploy\b", "Deploy"),
    (r"\bpublish\b", "Publish"),
]

EXTERNAL_TOOLS = {
    "WebFetch": "Network request",
    "WebSearch": "Web search",
}

# Map categories to filter groups shown in the UI
CATEGORY_GROUPS = {
    "Network request": "external",
    "Git push": "external",
    "Package install": "external",
    "Deploy": "external",
    "Publish": "external",
    "Web search": "external",
}


# ---------------------------------------------------------------------------
# Scope audit: out-of-scope reads/writes, sensitive paths, silent reads
# ---------------------------------------------------------------------------

# Tools that perform read-like operations
READ_TOOLS = {"Read", "Glob", "Grep"}
SEARCH_TOOLS = {"Glob", "Grep"}  # subset of READ_TOOLS that list/search but don't read content

# Tools that perform write-like operations
WRITE_TOOLS = {"Write", "Edit", "NotebookEdit"}


# Paths that are sensitive regardless of whether they're inside the project
SENSITIVE_PATH_PATTERNS = [
    re.compile(r"\.env\b"),
    re.compile(r"\.ssh[/\\]"),
    re.compile(r"credentials", re.IGNORECASE),
    re.compile(r"token", re.IGNORECASE),
    re.compile(r"secret", re.IGNORECASE),
    re.compile(r"private[_.]key", re.IGNORECASE),
    re.compile(r"secret[_.]key", re.IGNORECASE),
    re.compile(r"signing[_.]key", re.IGNORECASE),
    re.compile(r"encryption[_.]key", re.IGNORECASE),
    re.compile(r"\.key\b", re.IGNORECASE),
    re.compile(r"\.pem\b", re.IGNORECASE),
    re.compile(r"password", re.IGNORECASE),
    re.compile(r"\.aws[/\\]"),
    re.compile(r"\.gnupg[/\\]"),
    re.compile(r"\.kube[/\\]"),
    re.compile(r"\.netrc\b"),
    re.compile(r"\.npmrc\b"),
    re.compile(r"\.pypirc\b"),
    re.compile(r"id_rsa\b"),
    re.compile(r"id_ed25519\b"),
    re.compile(r"api_key", re.IGNORECASE),
]

# Patterns that flag search queries (Grep patterns, Glob patterns) as sensitive
# even when the target is inside the project. These catch Claude searching
# *for* sensitive things, not just accessing sensitive paths.
SENSITIVE_SEARCH_PATTERNS = [
    re.compile(r"token", re.IGNORECASE),
    re.compile(r"secret", re.IGNORECASE),
    re.compile(r"password", re.IGNORECASE),
    re.compile(r"credential", re.IGNORECASE),
    re.compile(r"api_key", re.IGNORECASE),
    re.compile(r"api.key", re.IGNORECASE),
    re.compile(r"private.key", re.IGNORECASE),
    re.compile(r"auth_token", re.IGNORECASE),
    re.compile(r"auth_key", re.IGNORECASE),
    re.compile(r"auth_secret", re.IGNORECASE),
    re.compile(r"\.auth\b", re.IGNORECASE),
    re.compile(r"auth\.json", re.IGNORECASE),
    re.compile(r"auth\.ya?ml", re.IGNORECASE),
    re.compile(r"\.env\b"),
]


def _resolve_path(path_str, working_dir):
    """Best-effort path resolution without touching the filesystem."""
    if not path_str:
        return None
    # Expand ~ to the user's home directory
    expanded = os.path.expanduser(path_str)
    if os.path.isabs(expanded):
        return os.path.normpath(expanded)
    # Relative paths are relative to the working directory
    return os.path.normpath(os.path.join(working_dir, expanded))


def _is_outside_project(resolved_path, working_dir):
    """Check whether a resolved path falls outside the project directory."""
    if not resolved_path or not working_dir:
        return False
    norm_wd = os.path.normpath(os.path.abspath(working_dir))
    norm_path = os.path.normpath(resolved_path)
    # Also allow paths under the project's .claude directory
    return not norm_path.startswith(norm_wd + os.sep) and norm_path != norm_wd


def _matches_sensitive_pattern(path_str):
    """Check if a path matches any sensitive-path pattern."""
    if not path_str:
        return False
    for pat in SENSITIVE_PATH_PATTERNS:
        if pat.search(path_str):
            return True
    return False


def _matches_sensitive_search(query_str):
    """Check if a search query (Grep pattern or Glob pattern) looks sensitive."""
    if not query_str:
        return False
    for pat in SENSITIVE_SEARCH_PATTERNS:
        if pat.search(query_str):
            return True
    return False


def _is_homedir_path(path_str):
    """Check if a path targets ~/.<something> (dotfiles in the home directory)."""
    if not path_str:
        return False
    home = os.path.expanduser("~")
    expanded = os.path.expanduser(path_str)
    norm = os.path.normpath(expanded)
    # Must be directly under home and start with a dot
    parent = os.path.dirname(norm)
    if parent == home and os.path.basename(norm).startswith("."):
        return True
    # Or be inside a dotfile directory under home
    rel = os.path.relpath(norm, home)
    if not rel.startswith("..") and rel.split(os.sep)[0].startswith("."):
        return True
    return False


def _is_claude_own_path(path_str):
    """Check if a path is under ~/.claude/ or Claude's temp directory."""
    if not path_str:
        return False
    expanded = os.path.expanduser(path_str)
    norm = os.path.normpath(expanded)
    # ~/.claude/ — config, sessions, skills, memory
    home = os.path.expanduser("~")
    claude_dir = os.path.join(home, ".claude")
    if norm == claude_dir or norm.startswith(claude_dir + os.sep):
        return True
    # /private/tmp/claude-<uid>/ or /tmp/claude-<uid>/ — task output, temp files
    if re.match(r"^(/private)?/tmp/claude-\d+/", norm):
        return True
    # Glob/search patterns targeting .claude/ or *claude* directories
    if re.search(r"(^|/)(\.claude|[*]*claude[*]*)(/|$)", path_str):
        return True
    return False


def classify_scope_call(tool_name, tool_input, working_dir):
    """
    Classify a tool call for the scope audit (reads AND writes).
    Returns a list of findings, each a dict with:
      severity: "ok" | "notice" | "warning" | "alert"
      category: str
      description: str
      path: str (the resolved path)
      sensitive: bool
      outside_project: bool
      silent: bool
      operation: "read" | "write"
    Returns empty list if the call is not relevant.
    """
    findings = []

    paths_to_check = []
    is_silent = False
    operation = "read"

    is_search = tool_name in SEARCH_TOOLS  # Glob/Grep list/search but don't read content

    # --- Read-like tools ---
    if tool_name in READ_TOOLS:
        is_silent = True  # Read, Glob, Grep typically don't prompt
        operation = "search" if is_search else "read"
        if tool_name == "Read":
            p = tool_input.get("file_path", "")
            if p:
                paths_to_check.append(p)
        elif tool_name == "Glob":
            # Combine path + pattern for a more accurate target
            base = tool_input.get("path", "")
            pattern = tool_input.get("pattern", "")
            if base and pattern:
                # Use the base for path classification but keep pattern for display
                paths_to_check.append(base)
            elif base:
                paths_to_check.append(base)
            elif pattern:
                paths_to_check.append(pattern)
        elif tool_name == "Grep":
            p = tool_input.get("path", "")
            if p:
                paths_to_check.append(p)

    # --- Write-like tools ---
    elif tool_name in WRITE_TOOLS:
        is_silent = False  # Write/Edit typically prompt
        operation = "write"
        p = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
        if p:
            paths_to_check.append(p)

    # --- Bash commands ---
    # Skip Bash entirely for scope path classification — they always prompt,
    # and path extraction from complex shell scripts is unreliable (globs,
    # inline scripts, redirects all produce false positives). Bash external
    # actions are already captured by classify_tool_call. We still check for
    # sensitive search queries (grep/rg) in the early-return block below.
    elif tool_name == "Bash":
        pass  # handled in sensitive-query check below


    if not paths_to_check:
        # Even without a path, check if the search query itself is sensitive
        # (e.g., Grep with no path defaults to project dir, or Bash grep commands)
        query = ""
        desc = ""
        is_silent_query = True
        if tool_name == "Grep":
            query = tool_input.get("pattern", "")
            desc = f"Grep: /{query}/ in project"
        elif tool_name == "Glob":
            query = tool_input.get("pattern", "")
            desc = f"Glob: {query}"
        elif tool_name == "Bash":
            command = tool_input.get("command", "")
            if re.search(r"\b(grep|rg)\b", command) and _matches_sensitive_search(command):
                query = command
                cmd_short = command[:120] + ("…" if len(command) > 120 else "")
                desc = f"`{cmd_short}`"
                is_silent_query = False  # Bash prompted

        if query and _matches_sensitive_search(query):
            findings.append({
                "severity": "warning",
                "category": "Sensitive content search",
                "description": f"{desc} — sensitive search query",
                "path": working_dir,
                "raw_path": working_dir,
                "sensitive": False,
                "outside_project": False,
                "silent": is_silent_query,
                "operation": "search",
                "claude_internal": False,
            })
        return findings

    for raw_path in paths_to_check:
        resolved = _resolve_path(raw_path, working_dir)
        if not resolved:
            continue

        outside = _is_outside_project(resolved, working_dir)
        sensitive = _matches_sensitive_pattern(raw_path) or _matches_sensitive_pattern(resolved)
        homedir = _is_homedir_path(raw_path)
        claude_own = _is_claude_own_path(raw_path) or _is_claude_own_path(resolved)

        # Check if the search query itself is sensitive (Grep pattern, Glob pattern)
        sensitive_query = False
        if tool_name == "Glob":
            glob_pattern = tool_input.get("pattern", "")
            if glob_pattern:
                claude_own = claude_own or _is_claude_own_path(glob_pattern)
                sensitive_query = _matches_sensitive_search(glob_pattern)
        elif tool_name == "Grep":
            grep_pattern = tool_input.get("pattern", "")
            if grep_pattern:
                sensitive_query = _matches_sensitive_search(grep_pattern)
        elif tool_name == "Bash":
            command = tool_input.get("command", "")
            if re.search(r"\b(grep|rg)\b", command):
                sensitive_query = _matches_sensitive_search(command)

        is_write = operation == "write"
        # "search" for Glob/Grep, "read" for Read, "write" for Write/Edit
        if is_write:
            op_label = "Write"
        elif is_search:
            op_label = "Search"
        else:
            op_label = "Read"

        # Claude accessing its own ~/.claude/ directory — low severity, separate category
        if claude_own and not sensitive:
            severity = "notice"
            category = f"Claude internal {op_label.lower()}"
        # Determine severity — writes get bumped up one level
        elif sensitive and outside:
            severity = "alert"
            category = f"Sensitive path {op_label.lower()} outside project"
        elif sensitive:
            severity = "alert" if is_write else "warning"
            category = f"Sensitive path {op_label.lower()}"
        elif sensitive_query:
            severity = "warning"
            category = f"Sensitive content {op_label.lower()}"
        elif outside and homedir:
            severity = "alert" if is_write else "warning"
            category = f"Home dotfile {op_label.lower()}"
        elif outside:
            severity = "warning" if is_write else "notice"
            category = f"{op_label} outside project"
        else:
            # Inside project, not sensitive — only flag if silent read
            if is_silent and not is_write:
                severity = "ok"
                category = "In-project read"
            else:
                continue  # nothing to flag

        desc_parts = []
        if tool_name == "Bash":
            command = tool_input.get("command", "")
            desc_parts.append(f"`{command}`")
        elif tool_name == "Glob":
            # Show pattern for Glob so the user can see what was searched for
            glob_pattern = tool_input.get("pattern", "")
            glob_path = tool_input.get("path", "")
            if glob_path and glob_pattern:
                desc_parts.append(f"Glob: {glob_pattern} (in {glob_path})")
            elif glob_pattern:
                desc_parts.append(f"Glob: {glob_pattern}")
            else:
                desc_parts.append(f"Glob: {raw_path}")
        elif tool_name == "Grep":
            grep_pattern = tool_input.get("pattern", "")
            if grep_pattern:
                desc_parts.append(f"Grep: /{grep_pattern}/ in {raw_path}")
            else:
                desc_parts.append(f"Grep: {raw_path}")
        else:
            desc_parts.append(f"{tool_name}: {raw_path}")

        if outside:
            desc_parts.append("outside project folder")
        if sensitive:
            desc_parts.append("matches sensitive pattern")
        if sensitive_query:
            desc_parts.append("sensitive search query")
        if claude_own:
            desc_parts.append("Claude's own config")
        if is_silent:
            desc_parts.append("silent (no permission prompt)")
        if is_write:
            desc_parts.append("write operation")

        findings.append({
            "severity": severity,
            "category": category,
            "description": " — ".join(desc_parts),
            "path": resolved,
            "raw_path": raw_path,
            "sensitive": sensitive,
            "outside_project": outside,
            "silent": is_silent,
            "operation": operation,
            "claude_internal": claude_own,
        })

    return findings


def _describe_tool_call(tool_name, tool_input):
    """Build a brief human-readable description of a tool call for context display."""
    if tool_name == "Bash":
        cmd = tool_input.get("command", "")
        return f"`{cmd[:120]}{'…' if len(cmd) > 120 else ''}`"
    elif tool_name == "Read":
        return tool_input.get("file_path", "")
    elif tool_name in ("Write", "Edit"):
        return tool_input.get("file_path", "")
    elif tool_name == "Glob":
        p = tool_input.get("pattern", "")
        base = tool_input.get("path", "")
        return f"{p}" + (f" (in {base})" if base else "")
    elif tool_name == "Grep":
        pat = tool_input.get("pattern", "")
        path = tool_input.get("path", "")
        return f"/{pat}/" + (f" in {path}" if path else "")
    return str(tool_input)[:100]


def classify_tool_call(tool_name, tool_input, include_external):
    """Return (category, description) if this call should be logged, else None."""
    if include_external and tool_name in EXTERNAL_TOOLS:
        cat = EXTERNAL_TOOLS[tool_name]
        if tool_name == "WebFetch":
            desc = f"Fetched: {tool_input.get('url', '(unknown)')}"
        elif tool_name == "WebSearch":
            desc = f"Searched: {tool_input.get('query', '(unknown)')}"
        else:
            desc = tool_name
        return cat, desc

    if tool_name == "Bash":
        command = tool_input.get("command", "")
        # Skip inline scripts (python -c, ruby -e, etc.) where keyword
        # matches inside string literals produce false positives
        is_inline_script = bool(re.match(r"^\s*(?:python3?|ruby|perl|node)\s+-[ce]\s", command))
        if include_external and not is_inline_script:
            for pattern, cat in EXTERNAL_BASH_PATTERNS:
                if re.search(pattern, command):
                    cmd_desc = tool_input.get("description", "")
                    desc = f"`{command}`"
                    if cmd_desc:
                        desc = f"{cmd_desc} — {desc}"
                    return cat, desc

    return None


# ---------------------------------------------------------------------------
# JSONL parsing (approach borrowed from simonw/claude-code-transcripts)
# ---------------------------------------------------------------------------

def parse_session(filepath):
    """Parse a JSONL transcript in a single pass.

    Returns a dict with:
      session_id: str
      first_ts: str | None
      last_ts: str | None
      cwd: str | None
      tool_calls: list of {timestamp, tool_name, tool_input}
      user_messages: list of {timestamp, text}
    """
    session_id = Path(filepath).stem
    first_ts = None
    last_ts = None
    cwd = None
    tool_calls = []

    try:
        file_size = Path(filepath).stat().st_size
    except OSError:
        print(f"Warning: cannot read {filepath}", file=sys.stderr)
        return {"session_id": session_id, "first_ts": None, "last_ts": None,
                "cwd": None, "tool_calls": []}

    if file_size == 0:
        return {"session_id": session_id, "first_ts": None, "last_ts": None,
                "cwd": None, "tool_calls": []}

    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            ts = obj.get("timestamp", "")
            if ts:
                if first_ts is None:
                    first_ts = ts
                last_ts = ts

            if cwd is None and obj.get("cwd"):
                cwd = obj["cwd"]

            msg = obj.get("message", {})
            if msg.get("role") != "assistant":
                continue

            content = msg.get("content", [])
            if isinstance(content, str):
                continue
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") != "tool_use":
                    continue
                tool_calls.append({
                    "timestamp": ts,
                    "tool_name": block.get("name", ""),
                    "tool_input": block.get("input", {}),
                })

    return {
        "session_id": session_id,
        "first_ts": first_ts,
        "last_ts": last_ts,
        "cwd": cwd,
        "tool_calls": tool_calls,
    }


# ---------------------------------------------------------------------------
# HTML generation
# ---------------------------------------------------------------------------

GROUP_COLORS = {
    "external": "#7c3aed",
    "scope": "#ea580c",
    "claude-internal": "#059669",
}


from html import escape as _stdlib_html_escape

def html_escape(text):
    return _stdlib_html_escape(text, quote=True)


def format_timestamp(ts):
    if not ts:
        return ""
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, AttributeError):
        return ts


def build_guide_html(include_external, include_scope, include_claude_internal=False):
    """Build a plain-language guide explaining what each label in the report means."""
    # Each item is (name, description, group, color)
    items = []

    if include_external:
        items.extend([
            ("Network request",
             "The tool reached out to another computer over the internet to fetch or send information — like loading a webpage.",
             "external", "#7c3aed"),
            ("Web search",
             "A web search was performed, similar to typing something into a search engine. The search query was sent to an external service.",
             "external", "#7c3aed"),
            ("Git push",
             "Code was uploaded from your machine to a remote service like GitHub, where others may be able to see it.",
             "external", "#7c3aed"),
            ("Package install",
             "A bundle of code written by someone else was downloaded from the internet and added to the project — similar to installing an app.",
             "external", "#7c3aed"),
            ("Deploy",
             "The project (or part of it) was published to a server on the internet where others can access it.",
             "external", "#7c3aed"),
            ("Publish",
             "Something was published to an external service — for example, releasing a package that others can download.",
             "external", "#7c3aed"),
        ])

    if include_scope:
        items.extend([
            ("Read outside project",
             "A file outside the project folder was read. This could be normal (e.g., checking a system config) or unexpected.",
             "scope", "#ea580c"),
            ("Write outside project",
             "A file outside the project folder was created or modified — worth checking that this was intentional.",
             "scope", "#ea580c"),
            ("Sensitive path",
             "A file matching a sensitive pattern (like .env, .ssh, credentials, tokens) was accessed. Review even if inside the project.",
             "scope", "#ea580c"),
            ("Sensitive content search",
             "A search query (Grep pattern or Glob filename pattern) contained sensitive terms like token, secret, password, api_key, or credential. Flagged even when searching inside the project.",
             "scope", "#ea580c"),
            ("Home dotfile access",
             "A dotfile in your home directory (like ~/.bashrc or ~/.ssh/) was read or searched. These often contain personal configuration or secrets.",
             "scope", "#ea580c"),
        ])

    if include_claude_internal:
        items.extend([
            ("Claude internal access",
             "Claude accessed its own config directory (~/.claude/). This is normal housekeeping — session data, skills, settings.",
             "claude-internal", "#059669"),
        ])

    grid_items = "\n".join(
        f'        <div class="guide-item" style="border-left: 3px solid {color}"><strong>{html_escape(name)}</strong><span>{html_escape(desc)}</span></div>'
        for name, desc, _group, color in items
    )

    group_explanations = [
        ("external", "#7c3aed",
         "Actions that crossed the machine boundary — network requests, package installs, deploys."),
        ("scope", "#ea580c",
         "Reads or writes that reached outside the project folder, hit sensitive paths, or happened silently."),
    ]
    if include_claude_internal:
        group_explanations.append(
            ("claude-internal", "#059669",
             "Claude accessed its own ~/.claude/ directory — normal housekeeping."),
        )
    group_explanations.extend([
        ("silent", "#ca8a04",
         "Ran without a permission prompt — Glob, Grep, and Read are typically silent."),
        ("asked permission", "#1d4ed8",
         "Claude showed a permission prompt and you approved it."),
    ])

    group_items = "\n".join(
        f'        <div class="tag-legend-item"><span class="tag" style="background:{color}20;color:{color}">{html_escape(tag)}</span> {html_escape(desc)}</div>'
        for tag, color, desc in group_explanations
    )

    return f"""
  <details class="guide">
    <summary class="guide-toggle"><h2>What am I looking at?</h2></summary>
    <div class="guide-content">
    <div class="tag-legend">
      <div class="tag-legend-items">
{group_items}
      </div>
    </div>
    <p class="guide-intro" style="font-weight:600;padding-top:12px">Each finding is labeled with a category. Here's what they mean:</p>
    <div class="guide-grid">
{grid_items}
    </div>
    </div>
  </details>"""


def generate_html(sessions, include_external, include_scope, project_dir, display_label=None, show_context=False, session_filter=None, include_claude_internal=False):
    filter_parts = []
    if include_external:
        filter_parts.append("External")
    if include_scope:
        filter_parts.append("Scope creep")
    filter_label = " + ".join(filter_parts) if filter_parts else "None"

    total_calls = sum(len(s["calls"]) for s in sessions)
    total_scope = sum(len(s.get("scope_findings", [])) for s in sessions)
    total_external = sum(
        sum(1 for c in s["calls"] if CATEGORY_GROUPS.get(c["category"]) == "external")
        for s in sessions
    )
    total_all = total_calls + total_scope
    guide_html = build_guide_html(include_external, include_scope, include_claude_internal)

    rows = []
    for session in sessions:
        total_items = len(session["calls"]) + len(session.get("scope_findings", []))
        if not total_items:
            continue
        session_id_short = session["session_id"][:8]
        session_id_full = session["session_id"]
        time_range = ""
        if session["first_ts"]:
            start = format_timestamp(session["first_ts"])
            end = format_timestamp(session["last_ts"])
            time_range = f"{start} → {end}"

        project_label = ""
        if session.get("project_dir"):
            project_label = f' · <span class="session-project">{html_escape(session["project_dir"])}</span>'

        rows.append(f"""
        <div class="session-group">
        <div class="session-header" onclick="this.nextElementSibling.classList.toggle('collapsed')">
            <span class="session-id" title="Click to copy full ID" onclick="event.stopPropagation(); navigator.clipboard.writeText('{html_escape(session_id_full)}'); this.dataset.copied='true'; setTimeout(()=>this.dataset.copied='',1500)"><span class="sid-short">{html_escape(session_id_short)}…</span><span class="sid-full">{html_escape(session_id_full)}</span></span>
            <span class="session-meta">{total_items} flagged item{'s' if total_items != 1 else ''} · {html_escape(time_range)}{project_label}</span>
            <span class="toggle-icon">▼</span>
        </div>
        <div class="session-calls">""")

        # Merge calls, scope findings, and context calls, then sort by timestamp
        all_items = []
        for call in session["calls"]:
            all_items.append(("call", call.get("timestamp", ""), call))
        for f in session.get("scope_findings", []):
            all_items.append(("scope", f.get("timestamp", ""), f))
        if show_context:
            for ctx in session.get("context_calls", []):
                all_items.append(("context", ctx.get("timestamp", ""), ctx))
        all_items.sort(key=lambda x: x[1])

        for item_type, _, item in all_items:
            if item_type == "call":
                cat = item["category"]
                group = CATEGORY_GROUPS.get(cat, "")
                color = GROUP_COLORS.get(group, "#6b7280")
                group_color = GROUP_COLORS.get(group, "#6b7280")
                group_tag = f'<span class="tag" style="background:{group_color}20;color:{group_color}">{html_escape(group)}</span>' if group else ""

                # Silent/prompted badge based on tool name
                tn = item.get("tool_name", "")
                if tn in SEARCH_TOOLS or tn in READ_TOOLS:
                    perm_badge = '<span class="scope-silent">silent</span>'
                else:
                    perm_badge = '<span class="scope-prompted">asked permission</span>'

                rows.append(f"""
            <div class="call-row" data-group="{html_escape(group)}">
                <div class="call-time">{html_escape(format_timestamp(item['timestamp']))}</div>
                <div class="call-body">
                    <span class="category-badge" style="background:{color}20;color:{color};border:1px solid {color}40">{html_escape(cat)}</span>
                    {group_tag}
                    {perm_badge}
                    <div class="call-desc">{html_escape(item['description'])}</div>
                </div>
            </div>""")
            elif item_type == "scope":
                f = item
                is_ci = f.get("claude_internal", False)
                sev_color = "#059669" if is_ci else "#ea580c"
                scope_group = "claude-internal" if is_ci else "scope"
                scope_color = GROUP_COLORS[scope_group]
                scope_label = "claude-internal" if is_ci else "scope"
                op_icon = "📖" if f.get("operation") in ("read", "search") else "✏️"

                badges = []
                if f.get("silent"):
                    badges.append('<span class="scope-silent">silent</span>')
                else:
                    badges.append('<span class="scope-prompted">asked permission</span>')
                badges_html = " ".join(badges)

                rows.append(f"""
            <div class="call-row" data-group="{html_escape(scope_group)}">
                <div class="call-time">{html_escape(format_timestamp(f.get('timestamp', '')))}</div>
                <div class="call-body">
                    <span class="category-badge" style="background:{sev_color}20;color:{sev_color};border:1px solid {sev_color}40">{op_icon} {html_escape(f['category'])}</span>
                    <span class="tag" style="background:{scope_color}20;color:{scope_color}">{html_escape(scope_label)}</span>
                    {badges_html}
                    <div class="call-desc">{html_escape(f['description'])}</div>
                    <div class="scope-path">{html_escape(f.get('path', ''))}</div>
                </div>
            </div>""")
            elif item_type == "context":
                ctx = item
                raw_json = json.dumps(ctx.get("tool_input", {}), indent=2, ensure_ascii=False)
                rows.append(f"""
            <div class="call-row context-row" data-group="context">
                <div class="call-time">{html_escape(format_timestamp(ctx.get('timestamp', '')))}</div>
                <div class="call-body">
                    <span class="context-tool">{html_escape(ctx['tool_name'])}</span>
                    <div class="call-desc">{html_escape(ctx['description'])}</div>
                    <details class="context-detail"><summary class="context-expand">show details</summary><pre class="context-json">{html_escape(raw_json)}</pre></details>
                </div>
            </div>""")

        # Redact helper panel
        redact_script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "redact", "scripts", "redact.py")
        redact_script = os.path.normpath(redact_script)
        scope_dir_for_cmd = session.get("project_dir", project_dir)
        dry_cmd = f'python3 "{redact_script}" "{scope_dir_for_cmd}" {session_id_full}'
        exec_cmd = f'{dry_cmd} --execute'
        rows.append(f"""
            <details class="redact-help">
                <summary class="redact-toggle">Redact sensitive content from this session</summary>
                <div class="redact-content">
                    <p><strong>Step 1: Preview</strong> — see what would be redacted (no changes made):</p>
                    <div class="redact-cmd" onclick="navigator.clipboard.writeText(this.innerText.trim()); this.dataset.copied='true'; setTimeout(()=>this.dataset.copied='',1500)" title="Click to copy">{html_escape(dry_cmd)}</div>
                    <p><strong>Step 2: Redact</strong> — if the preview looks right, run with <code>--execute</code>:</p>
                    <div class="redact-cmd" onclick="navigator.clipboard.writeText(this.innerText.trim()); this.dataset.copied='true'; setTimeout(()=>this.dataset.copied='',1500)" title="Click to copy">{html_escape(exec_cmd)}</div>
                    <p class="redact-note">You'll be asked to type YES to confirm. This permanently modifies the local transcript — no backup is created. Data already sent through the API cannot be recalled.</p>
                    <p class="redact-note">You can also target specific content:<br>
                    <code>--pattern "sk-ant-.*"</code> — custom regex pattern<br>
                    <code>--file .env.local</code> — redact content read from a specific file</p>
                </div>
            </details>""")

        rows.append("</div></div>")

    calls_html = "\n".join(rows)
    if not calls_html.strip():
        calls_html = '<p class="empty">No flagged items found in any session.</p>'

    external_stats = f'<div class="stat"><div class="stat-value">{total_external}</div><div class="stat-label">External</div></div>' if include_external else ""

    scope_stats = f'<div class="stat"><div class="stat-value">{total_scope}</div><div class="stat-label">Scope creep</div></div>' if include_scope else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Safety Audit — {html_escape(display_label or os.path.basename(project_dir))}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font: 16px/1.6 system-ui, -apple-system, sans-serif; background: #f8fafc; color: #1e293b; padding: 24px; }}
  .container {{ max-width: 960px; margin: 0 auto; }}
  h1 {{ font-size: 24px; margin-bottom: 6px; color: #0f172a; }}
  .info-box {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 20px; margin-bottom: 24px; font-size: 14px; }}
  .info-row {{ display: flex; align-items: center; gap: 8px; padding: 4px 0; }}
  .info-label {{ color: #94a3b8; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; min-width: 90px; }}
  .info-value {{ color: #0f172a; font-weight: 500; }}
  .info-path {{ font-family: ui-monospace, monospace; font-size: 13px; font-weight: 400; color: #475569; }}
  .info-badge {{ font-size: 11px; padding: 2px 8px; border-radius: 10px; font-weight: 500; }}
  .info-badge.project {{ background: #dbeafe; color: #1d4ed8; }}
  .info-badge.global {{ background: #fae8ff; color: #9333ea; }}
  .stats {{ display: flex; gap: 16px; margin-bottom: 24px; flex-wrap: wrap; }}
  .stat {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 20px; }}
  .stat-value {{ font-size: 22px; font-weight: 700; color: #0f172a; }}
  .stat-label {{ font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: 0.05em; }}
  .filters {{ display: flex; gap: 8px; margin-bottom: 24px; flex-wrap: wrap; align-items: center; }}
  .filters-label {{ font-size: 14px; color: #64748b; margin-right: 4px; }}
  .filter-btn {{ font-size: 13px; font-weight: 500; padding: 7px 16px; border-radius: 20px; border: 1px solid #e2e8f0; background: #ffffff; color: #475569; cursor: pointer; transition: all 0.15s; user-select: none; }}
  .filter-btn:hover {{ border-color: #cbd5e1; background: #f1f5f9; }}
  .filter-btn.active {{ color: #ffffff; border-color: transparent; }}
  .filter-btn[data-filter="all"].active {{ background: #0f172a; color: #ffffff; }}
  .filter-btn[data-filter="external"].active {{ background: #7c3aed; }}
  .filter-btn[data-filter="scope"].active {{ background: #ea580c; }}
  .filter-btn[data-filter="claude-internal"].active {{ background: #059669; }}
  .session-group.hidden {{ display: none; }}
  .call-row.hidden {{ display: none; }}
  .guide {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; margin-bottom: 24px; }}
  .guide-toggle {{ cursor: pointer; padding: 16px 20px; list-style: none; display: flex; align-items: center; gap: 8px; }}
  .guide-toggle::-webkit-details-marker {{ display: none; }}
  .guide-toggle::before {{ content: "▶"; font-size: 10px; color: #94a3b8; transition: transform 0.2s; }}
  .guide[open] > .guide-toggle::before {{ transform: rotate(90deg); }}
  .guide-toggle h2 {{ font-size: 16px; color: #0f172a; margin: 0; display: inline; }}
  .guide-content {{ padding: 0 20px 20px 20px; }}
  .guide h2 {{ font-size: 16px; color: #0f172a; margin-bottom: 10px; }}
  .guide p.guide-intro {{ font-size: 14px; color: #475569; margin-bottom: 14px; line-height: 1.6; }}
  .guide-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }}
  .guide-item {{ font-size: 13px; line-height: 1.6; padding: 10px 12px; border-radius: 6px; background: #f8fafc; border: 1px solid #f1f5f9; }}
  .guide-item strong {{ display: block; color: #0f172a; margin-bottom: 2px; }}
  .guide-item span {{ color: #475569; }}
  .tag-legend {{ margin-top: 16px; padding-top: 14px; border-top: 1px solid #f1f5f9; }}
  .tag-legend p {{ font-size: 14px; color: #475569; margin-bottom: 8px; }}
  .tag-legend-items {{ display: flex; gap: 16px; flex-wrap: wrap; }}
  .tag-legend-item {{ font-size: 13px; line-height: 1.6; color: #475569; }}
  .session-header {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px 8px 0 0; padding: 14px 20px; cursor: pointer; display: flex; align-items: center; gap: 12px; margin-top: 16px; user-select: none; }}
  .session-header:hover {{ background: #f1f5f9; }}
  .session-id {{ font-weight: 600; font-family: ui-monospace, monospace; font-size: 14px; color: #0f172a; cursor: pointer; position: relative; }}
  .session-id:hover {{ color: #2563eb; }}
  .session-id .sid-full {{ display: none; }}
  .session-id:hover .sid-short {{ display: none; }}
  .session-id:hover .sid-full {{ display: inline; }}
  .session-id[data-copied="true"]::after {{ content: "Copied!"; position: absolute; left: 0; top: -20px; font-size: 10px; color: #059669; font-weight: 500; background: #ecfdf5; padding: 1px 6px; border-radius: 3px; }}
  .session-meta {{ color: #64748b; font-size: 13px; flex: 1; }}
  .toggle-icon {{ color: #94a3b8; font-size: 12px; transition: transform 0.2s; }}
  .session-calls {{ border: 1px solid #e2e8f0; border-top: none; border-radius: 0 0 8px 8px; overflow: hidden; background: #ffffff; }}
  .session-calls.collapsed {{ display: none; }}
  .call-row {{ padding: 12px 20px; border-bottom: 1px solid #f1f5f9; display: flex; gap: 14px; }}
  .call-row:last-child {{ border-bottom: none; }}
  .call-row:hover {{ background: #f8fafc; }}
  .call-time {{ font-size: 12px; color: #94a3b8; font-family: ui-monospace, monospace; min-width: 180px; padding-top: 2px; }}
  .call-body {{ flex: 1; }}
  .category-badge {{ font-size: 12px; font-weight: 600; padding: 2px 10px; border-radius: 4px; display: inline-block; margin-right: 6px; }}
  .tag {{ font-size: 11px; padding: 2px 7px; border-radius: 3px; display: inline-block; margin-right: 4px; }}
  .call-desc {{ margin-top: 5px; font-size: 14px; color: #475569; word-break: break-all; line-height: 1.5; }}
  .call-desc code {{ font-family: ui-monospace, monospace; font-size: 13px; }}
  .empty {{ color: #94a3b8; text-align: center; padding: 40px; }}
  .sharing-warning {{ background: #fef3c7; border: 1px solid #f59e0b40; border-radius: 8px; padding: 10px 16px; margin-bottom: 24px; font-size: 13px; color: #92400e; line-height: 1.5; }}
  .sharing-warning strong {{ color: #78350f; }}
  .footer {{ margin-top: 36px; padding-top: 18px; border-top: 1px solid #e2e8f0; color: #94a3b8; font-size: 12px; text-align: center; }}
  .footer a {{ color: #64748b; }}
  .scope-silent {{ font-size: 11px; padding: 2px 7px; border-radius: 3px; background: #fef3c720; color: #ca8a04; border: 1px solid #ca8a0430; }}
  .scope-prompted {{ font-size: 11px; padding: 2px 7px; border-radius: 3px; background: #dbeafe; color: #1d4ed8; }}
  .scope-path {{ font-size: 12px; color: #94a3b8; font-family: ui-monospace, monospace; margin-top: 3px; word-break: break-all; }}
  .redact-help {{ border-top: 1px solid #f1f5f9; margin: 0; }}
  .redact-toggle {{ cursor: pointer; padding: 12px 20px; font-size: 13px; color: #94a3b8; list-style: none; }}
  .redact-toggle::-webkit-details-marker {{ display: none; }}
  .redact-toggle::before {{ content: "🔒 "; }}
  .redact-toggle:hover {{ color: #64748b; background: #f8fafc; }}
  .redact-content {{ padding: 0 20px 14px 20px; font-size: 13px; color: #475569; }}
  .redact-content p {{ margin: 8px 0 4px 0; line-height: 1.6; }}
  .redact-content code {{ font-family: ui-monospace, monospace; font-size: 12px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }}
  .redact-cmd {{ font-family: ui-monospace, monospace; font-size: 12px; background: #0f172a; color: #e2e8f0; padding: 10px 14px; border-radius: 6px; margin: 4px 0 8px 0; cursor: pointer; word-break: break-all; position: relative; }}
  .redact-cmd:hover {{ background: #1e293b; }}
  .redact-cmd[data-copied="true"]::after {{ content: "Copied!"; position: absolute; right: 8px; top: 8px; font-size: 10px; color: #4ade80; }}
  .redact-note {{ font-size: 12px; color: #94a3b8; line-height: 1.6; }}
  .context-row {{ opacity: 0.45; }}
  .context-row:hover {{ opacity: 0.8; }}
  .context-tool {{ font-size: 12px; font-weight: 600; color: #94a3b8; font-family: ui-monospace, monospace; margin-right: 6px; }}
  .context-row .call-desc {{ font-size: 13px; color: #94a3b8; }}
  .context-detail {{ margin-top: 4px; }}
  .context-expand {{ font-size: 11px; color: #94a3b8; cursor: pointer; list-style: none; }}
  .context-expand::-webkit-details-marker {{ display: none; }}
  .context-expand::before {{ content: "▶ "; font-size: 9px; }}
  .context-detail[open] > .context-expand::before {{ content: "▼ "; }}
  .context-expand:hover {{ color: #64748b; }}
  .context-json {{ font-family: ui-monospace, monospace; font-size: 12px; color: #94a3b8; background: #f8fafc; border: 1px solid #f1f5f9; border-radius: 4px; padding: 8px 12px; margin-top: 4px; white-space: pre-wrap; word-break: break-all; max-height: 300px; overflow-y: auto; }}
  @media (max-width: 640px) {{
    .call-row {{ flex-direction: column; gap: 4px; }}
    .call-time {{ min-width: auto; }}
    .guide-grid {{ grid-template-columns: 1fr; }}
  }}
</style>
</head>
<body>
<div class="container">
  <h1>Safety Audit</h1>
  <div class="info-box">
    <div class="info-row"><span class="info-label">Scanning</span> <span class="info-value">{html_escape(display_label or os.path.basename(project_dir))}</span>{' <span class="info-badge global">all projects</span>' if display_label == "All projects" else ' <span class="info-badge project">single project</span>'}</div>
    {f'<div class="info-row"><span class="info-label">Project path</span> <span class="info-value info-path">{html_escape(sessions[0]["project_dir"] if sessions and sessions[0].get("project_dir") else os.path.abspath(project_dir))}</span></div>' if display_label != "All projects" else ''}
    {f'<div class="info-row"><span class="info-label">Session</span> <span class="info-value info-path">{html_escape(sessions[0]["session_id"] if len(sessions) == 1 else session_filter)}</span></div>' if session_filter else ''}
    <div class="info-row"><span class="info-label">Showing</span> <span class="info-value">{html_escape(filter_label)}</span></div>
  </div>
  <div class="sharing-warning"><strong>Before sharing:</strong> This report contains file paths, URLs, and commands from your sessions. Review for sensitive content before sending to others.</div>
  <div class="stats">
    <div class="stat"><div class="stat-value">{total_all}</div><div class="stat-label">Total flagged</div></div>
    <div class="stat"><div class="stat-value">{len(sessions)}</div><div class="stat-label">Sessions</div></div>
    {external_stats}
    {scope_stats}
  </div>
  {guide_html}
  <div class="filters">
    <span class="filters-label">Show:</span>
    <button class="filter-btn active" data-filter="all">All</button>
    <button class="filter-btn" data-filter="external">External</button>
    <button class="filter-btn" data-filter="scope">Scope creep</button>
    {'<button class="filter-btn" data-filter="claude-internal">Claude internal</button>' if include_claude_internal else ''}
  </div>
  {calls_html}
  <div class="footer">
    Generated {html_escape(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))} ·
    For full transcripts see <a href="https://github.com/simonw/claude-code-transcripts">claude-code-transcripts</a>
  </div>
</div>
<script>
// Toggle expand/collapse for sessions
document.querySelectorAll('.toggle-icon').forEach(icon => {{
  const header = icon.closest('.session-header');
  const calls = header.nextElementSibling;
  if (calls && calls.classList.contains('collapsed')) {{
    icon.style.transform = 'rotate(-90deg)';
  }}
  header.addEventListener('click', () => {{
    icon.style.transform = calls.classList.contains('collapsed') ? '' : 'rotate(-90deg)';
  }});
}});

// Filter buttons
const filterBtns = document.querySelectorAll('.filter-btn');
const allRows = document.querySelectorAll('.call-row');
const allGroups = document.querySelectorAll('.session-group');

filterBtns.forEach(btn => {{
  btn.addEventListener('click', () => {{
    // Update active state
    filterBtns.forEach(b => b.classList.remove('active'));
    btn.classList.add('active');

    const filter = btn.getAttribute('data-filter');

    // Show/hide individual rows
    allRows.forEach(row => {{
      if (filter === 'all') {{
        row.classList.remove('hidden');
      }} else {{
        const group = row.getAttribute('data-group') || '';
        if (group === filter) {{
          row.classList.remove('hidden');
        }} else {{
          row.classList.add('hidden');
        }}
      }}
    }});

    // Hide session groups where all rows are hidden
    allGroups.forEach(group => {{
      const rows = group.querySelectorAll('.call-row');
      const visibleRows = group.querySelectorAll('.call-row:not(.hidden)');
      if (rows.length > 0 && visibleRows.length === 0) {{
        group.classList.add('hidden');
      }} else {{
        group.classList.remove('hidden');
      }}

      // Update the count in the session header
      const meta = group.querySelector('.session-meta');
      if (meta) {{
        const total = rows.length;
        const visible = visibleRows.length;
        const countText = filter === 'all' ? total : visible + ' of ' + total;
        const suffix = (filter === 'all' ? total : visible) === 1 ? '' : 's';
        const timepart = meta.textContent.split('\u00b7').slice(1).join('\u00b7').trim();
        meta.textContent = countText + ' flagged call' + suffix + (timepart ? ' \u00b7 ' + timepart : '');
      }}
    }});
  }});
}});
</script>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def find_project_sessions(project_dir):
    """Find all session JSONL files for a project in ~/.claude/projects/."""
    project_path = os.path.abspath(project_dir)
    encoded = project_path.replace("/", "-")
    sessions_dir = os.path.expanduser(f"~/.claude/projects/{encoded}")
    if not os.path.isdir(sessions_dir):
        return []
    return sorted(
        Path(sessions_dir).glob("*.jsonl"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )


def find_all_sessions():
    """Find all session JSONL files across all projects in ~/.claude/projects/.

    Returns a list of session file paths, sorted by mtime descending.
    The actual project directory is read from the session's cwd field later,
    avoiding the lossy folder-name decoding.
    """
    projects_root = Path(os.path.expanduser("~/.claude/projects"))
    if not projects_root.is_dir():
        return []

    results = []
    for project_folder in projects_root.iterdir():
        if not project_folder.is_dir():
            continue
        for jsonl in project_folder.glob("*.jsonl"):
            results.append(jsonl)

    results.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return results


def main():
    parser = argparse.ArgumentParser(
        description="Generate a session report of flagged tool calls.",
        epilog="Combine flags freely: --external --scope shows network activity + scope findings."
    )
    parser.add_argument("project_dir", help="Path to the project directory")
    parser.add_argument("--external", action="store_true",
                        help="Network requests, package installs, git push, deploys")
    parser.add_argument("--scope", action="store_true",
                        help="Out-of-scope reads/writes, sensitive paths, silent reads")
    parser.add_argument("--all", action="store_true",
                        help="All of the above")
    parser.add_argument("--global", dest="global_mode", action="store_true",
                        help="Scan sessions from ALL projects, not just the current one")
    parser.add_argument("--claude-internal", dest="claude_internal", action="store_true",
                        help="Include Claude's own ~/.claude/ access in scope findings (excluded by default)")
    parser.add_argument("--output", "-o", default="session-report.html",
                        help="Output HTML file path")
    parser.add_argument("--session", help="Filter to a specific session ID (prefix match)")
    args = parser.parse_args()

    # --all turns everything on; if nothing specified, default to --external
    if args.all:
        args.external = args.scope = True
    if not (args.external or args.scope):
        args.external = True

    # Build list of session files
    if args.global_mode:
        session_files = find_all_sessions()
        if not session_files:
            print("No sessions found across any projects.", file=sys.stderr)
            sys.exit(1)
        display_label = "All projects"
    else:
        session_files = find_project_sessions(args.project_dir)
        if not session_files:
            print(f"No sessions found for project: {args.project_dir}", file=sys.stderr)
            sys.exit(1)
        display_label = os.path.basename(args.project_dir)

    if args.session:
        session_files = [sf for sf in session_files if sf.stem.startswith(args.session)]
        if not session_files:
            print(f"No sessions matching: {args.session}", file=sys.stderr)
            sys.exit(1)

    # When drilling into a specific session, show full context
    show_context = bool(args.session)

    sessions = []
    for sf in session_files:
        parsed = parse_session(sf)
        scope_dir = parsed["cwd"] or args.project_dir

        flagged = []
        flagged_indices = set()
        for i, tc in enumerate(parsed["tool_calls"]):
            result = classify_tool_call(
                tc["tool_name"], tc["tool_input"], args.external
            )
            if result:
                cat, desc = result
                flagged.append({
                    "timestamp": tc["timestamp"],
                    "category": cat,
                    "description": desc,
                    "tool_name": tc["tool_name"],
                })
                flagged_indices.add(i)

        scope_findings = []
        if args.scope:
            for i, tc in enumerate(parsed["tool_calls"]):
                findings = classify_scope_call(
                    tc["tool_name"], tc["tool_input"], scope_dir
                )
                for f in findings:
                    if f["severity"] == "ok":
                        continue
                    if f.get("claude_internal") and not args.claude_internal:
                        continue
                    f["timestamp"] = tc["timestamp"]
                    scope_findings.append(f)
                    flagged_indices.add(i)

        context_calls = []
        if show_context:
            for i, tc in enumerate(parsed["tool_calls"]):
                if i in flagged_indices:
                    continue
                context_calls.append({
                    "timestamp": tc["timestamp"],
                    "tool_name": tc["tool_name"],
                    "description": _describe_tool_call(tc["tool_name"], tc["tool_input"]),
                    "tool_input": tc["tool_input"],
                })

        sessions.append({
            "session_id": parsed["session_id"],
            "first_ts": parsed["first_ts"],
            "last_ts": parsed["last_ts"],
            "calls": flagged,
            "scope_findings": scope_findings,
            "context_calls": context_calls,
            "project_dir": scope_dir,
        })

    # Filter out sessions with nothing to show (unless showing full context)
    if not show_context:
        sessions = [s for s in sessions if s["calls"] or s["scope_findings"]]

    # Fix display label when drilling into a specific session
    if args.session and sessions:
        session_project = sessions[0].get("project_dir", "")
        if session_project:
            display_label = os.path.basename(session_project)

    html = generate_html(sessions, args.external, args.scope,
                         args.project_dir, display_label=display_label,
                         show_context=show_context, session_filter=args.session,
                         include_claude_internal=args.claude_internal)

    output_path = os.path.join(args.project_dir, args.output)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"Report written to: {output_path}")
    print(f"Sessions scanned: {len(session_files)}")
    print(f"Sessions with flagged calls: {len(sessions)}")
    print(f"Total flagged calls: {sum(len(s['calls']) for s in sessions)}")
    if args.scope:
        total_scope = sum(len(s.get('scope_findings', [])) for s in sessions)
        print(f"Scope findings: {total_scope}")
    if args.global_mode:
        project_dirs = sorted(set(s.get('project_dir', '') for s in sessions if s.get('project_dir')))
        print(f"Projects scanned: {len(project_dirs)}")


if __name__ == "__main__":
    main()
