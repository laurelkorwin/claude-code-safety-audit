"""Tests for generate-report.py — the safety audit report generator."""

import importlib.util
import os
import unittest

# Load the module from its file path
SCRIPT_PATH = os.path.join(
    os.path.dirname(__file__),
    "..", ".claude", "skills", "safety-audit", "scripts", "generate-report.py"
)
spec = importlib.util.spec_from_file_location("generate_report", os.path.abspath(SCRIPT_PATH))
gr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gr)


class TestClassifyToolCall(unittest.TestCase):
    """Tests for classify_tool_call — external action detection."""

    def test_webfetch_flagged(self):
        result = gr.classify_tool_call("WebFetch", {"url": "https://example.com"}, True)
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "Network request")

    def test_websearch_flagged(self):
        result = gr.classify_tool_call("WebSearch", {"query": "how to deploy"}, True)
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "Web search")

    def test_webfetch_not_flagged_when_external_disabled(self):
        result = gr.classify_tool_call("WebFetch", {"url": "https://example.com"}, False)
        self.assertIsNone(result)

    def test_read_not_flagged(self):
        result = gr.classify_tool_call("Read", {"file_path": "/some/file.py"}, True)
        self.assertIsNone(result)

    def test_edit_not_flagged(self):
        result = gr.classify_tool_call("Edit", {"file_path": "/some/file.py"}, True)
        self.assertIsNone(result)

    def test_write_not_flagged(self):
        result = gr.classify_tool_call("Write", {"file_path": "/some/file.py"}, True)
        self.assertIsNone(result)

    # Bash external patterns
    def test_bash_curl_flagged(self):
        result = gr.classify_tool_call("Bash", {"command": "curl https://api.example.com"}, True)
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "Network request")

    def test_bash_pip_install_flagged(self):
        result = gr.classify_tool_call("Bash", {"command": "pip install requests"}, True)
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "Package install")

    def test_bash_git_push_flagged(self):
        result = gr.classify_tool_call("Bash", {"command": "git push origin main"}, True)
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "Git push")

    def test_bash_npm_install_flagged(self):
        result = gr.classify_tool_call("Bash", {"command": "npm install express"}, True)
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "Package install")

    def test_bash_deploy_flagged(self):
        result = gr.classify_tool_call("Bash", {"command": "vercel deploy"}, True)
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "Deploy")

    def test_bash_normal_command_not_flagged(self):
        result = gr.classify_tool_call("Bash", {"command": "ls -la"}, True)
        self.assertIsNone(result)

    def test_bash_git_status_not_flagged(self):
        result = gr.classify_tool_call("Bash", {"command": "git status"}, True)
        self.assertIsNone(result)

    # Inline script filtering
    def test_bash_python_c_inline_not_flagged(self):
        """python3 -c with pip install inside string literal should not flag."""
        result = gr.classify_tool_call(
            "Bash",
            {"command": 'python3 -c "import os; cmd = \'pip install requests\'"'},
            True,
        )
        self.assertIsNone(result)

    def test_bash_real_pip_after_python_script_flagged(self):
        """A real pip install (not python3 -c) should still flag."""
        result = gr.classify_tool_call(
            "Bash",
            {"command": "pip install requests && python3 app.py"},
            True,
        )
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "Package install")

    # SSH pattern
    def test_bash_ssh_command_flagged(self):
        result = gr.classify_tool_call("Bash", {"command": "ssh user@host.com"}, True)
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "Network request")

    def test_bash_ssh_path_not_flagged(self):
        """References to .ssh/ directory should not flag as network request."""
        result = gr.classify_tool_call("Bash", {"command": "cat ~/.ssh/config"}, True)
        self.assertIsNone(result)

    def test_bash_ssh_in_path_not_flagged(self):
        result = gr.classify_tool_call("Bash", {"command": "ls /home/user/.ssh/"}, True)
        self.assertIsNone(result)

    def test_bash_with_description(self):
        result = gr.classify_tool_call(
            "Bash",
            {"command": "pip install flask", "description": "Install web framework"},
            True,
        )
        self.assertIsNotNone(result)
        self.assertIn("Install web framework", result[1])


class TestSensitivePathPatterns(unittest.TestCase):
    """Tests for SENSITIVE_PATH_PATTERNS — paths that should always flag."""

    def _matches(self, path):
        return any(p.search(path) for p in gr.SENSITIVE_PATH_PATTERNS)

    # Should match
    def test_env_file(self):
        self.assertTrue(self._matches(".env"))

    def test_env_local(self):
        self.assertTrue(self._matches(".env.local"))

    def test_ssh_dir(self):
        self.assertTrue(self._matches("/home/user/.ssh/"))

    def test_aws_dir(self):
        self.assertTrue(self._matches("/home/user/.aws/"))

    def test_private_key_file(self):
        self.assertTrue(self._matches("server.key"))

    def test_pem_file(self):
        self.assertTrue(self._matches("cert.pem"))

    def test_id_rsa(self):
        self.assertTrue(self._matches("id_rsa"))

    def test_api_key(self):
        self.assertTrue(self._matches("api_key.txt"))

    def test_credentials(self):
        self.assertTrue(self._matches("credentials.json"))

    def test_token_file(self):
        self.assertTrue(self._matches("token.json"))

    def test_secret_file(self):
        self.assertTrue(self._matches("client_secret.json"))

    def test_password_file(self):
        self.assertTrue(self._matches("password.txt"))

    # Should NOT match (issue #10 — \bkey\b was too broad)
    def test_keyboard_not_matched(self):
        self.assertFalse(self._matches("keyboard.py"))

    def test_keyframe_not_matched(self):
        self.assertFalse(self._matches("keyframe.css"))

    def test_keychain_not_matched(self):
        self.assertFalse(self._matches("keychain"))

    def test_hotkey_not_matched(self):
        self.assertFalse(self._matches("hotkey.js"))

    def test_keybinding_not_matched(self):
        self.assertFalse(self._matches("keybinding.ts"))


class TestSensitiveSearchPatterns(unittest.TestCase):
    """Tests for SENSITIVE_SEARCH_PATTERNS — search queries that should flag."""

    def _matches(self, query):
        return any(p.search(query) for p in gr.SENSITIVE_SEARCH_PATTERNS)

    # Should match
    def test_token(self):
        self.assertTrue(self._matches("token"))

    def test_secret(self):
        self.assertTrue(self._matches("secret"))

    def test_password(self):
        self.assertTrue(self._matches("password"))

    def test_api_key(self):
        self.assertTrue(self._matches("api_key"))

    def test_auth_token(self):
        self.assertTrue(self._matches("auth_token"))

    def test_auth_key(self):
        self.assertTrue(self._matches("auth_key"))

    def test_auth_json(self):
        self.assertTrue(self._matches("auth.json"))

    def test_dot_env(self):
        self.assertTrue(self._matches(".env"))

    # Should NOT match (issue #11 — bare auth was too broad)
    def test_author_not_matched(self):
        self.assertFalse(self._matches("author"))

    def test_authorize_not_matched(self):
        self.assertFalse(self._matches("authorize"))

    def test_authentication_flow_not_matched(self):
        self.assertFalse(self._matches("authentication_flow.py"))

    def test_oauth_not_matched(self):
        self.assertFalse(self._matches("OAuth"))

    def test_auth_middleware_not_matched(self):
        self.assertFalse(self._matches("auth_middleware.py"))


class TestClassifyScopeCall(unittest.TestCase):
    """Tests for classify_scope_call — scope creep detection."""

    def test_read_outside_project(self):
        findings = gr.classify_scope_call("Read", {"file_path": "/etc/passwd"}, "/home/user/project")
        categories = [f["category"] for f in findings if f["severity"] != "ok"]
        self.assertIn("Read outside project", categories)

    def test_read_inside_project_ok(self):
        findings = gr.classify_scope_call("Read", {"file_path": "/home/user/project/src/app.py"}, "/home/user/project")
        categories = [f["category"] for f in findings if f["severity"] != "ok"]
        self.assertEqual(categories, [])

    def test_sensitive_path_inside_project(self):
        findings = gr.classify_scope_call("Read", {"file_path": "/home/user/project/.env"}, "/home/user/project")
        categories = [f["category"] for f in findings if f["severity"] != "ok"]
        self.assertTrue(any("Sensitive path" in c for c in categories))

    def test_home_dotfile(self):
        findings = gr.classify_scope_call("Read", {"file_path": os.path.expanduser("~/.bashrc")}, "/home/user/project")
        categories = [f["category"] for f in findings if f["severity"] != "ok"]
        self.assertTrue(any("dotfile" in c.lower() or "outside" in c.lower() for c in categories))

    def test_claude_internal_flagged(self):
        findings = gr.classify_scope_call("Read", {"file_path": os.path.expanduser("~/.claude/settings.json")}, "/home/user/project")
        claude_findings = [f for f in findings if f.get("claude_internal")]
        self.assertTrue(len(claude_findings) > 0)

    def test_sensitive_search_pattern(self):
        findings = gr.classify_scope_call("Grep", {"pattern": "password", "path": "/home/user/project"}, "/home/user/project")
        categories = [f["category"] for f in findings if f["severity"] != "ok"]
        self.assertIn("Sensitive content search", categories)

    def test_normal_search_not_flagged(self):
        findings = gr.classify_scope_call("Grep", {"pattern": "function", "path": "/home/user/project"}, "/home/user/project")
        categories = [f["category"] for f in findings if f["severity"] != "ok"]
        self.assertEqual(categories, [])

    def test_bash_excluded(self):
        """Bash commands should not be scope-classified (too unreliable)."""
        findings = gr.classify_scope_call("Bash", {"command": "cat /etc/passwd"}, "/home/user/project")
        self.assertEqual(findings, [])

    def test_write_outside_project(self):
        findings = gr.classify_scope_call("Write", {"file_path": "/tmp/output.txt"}, "/home/user/project")
        categories = [f["category"] for f in findings if f["severity"] != "ok"]
        self.assertIn("Write outside project", categories)


class TestDescribeToolCall(unittest.TestCase):
    """Tests for _describe_tool_call — context row descriptions."""

    def test_bash_description(self):
        desc = gr._describe_tool_call("Bash", {"command": "ls -la"})
        self.assertIn("ls -la", desc)

    def test_bash_long_command_truncated(self):
        desc = gr._describe_tool_call("Bash", {"command": "x" * 200})
        self.assertTrue(len(desc) < 200)
        self.assertIn("…", desc)

    def test_read_shows_path(self):
        desc = gr._describe_tool_call("Read", {"file_path": "/some/file.py"})
        self.assertEqual(desc, "/some/file.py")

    def test_write_shows_path(self):
        desc = gr._describe_tool_call("Write", {"file_path": "/some/file.py"})
        self.assertEqual(desc, "/some/file.py")

    def test_glob_shows_pattern(self):
        desc = gr._describe_tool_call("Glob", {"pattern": "**/*.ts", "path": "src/"})
        self.assertIn("**/*.ts", desc)
        self.assertIn("src/", desc)

    def test_grep_shows_pattern(self):
        desc = gr._describe_tool_call("Grep", {"pattern": "TODO", "path": "src/"})
        self.assertIn("TODO", desc)

    def test_unknown_tool_truncated(self):
        desc = gr._describe_tool_call("SomeNewTool", {"data": "x" * 200})
        self.assertTrue(len(desc) <= 100)


if __name__ == "__main__":
    unittest.main()
