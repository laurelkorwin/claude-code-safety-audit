"""Tests for redact.py — the session transcript redaction tool."""

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

# Load the module from its file path
SCRIPT_PATH = os.path.join(
    os.path.dirname(__file__),
    "..", ".claude", "skills", "redact", "scripts", "redact.py"
)
spec = importlib.util.spec_from_file_location("redact", os.path.abspath(SCRIPT_PATH))
rd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rd)


class TestScanText(unittest.TestCase):
    """Tests for _scan_text — pattern detection on decoded strings."""

    def _names(self, text):
        return [name for name, _ in rd._scan_text(text)]

    # Database connection strings
    def test_postgres_url(self):
        self.assertIn("Database connection string", self._names(
            "postgres://admin:password@host:5432/db"
        ))

    def test_mysql_url(self):
        self.assertIn("Database connection string", self._names(
            "mysql://root:secret@localhost/mydb"
        ))

    def test_mongodb_url(self):
        self.assertIn("Database connection string", self._names(
            "mongodb://user:pass@cluster.example.com/db"
        ))

    # Private keys
    def test_rsa_private_key(self):
        self.assertIn("Private key", self._names(
            "-----BEGIN RSA PRIVATE KEY-----\nfake content\n-----END RSA PRIVATE KEY-----"
        ))

    def test_ec_private_key(self):
        self.assertIn("Private key", self._names(
            "-----BEGIN EC PRIVATE KEY-----\nfake\n-----END EC PRIVATE KEY-----"
        ))

    def test_openssh_private_key(self):
        self.assertIn("Private key", self._names(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----"
        ))

    # Key/secret assignments
    def test_api_key_assignment(self):
        self.assertIn("Key/secret assignment", self._names(
            "ANTHROPIC_API_KEY=sk-ant-FAKE_ANTHROPIC_KEY"
        ))

    def test_secret_key_assignment(self):
        self.assertIn("Key/secret assignment", self._names(
            "SECRET_KEY=FAKE_JWT_SIGNING_KEY"
        ))

    def test_aws_secret_access_key(self):
        self.assertIn("Key/secret assignment", self._names(
            "AWS_SECRET_ACCESS_KEY=FAKE_AWS_SECRET_KEY"
        ))

    def test_token_assignment(self):
        self.assertIn("Key/secret assignment", self._names(
            "GITHUB_TOKEN=ghp_FAKE_GITHUB_TOKEN"
        ))

    def test_password_assignment(self):
        self.assertIn("Key/secret assignment", self._names(
            "DATABASE_PASSWORD=my_long_database_password"
        ))

    def test_stripe_secret_key(self):
        self.assertIn("Key/secret assignment", self._names(
            "STRIPE_SECRET_KEY=sk_live_FAKE_STRIPE_KEY"
        ))

    # Should NOT match
    def test_short_value_not_matched(self):
        """Values under 16 chars should not trigger generic pattern."""
        self.assertNotIn("Key/secret assignment", self._names(
            "SECRET_KEY=short"
        ))

    def test_author_not_matched(self):
        self.assertEqual(self._names("author=Jane Smith"), [])

    def test_normal_code_not_matched(self):
        self.assertEqual(self._names("function getData() { return []; }"), [])

    # Custom patterns
    def test_custom_pattern(self):
        findings = rd._scan_text("my-custom-secret-value-here", custom_patterns=["my-custom-.*"])
        names = [n for n, _ in findings]
        self.assertTrue(any("Custom" in n for n in names))


class TestScanLine(unittest.TestCase):
    """Tests for scan_line — JSON-aware scanning of JSONL lines."""

    def _make_jsonl(self, content):
        """Create a JSONL line with content in a tool result message."""
        return json.dumps({
            "type": "tool_result",
            "message": {"role": "tool", "content": content},
        })

    def test_finds_secrets_in_tool_result(self):
        line = self._make_jsonl("DATABASE_URL=postgres://admin:password@host:5432/db")
        findings = rd.scan_line(line)
        self.assertTrue(len(findings) > 0)

    def test_finds_private_key_across_newlines(self):
        line = self._make_jsonl(
            "-----BEGIN RSA PRIVATE KEY-----\nfake content\n-----END RSA PRIVATE KEY-----"
        )
        findings = rd.scan_line(line)
        names = [n for n, _ in findings]
        self.assertIn("Private key", names)

    def test_no_findings_in_clean_content(self):
        line = self._make_jsonl("This is just normal text with no secrets")
        findings = rd.scan_line(line)
        self.assertEqual(findings, [])

    def test_finds_secrets_in_nested_json(self):
        line = json.dumps({
            "message": {
                "content": [{
                    "type": "tool_use",
                    "input": {
                        "content": "API_KEY=sk-ant-FAKE_ANTHROPIC_KEY_VALUE"
                    }
                }]
            }
        })
        findings = rd.scan_line(line)
        self.assertTrue(len(findings) > 0)

    def test_malformed_json_falls_back(self):
        """Non-JSON lines should still be scanned as raw text."""
        line = "not json but has SECRET_KEY=FAKE_LONG_SECRET_VALUE_HERE"
        findings = rd.scan_line(line)
        self.assertTrue(len(findings) > 0)


class TestRedactLine(unittest.TestCase):
    """Tests for redact_line — JSON-safe redaction."""

    def _make_jsonl(self, content):
        return json.dumps({
            "type": "tool_result",
            "message": {"role": "tool", "content": content},
        })

    def test_produces_valid_json(self):
        line = self._make_jsonl(
            "DATABASE_URL=postgres://admin:password@host:5432/db\nSECRET_KEY=FAKE_JWT_SIGNING_KEY"
        )
        result = rd.redact_line(line)
        # Must parse as valid JSON
        obj = json.loads(result)
        self.assertIn("REDACTED", obj["message"]["content"])

    def test_redacts_private_key_with_newlines(self):
        line = self._make_jsonl(
            "-----BEGIN RSA PRIVATE KEY-----\nfake content\n-----END RSA PRIVATE KEY-----"
        )
        result = rd.redact_line(line)
        obj = json.loads(result)
        self.assertNotIn("fake content", obj["message"]["content"])
        self.assertIn("REDACTED", obj["message"]["content"])

    def test_redacts_db_connection_string(self):
        line = self._make_jsonl(
            "DATABASE_URL=postgres://admin:password@host:5432/db"
        )
        result = rd.redact_line(line)
        obj = json.loads(result)
        self.assertNotIn("postgres://admin:password", obj["message"]["content"])

    def test_preserves_non_sensitive_content(self):
        line = self._make_jsonl("Hello world\nSECRET_KEY=FAKE_LONG_SECRET_VALUE_HERE\nGoodbye")
        result = rd.redact_line(line)
        obj = json.loads(result)
        content = obj["message"]["content"]
        self.assertIn("Hello world", content)
        self.assertIn("Goodbye", content)
        self.assertNotIn("FAKE_LONG_SECRET", content)

    def test_redacts_in_nested_structures(self):
        line = json.dumps({
            "message": {
                "content": [{
                    "type": "tool_use",
                    "input": {
                        "content": "postgres://admin:password@host:5432/db"
                    }
                }]
            }
        })
        result = rd.redact_line(line)
        obj = json.loads(result)
        nested_content = obj["message"]["content"][0]["input"]["content"]
        self.assertIn("REDACTED", nested_content)
        self.assertNotIn("password", nested_content)

    def test_malformed_json_still_redacted(self):
        """Non-JSON lines get raw text redaction as fallback."""
        line = "not json but SECRET_KEY=FAKE_LONG_SECRET_VALUE_HERE"
        result = rd.redact_line(line)
        self.assertIn("REDACTED", result)
        self.assertNotIn("FAKE_LONG_SECRET", result)


class TestScanRedactAlignment(unittest.TestCase):
    """Tests that scan and redact find the same things — no count mismatches."""

    def _make_jsonl(self, content):
        return json.dumps({
            "type": "tool_result",
            "message": {"role": "tool", "content": content},
        })

    def test_scan_count_matches_redact(self):
        """Everything scan finds should be redacted by redact_line."""
        line = self._make_jsonl(
            "DATABASE_URL=postgres://admin:password@host:5432/db\n"
            "SECRET_KEY=FAKE_JWT_SIGNING_KEY\n"
            "-----BEGIN RSA PRIVATE KEY-----\nfake\n-----END RSA PRIVATE KEY-----"
        )
        scan_count = len(rd.scan_line(line))
        self.assertGreater(scan_count, 0)

        # After redaction, rescanning should find nothing
        redacted = rd.redact_line(line)
        rescan_count = len(rd.scan_line(redacted))
        self.assertEqual(rescan_count, 0, f"Found {rescan_count} items after redaction")


class TestProcessSession(unittest.TestCase):
    """Tests for process_session — full file processing."""

    def _make_session_file(self, lines_content):
        """Create a temp JSONL file with tool result messages."""
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False)
        for content in lines_content:
            line = json.dumps({
                "type": "tool_result",
                "message": {"role": "tool", "content": content},
                "uuid": "test",
                "timestamp": "2026-01-01T00:00:00Z",
            })
            tmp.write(line + "\n")
        tmp.close()
        return Path(tmp.name)

    def test_dry_run_doesnt_modify(self):
        filepath = self._make_session_file(["SECRET_KEY=FAKE_LONG_SECRET_VALUE_HERE"])
        original = filepath.read_text()
        rd.process_session(filepath, execute=False)
        self.assertEqual(filepath.read_text(), original)
        os.unlink(filepath)

    def test_execute_modifies_file(self):
        filepath = self._make_session_file(["SECRET_KEY=FAKE_LONG_SECRET_VALUE_HERE"])
        original = filepath.read_text()
        rd.process_session(filepath, execute=True)
        self.assertNotEqual(filepath.read_text(), original)
        self.assertIn("REDACTED", filepath.read_text())
        os.unlink(filepath)

    def test_execute_produces_valid_json(self):
        filepath = self._make_session_file([
            "DATABASE_URL=postgres://admin:password@host:5432/db",
            "-----BEGIN RSA PRIVATE KEY-----\nfake\n-----END RSA PRIVATE KEY-----",
        ])
        rd.process_session(filepath, execute=True)
        for line in filepath.read_text().splitlines():
            if line.strip():
                json.loads(line)  # Should not raise
        os.unlink(filepath)

    def test_no_findings_doesnt_modify(self):
        filepath = self._make_session_file(["Just normal content here"])
        original = filepath.read_text()
        rd.process_session(filepath, execute=True)
        self.assertEqual(filepath.read_text(), original)
        os.unlink(filepath)

    def test_returns_correct_counts(self):
        filepath = self._make_session_file([
            "SECRET_KEY=FAKE_LONG_SECRET_VALUE_HERE",
            "Just normal content",
            "DATABASE_URL=postgres://admin:password@host:5432/db",
        ])
        summary, total, modified, type_counts = rd.process_session(filepath, execute=False)
        self.assertGreater(total, 0)
        self.assertEqual(modified, 2)  # 2 of 3 lines have findings
        os.unlink(filepath)

    def test_execute_then_verify_clean(self):
        """After execute, rescanning should find nothing."""
        filepath = self._make_session_file([
            "SECRET_KEY=FAKE_LONG_SECRET_VALUE_HERE",
            "DATABASE_URL=postgres://admin:password@host:5432/db",
            "-----BEGIN RSA PRIVATE KEY-----\nfake\n-----END RSA PRIVATE KEY-----",
        ])
        rd.process_session(filepath, execute=True)
        _, total, _, _ = rd.process_session(filepath, execute=False)
        self.assertEqual(total, 0, "Secrets survived redaction")
        os.unlink(filepath)


class TestCollectStrings(unittest.TestCase):
    """Tests for _collect_strings — JSON string extraction."""

    def test_flat_dict(self):
        strings = list(rd._collect_strings({"a": "hello", "b": "world"}))
        self.assertIn("hello", strings)
        self.assertIn("world", strings)

    def test_nested_dict(self):
        strings = list(rd._collect_strings({"a": {"b": "deep"}}))
        self.assertIn("deep", strings)

    def test_list(self):
        strings = list(rd._collect_strings(["a", "b", "c"]))
        self.assertEqual(strings, ["a", "b", "c"])

    def test_mixed(self):
        strings = list(rd._collect_strings({
            "message": {
                "content": [
                    {"type": "text", "text": "hello"},
                    {"type": "tool_use", "input": {"file_path": "/some/path"}},
                ]
            }
        }))
        self.assertIn("hello", strings)
        self.assertIn("/some/path", strings)
        self.assertIn("text", strings)
        self.assertIn("tool_use", strings)

    def test_non_string_values_skipped(self):
        strings = list(rd._collect_strings({"count": 42, "active": True, "name": "test"}))
        self.assertEqual(strings, ["test"])


class TestWritePreview(unittest.TestCase):
    """Tests for _write_preview — preview file generation."""

    def test_creates_preview_file(self):
        tmp_session = tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False)
        line = json.dumps({
            "type": "tool_result",
            "message": {"role": "tool", "content": "SECRET_KEY=FAKE_LONG_SECRET_VALUE_HERE"},
        })
        tmp_session.write(line + "\n")
        tmp_session.close()

        preview_path = tmp_session.name + ".preview"
        rd._write_preview(Path(tmp_session.name), preview_path)

        self.assertTrue(os.path.exists(preview_path))
        with open(preview_path) as f:
            content = f.read()
        self.assertIn("Key/secret assignment", content)
        self.assertIn("FAKE_LONG_SECRET", content)  # Full match in preview

        os.unlink(tmp_session.name)
        os.unlink(preview_path)

    def test_empty_session_says_no_content(self):
        tmp_session = tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False)
        line = json.dumps({
            "type": "tool_result",
            "message": {"role": "tool", "content": "Just normal text"},
        })
        tmp_session.write(line + "\n")
        tmp_session.close()

        preview_path = tmp_session.name + ".preview"
        rd._write_preview(Path(tmp_session.name), preview_path)

        with open(preview_path) as f:
            content = f.read()
        self.assertIn("No sensitive content found", content)

        os.unlink(tmp_session.name)
        os.unlink(preview_path)


if __name__ == "__main__":
    unittest.main()
