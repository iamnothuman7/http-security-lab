from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from http_security_lab.cli import main
from http_security_lab.models import Observation
from http_security_lab.report import render_json, render_markdown
from tests.helpers import ROOT, evaluate, fixture, replace_header


class ReportTests(unittest.TestCase):
    def test_json_is_deterministic_valid_and_omits_sensitive_values(self):
        obj = fixture()
        obj["url"] = "https://example.test/private-path?key=private-query#private-fragment"
        replace_header(obj, "Set-Cookie", "demo_session=NEVER_EXPORT_VALUE; Secure; HttpOnly; SameSite=Lax")
        obj["headers"].append(["X-Private", "NEVER_EXPORT_HEADER"])
        result = evaluate(obj)
        rendered = render_json(result)
        self.assertEqual(rendered, render_json(evaluate(obj)))
        parsed = json.loads(rendered)
        self.assertTrue(parsed["tool"]["offline"])
        self.assertNotIn("score", parsed)
        for secret in ("NEVER_EXPORT_VALUE", "NEVER_EXPORT_HEADER", "private-path", "private-query", "private-fragment"):
            self.assertNotIn(secret, rendered)
            self.assertNotIn(secret, render_markdown(result))

    def test_markdown_escapes_hostile_values_and_preserves_entities(self):
        obj = fixture()
        replace_header(obj, "Set-Cookie", "name'|`*=synthetic")
        result = evaluate(obj)
        result.observations.append(Observation("hostile", "indeterminate", "<script>run()</script>\n# injected | `code` 'quoted'"))
        result.scope["captured_at"] = None
        rendered = render_markdown(result)
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn(r"\|", rendered)
        self.assertIn(r"\`", rendered)
        self.assertNotIn("\n# injected", rendered)
        self.assertIn("&#x27;", rendered)
        self.assertNotIn(r"&\#x27;", rendered)
        self.assertIn("Não informada", rendered)
        self.assertNotIn("**Capturada em:** None", rendered)


class CliTests(unittest.TestCase):
    def run_cli(self, *args: str, stdin: str | None = None):
        return subprocess.run([sys.executable, "-m", "http_security_lab", *args],
                              cwd=ROOT, input=stdin, capture_output=True, text=True,
                              encoding="utf-8", env={"PYTHONDONTWRITEBYTECODE": "1"}, timeout=10)

    def test_help_and_version(self):
        help_result = self.run_cli("--help")
        self.assertEqual(help_result.returncode, 0)
        self.assertIn("sem acessar a rede", help_result.stdout)
        self.assertIn("--fail-on", help_result.stdout)
        self.assertEqual(self.run_cli("--version").returncode, 0)

    def test_cli_real_file_json_markdown_and_stdin(self):
        result = self.run_cli("fixtures/api_json.json", "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["findings"], [])
        md = self.run_cli("fixtures/html_risky.json", "--format", "markdown")
        self.assertEqual(md.returncode, 0)
        self.assertIn("Cookie de sessão em resposta HTTP pública", md.stdout)
        via_stdin = self.run_cli("-", "--format", "json", stdin=json.dumps(fixture("api_json")))
        self.assertEqual(via_stdin.stdout, result.stdout)

    def test_malformed_input_and_remote_paths_have_friendly_errors(self):
        malformed = self.run_cli("-", stdin='{"url":"PRIVATE_INPUT",')
        self.assertEqual(malformed.returncode, 2)
        self.assertIn("Erro:", malformed.stderr)
        self.assertNotIn("Traceback", malformed.stderr)
        self.assertNotIn("PRIVATE_INPUT", malformed.stderr)
        self.assertEqual(malformed.stdout, "")
        for path in ("https://example.test/capture.json", "//example.test/share", "missing-capture.json"):
            result = self.run_cli(path)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("Traceback", result.stderr)

    def test_output_is_exclusive_and_never_overwrites_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            first = self.run_cli("fixtures/api_json.json", "--format", "json", "--output", str(path))
            self.assertEqual(first.returncode, 0, first.stderr)
            initial = path.read_bytes()
            second = self.run_cli("fixtures/html_risky.json", "--output", str(path))
            self.assertEqual(second.returncode, 2)
            self.assertEqual(path.read_bytes(), initial)
            source = Path(directory) / "capture.json"
            source.write_text(json.dumps(fixture()), encoding="utf-8")
            before = source.read_bytes()
            same = self.run_cli(str(source), "--output", str(source))
            self.assertEqual(same.returncode, 2)
            self.assertEqual(source.read_bytes(), before)

    def test_fail_on_is_opt_in_and_respects_threshold(self):
        self.assertEqual(self.run_cli("fixtures/html_risky.json").returncode, 0)
        flagged = self.run_cli("fixtures/html_risky.json", "--format", "json", "--fail-on", "high")
        self.assertEqual(flagged.returncode, 1)
        self.assertGreater(json.loads(flagged.stdout)["finding_counts"]["high"], 0)
        self.assertEqual(self.run_cli("fixtures/api_json.json", "--fail-on", "info").returncode, 0)

    def test_end_to_end_analysis_does_not_call_network_apis(self):
        targets = ("socket.socket", "socket.create_connection", "socket.getaddrinfo",
                   "urllib.request.urlopen", "http.client.HTTPConnection.connect",
                   "http.client.HTTPSConnection.connect")
        with ExitStack() as stack:
            for target in targets:
                stack.enter_context(patch(target, side_effect=AssertionError("Network API called")))
            for name in ("html_contextual", "html_risky", "api_json", "local_http"):
                for format_name in ("json", "markdown"):
                    stdout, stderr = StringIO(), StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        code = main([str(ROOT / "fixtures" / f"{name}.json"), "--format", format_name])
                    self.assertEqual(code, 0, stderr.getvalue())
                    self.assertTrue(stdout.getvalue())
                    self.assertEqual(stderr.getvalue(), "")
