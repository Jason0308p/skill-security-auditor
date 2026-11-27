import io
import json
import tempfile
import unittest
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from skill_security_auditor.cli import main
from skill_security_auditor.models import Finding, ScanReport
from skill_security_auditor.reporting import render_json, render_markdown, render_text
from skill_security_auditor.sources import SafeRedirectHandler, SourceError, download, github_archive_url, npm_metadata_url, npm_tarball_url, resolve_npm_tarball


class InterfaceTests(unittest.TestCase):
    def test_builds_public_source_urls(self):
        self.assertEqual("https://github.com/acme/tool/archive/refs/heads/main.zip", github_archive_url("acme/tool"))
        self.assertEqual("https://registry.npmjs.org/%40scope%2Fpkg", npm_metadata_url("@scope/pkg"))
        self.assertEqual("https://registry.npmjs.org/pkg/-/pkg-1.2.3.tgz", npm_tarball_url("pkg", "1.2.3"))

    def test_reports_json_markdown_and_text(self):
        report = ScanReport("demo", [Finding("RULE", "high", "a.py", 2, "message", "evidence")])
        self.assertEqual("high", json.loads(render_json(report))["risk_level"])
        self.assertIn("# Skill Security Audit", render_markdown(report))
        self.assertIn("HIGH RULE a.py:2", render_text(report))

    def test_cli_scans_local_path_as_json_and_returns_risk_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "bad.sh").write_text("rm -rf /tmp/demo", encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                code = main([tmp, "--format", "json"])
            self.assertEqual(1, code)
            self.assertEqual("high", json.loads(output.getvalue())["risk_level"])

    def test_validates_source_identifiers_and_github_ref_kinds(self):
        with self.assertRaises(ValueError):
            github_archive_url("owner/repo/extra")
        with self.assertRaises(ValueError):
            npm_metadata_url("pkg?x=1")
        self.assertIn("refs/heads/feature%2Fsecure", github_archive_url("acme/tool", "feature/secure", "branch"))
        self.assertIn("refs/tags/v1.2.3", github_archive_url("acme/tool", "v1.2.3", "tag"))
        self.assertTrue(github_archive_url("acme/tool", "a" * 40, "commit").endswith("/" + "a" * 40 + ".zip"))

    def test_rejects_insecure_or_unapproved_download_urls_and_cleans_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "download"
            for url in ("http://github.com/a/b", "https://evil.test/file"):
                with self.assertRaises(SourceError):
                    download(url, dest)
            self.assertFalse(dest.exists())

    def test_resolve_npm_rejects_unapproved_tarball_origin(self):
        response = io.BytesIO(json.dumps({"dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {"dist": {"tarball": "https://evil.test/pkg.tgz"}}}}).encode())
        response.__enter__ = lambda value: value
        response.__exit__ = lambda *args: None
        with patch("skill_security_auditor.sources._open_url", return_value=response):
            with self.assertRaises(SourceError):
                resolve_npm_tarball("pkg")

    def test_redirect_handler_rejects_bad_locations_before_following_and_loops(self):
        handler = SafeRedirectHandler({"github.com"}, max_redirects=1)
        request = urllib.request.Request("https://github.com/a")
        with self.assertRaises(SourceError):
            handler.redirect_request(request, None, 302, "Found", {}, "http://github.com/b")
        with self.assertRaises(SourceError):
            handler.redirect_request(request, None, 302, "Found", {}, "https://127.0.0.1/b")
        first = handler.redirect_request(request, None, 302, "Found", {}, "https://github.com/b")
        with self.assertRaises(SourceError):
            handler.redirect_request(first, None, 302, "Found", {}, "https://github.com/a")

    def test_npm_metadata_read_is_bounded_before_json_parse(self):
        response = io.BytesIO(b"{" + b"x" * 1024)
        response.__enter__ = lambda value: value
        response.__exit__ = lambda *args: None
        response.geturl = lambda: "https://registry.npmjs.org/pkg"
        with patch("skill_security_auditor.sources._open_url", return_value=response):
            with self.assertRaisesRegex(SourceError, "metadata exceeds"):
                resolve_npm_tarball("pkg", metadata_max_bytes=128)

    def test_markdown_escapes_attacker_controlled_fields(self):
        report = ScanReport("<img src=x>", [Finding("R`ULE", "high", "a`b.md", 1, "<script>x</script>", "`boom` <b>x</b>")])
        rendered = render_markdown(report)
        self.assertNotIn("<script>", rendered)
        self.assertNotIn("<img", rendered)
        self.assertNotIn("`boom`", rendered)

    def test_markdown_neutralizes_links_images_autolinks_and_formatting(self):
        attack = "[click](https://evil.test) ![x](https://evil.test/x) <https://evil.test> **bold** # heading\n> quote"
        rendered = render_markdown(ScanReport(attack, [Finding(attack, "high", attack, 1, attack, attack)]))
        for dangerous in ("[click](", "![x](", "<https://", "**bold**", "# heading", "> quote"):
            self.assertNotIn(dangerous, rendered)

    def test_cli_requires_exactly_one_source_and_json_errors_are_structured(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit):
            main([".", "--github", "acme/tool", "--format", "json"])
        self.assertEqual("argument_error", json.loads(stderr.getvalue())["error"]["type"])


if __name__ == "__main__":
    unittest.main()
