import argparse
import json
import sys
import tempfile
from pathlib import Path

from .archive import extract_archive
from .reporting import render_json, render_markdown, render_text
from .scanner import scan_directory
from .sources import download, github_archive_url, resolve_npm_tarball


class AuditParser(argparse.ArgumentParser):
    def error(self, message):
        fmt = "text"
        if "--format" in sys.argv:
            try:
                fmt = sys.argv[sys.argv.index("--format") + 1]
            except IndexError:
                pass
        if fmt == "json":
            self.exit(2, json.dumps({"error": {"type": "argument_error", "message": message}}) + "\n")
        super().error(message)


def _parser():
    parser = AuditParser(description="Statically audit AI skills and packages without executing them.")
    parser.add_argument("target", nargs="?", help="local directory")
    parser.add_argument("--github", metavar="OWNER/REPO")
    parser.add_argument("--npm", metavar="PACKAGE")
    parser.add_argument("--ref", default="main", help="GitHub branch, tag, or full commit SHA")
    parser.add_argument("--ref-type", choices=("branch", "tag", "commit"), default="branch")
    parser.add_argument("--version", help="npm immutable version")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    return parser


def main(argv=None):
    parser = _parser()
    args = None
    original_argv = sys.argv
    if argv is not None:
        sys.argv = [original_argv[0], *argv]
    try:
        args = parser.parse_args(argv)
        if sum(value is not None for value in (args.target, args.github, args.npm)) != 1:
            parser.error("provide exactly one local target, --github, or --npm")
        if args.github is None and (args.ref != "main" or args.ref_type != "branch"):
            parser.error("--ref and --ref-type require --github")
        if args.npm is None and args.version is not None:
            parser.error("--version requires --npm")
        with tempfile.TemporaryDirectory(prefix="skill-audit-") as tmp:
            if args.github or args.npm:
                url = github_archive_url(args.github, args.ref, args.ref_type) if args.github else resolve_npm_tarball(args.npm, args.version)
                suffix = ".zip" if args.github else ".tgz"
                archive = download(url, Path(tmp) / f"source{suffix}")
                root = extract_archive(archive, Path(tmp) / "extracted")
            else:
                root = Path(args.target)
            report = scan_directory(root)
        renderer = {"text": render_text, "json": render_json, "markdown": render_markdown}[args.format]
        print(renderer(report), end="")
        return 1 if report.risk_level in {"high", "critical"} else 0
    except (ValueError, OSError, KeyError, json.JSONDecodeError) as exc:
        if args is not None and args.format == "json":
            print(json.dumps({"error": {"type": "audit_error", "message": str(exc)}}), file=sys.stderr)
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        sys.argv = original_argv


if __name__ == "__main__":
    raise SystemExit(main())