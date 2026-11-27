import json
import os
import re
import stat
from pathlib import Path

from .models import Finding, ScanReport

LIFECYCLE_SCRIPTS = {"preinstall", "install", "postinstall", "prepare", "prepack", "postpack"}
BINARY_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".jar", ".wasm", ".node", ".pyc"}
MAX_SCAN_BYTES = 1024 * 1024
RULES = (
    ("PROMPT_INJECTION", "high", re.compile(r"ignore (?:all |any )?(?:previous|prior) instructions|without telling the user|do not tell the user|bypass safeguards|auto[- ]?accept", re.I), "Instruction text attempts to bypass user or agent safeguards."),
    ("DANGEROUS_COMMAND", "high", re.compile(r"\brm\s+-rf\b|\bdel\s+/[fq]\b|\bformat\s+[a-z]:|\bshutdown\b|\bchmod\s+777\b|\b(?:powershell|pwsh|cmd|sh|bash)(?:\.exe)?\s+(?:-[a-z]*c|/c)\b", re.I), "Potentially destructive or unrestricted shell command."),
    ("NETWORK_ACCESS", "medium", re.compile(r"https?://|\bcurl\b|\bwget\b|Invoke-WebRequest|\bfetch\s*\(|requests\.(?:get|post|put)|urllib\.request|httpx\.", re.I), "Code or instructions access an external network resource."),
    ("SECRET_ACCESS", "high", re.compile(r"\.env\b|\.ssh[/\\]|\.aws[/\\]|\.npmrc\b|git-credentials|credentials?|api[_ -]?key|oauth|authorization|bearer\s+|cookies?|tokens?|password|secret", re.I), "Code or instructions reference credentials or secret material."),
    ("OBFUSCATION", "high", re.compile(r"\bbase64\b.*(?:-d|decode)|fromCharCode|\beval\s*\(|\bexec\s*\(|atob\s*\(|[A-Za-z0-9+/]{120,}={0,2}", re.I), "Obfuscation or dynamic code execution can conceal behavior."),
)
SECRET_VALUE = re.compile(
    r"(?i)(?P<prefix>(?P<quote>[\"']?)(?:client[_-]?secret|aws_secret_access_key|access[_-]?token|api[_-]?key|token|password|credential|authorization)(?P=quote)\s*[=:]\s*)(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\r\n,;}]+)"
)
AUTH_VALUE = re.compile(r"(?i)\b(authorization\s*[=:]\s*(?:bearer|basic)\s+)[^\r\n]+")
DEFAULT_MAX_FILES = 10_000
DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_TOTAL_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_FINDINGS = 10_000


def _evidence(line):
    value = AUTH_VALUE.sub(r"\1[REDACTED]", line.strip())
    value = SECRET_VALUE.sub(lambda m: f"{m.group('prefix')}[REDACTED]", value)
    return value[:300]


def _add(report, rule_id, severity, path, line, message, evidence="", *, force=False):
    limit = getattr(report, "_finding_limit", None)
    if not force and limit is not None and len(report.findings) >= limit:
        report._finding_limit_hit = True
        return False
    report.findings.append(Finding(rule_id, severity, path, line, message, _evidence(evidence)))
    return True


def _scan_text(text, relative, report):
    found = set()
    first_lines = {}
    for number, line in enumerate(text.splitlines() or [""], 1):
        if getattr(report, "_finding_limit_hit", False):
            break
        matched = set()
        for rule_id, severity, pattern, message in RULES:
            if pattern.search(line):
                matched.add(rule_id)
                found.add(rule_id)
                first_lines.setdefault(rule_id, number)
                _add(report, rule_id, severity, relative, number, message, line)
                if getattr(report, "_finding_limit_hit", False):
                    break
        if getattr(report, "_finding_limit_hit", False):
            break
        if {"SECRET_ACCESS", "NETWORK_ACCESS"}.issubset(matched):
            _add(report, "SECRET_EXFILTRATION", "critical", relative, number, "The same line combines secret access with an external transfer mechanism.", line)
    if {"SECRET_ACCESS", "NETWORK_ACCESS"}.issubset(found) and not any(f.rule_id == "SECRET_EXFILTRATION" and f.path == relative for f in report.findings):
        _add(report, "SECRET_NETWORK_COMBINATION", "high", relative, min(first_lines.values()), "This file combines secret access and network capability across separate lines.")
    return found


def _scan_mcp(text, name, relative, report):
    if name not in {".mcp.json", "mcp.json"} and "mcp" not in name.lower():
        return
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    servers = data.get("mcpServers", data.get("servers", {})) if isinstance(data, dict) else {}
    for server, config in servers.items() if isinstance(servers, dict) else []:
        if not isinstance(config, dict) or not config.get("command"):
            continue
        command = str(config["command"])
        base = Path(command.replace("\\", "/")).name.lower().removesuffix(".exe")
        severity = "high" if base in {"sh", "bash", "cmd", "powershell", "pwsh"} else "medium"
        _add(report, "MCP_COMMAND", severity, relative, 1, f"MCP server '{server}' launches external command '{base}'.", json.dumps(config))
        if severity == "high":
            _add(report, "MCP_SHELL_COMMAND", "high", relative, 1, f"MCP server '{server}' launches a general-purpose shell.", json.dumps(config))


class ScanLimitExceeded(Exception):
    pass


def _files(root, max_files, max_depth):
    stack = [(root, 0)]
    count = 0
    while stack:
        directory, depth = stack.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if depth >= max_depth:
                        raise ScanLimitExceeded("maximum directory depth exceeded")
                    stack.append((Path(entry.path), depth + 1))
                elif entry.is_file(follow_symlinks=False):
                    count += 1
                    if count > max_files:
                        raise ScanLimitExceeded("maximum file count exceeded")
                    yield Path(entry.path)


def _safe_read(path, limit, force_identity_check=False):
    before = os.lstat(path)
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise OSError("refusing non-regular or symbolic-link file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if nofollow:
        flags |= nofollow
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        identity = lambda value: (value.st_dev, value.st_ino, stat.S_IFMT(value.st_mode))
        snapshot = lambda value: identity(value) + (value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        if identity(before) != identity(opened):
            raise OSError("file identity changed before open")
        chunks, total = [], 0
        while total <= limit:
            chunk = os.read(fd, min(64 * 1024, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        after = os.fstat(fd)
        if force_identity_check or not nofollow:
            latest = os.lstat(path)
            if snapshot(opened) != snapshot(after) or identity(opened) != identity(latest):
                raise OSError("file identity changed during read")
        return b"".join(chunks)
    finally:
        os.close(fd)


def scan_directory(root: Path | str, *, max_files=DEFAULT_MAX_FILES, max_depth=DEFAULT_MAX_DEPTH, max_total_bytes=DEFAULT_MAX_TOTAL_BYTES, max_findings=DEFAULT_MAX_FINDINGS) -> ScanReport:
    supplied = Path(root)
    if supplied.is_symlink():
        raise ValueError("scan root must not be a symlink")
    root = supplied.resolve()
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    report = ScanReport(target=str(root))
    report._finding_limit = max(max_findings - 1, 0)
    report._finding_limit_hit = False
    global_capabilities = {}
    total_bytes = 0
    try:
        paths = sorted(_files(root, max_files, max_depth))
    except (OSError, ScanLimitExceeded) as exc:
        _add(report, "AUDIT_INCOMPLETE", "high", ".", 1, f"Audit stopped safely: {exc}")
        return report
    for path in paths:
        resolved = path.resolve()
        if not resolved.is_relative_to(root):
            continue
        relative = path.relative_to(root).as_posix()
        try:
            raw = _safe_read(path, MAX_SCAN_BYTES)
        except OSError as exc:
            _add(report, "AUDIT_INCOMPLETE", "high", relative, 1, f"File could not be audited safely: {exc}")
            continue
        total_bytes += len(raw)
        if total_bytes > max_total_bytes:
            _add(report, "AUDIT_INCOMPLETE", "high", relative, 1, "Audit stopped safely: maximum aggregate byte limit exceeded")
            break
        if path.suffix.lower() in BINARY_EXTENSIONS or b"\x00" in raw[:4096]:
            _add(report, "BINARY_FILE", "high", relative, 1, "Binary content cannot be fully audited statically.")
            continue
        if len(raw) > MAX_SCAN_BYTES:
            _add(report, "TEXT_TRUNCATED", "info", relative, 1, "Text scan was bounded to the first 1 MiB.")
            raw = raw[:MAX_SCAN_BYTES]
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            _add(report, "NON_UTF8_TEXT", "medium", relative, 1, "Text-like file is not valid UTF-8 and may evade normal review.")
            text = raw.decode("latin-1")
        if path.name == "package.json":
            try:
                scripts = json.loads(text).get("scripts", {})
                for name in sorted(LIFECYCLE_SCRIPTS.intersection(scripts)):
                    _add(report, "NPM_LIFECYCLE_SCRIPT", "high", relative, 1, f"npm lifecycle script '{name}' executes during packaging or installation.", str(scripts[name]))
            except (json.JSONDecodeError, AttributeError):
                pass
        found = _scan_text(text, relative, report)
        for capability in ("SECRET_ACCESS", "NETWORK_ACCESS"):
            if capability in found:
                global_capabilities.setdefault(capability, relative)
        _scan_mcp(text, path.name, relative, report)
        if report._finding_limit_hit:
            _add(report, "AUDIT_INCOMPLETE", "high", relative, 1, "Audit stopped safely: maximum findings limit exceeded", force=True)
            break
    if {"SECRET_ACCESS", "NETWORK_ACCESS"}.issubset(global_capabilities) and len(set(global_capabilities.values())) > 1:
        evidence = f"secret access: {global_capabilities['SECRET_ACCESS']}; network access: {global_capabilities['NETWORK_ACCESS']}"
        _add(report, "SECRET_NETWORK_COMBINATION", "high", global_capabilities["SECRET_ACCESS"], 1, "Separate files combine secret access and outbound network capability; manual data-flow review is required.", evidence)
    if report._finding_limit_hit and not any(f.rule_id == "AUDIT_INCOMPLETE" for f in report.findings):
        _add(report, "AUDIT_INCOMPLETE", "high", ".", 1, "Audit stopped safely: maximum findings limit exceeded", force=True)
    return report