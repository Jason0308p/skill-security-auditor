import json
import ipaddress
import re
import socket
import urllib.parse
import urllib.request
from pathlib import Path


class SourceError(ValueError):
    pass


REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
PACKAGE_RE = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*\Z")
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]*\Z")
REF_RE = re.compile(r"(?!.*(?:\.\.|//|@\{|\\))[A-Za-z0-9._/-]+\Z")
APPROVED_HOSTS = {"github.com", "codeload.github.com", "registry.npmjs.org"}
MAX_REDIRECTS = 5
MAX_NPM_METADATA_BYTES = 8 * 1024 * 1024


def _valid_repo(repo):
    if not isinstance(repo, str) or not REPO_RE.fullmatch(repo) or repo.endswith(".git"):
        raise ValueError("invalid GitHub repository; expected OWNER/REPO")
    return repo


def _valid_package(package):
    if not isinstance(package, str) or not PACKAGE_RE.fullmatch(package):
        raise ValueError("invalid npm package name")
    return package


def _valid_version(version):
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise ValueError("invalid npm version")
    return version


def _validate_url(url, hosts=APPROVED_HOSTS, require_public=False):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port not in (None, 443):
        raise SourceError("only credential-free HTTPS source URLs are allowed")
    hostname = (parsed.hostname or "").lower()
    if hostname not in hosts:
        raise SourceError("source host is not approved")
    if require_public:
        try:
            addresses = {item[4][0] for item in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)}
        except OSError as exc:
            raise SourceError("source host could not be resolved safely") from exc
        if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
            raise SourceError("source host does not resolve exclusively to public addresses")
    return url


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, hosts=APPROVED_HOSTS, max_redirects=MAX_REDIRECTS):
        self.hosts = frozenset(hosts)
        self.max_redirects = max_redirects

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        _validate_url(target, self.hosts, require_public=True)
        history = tuple(getattr(req, "_safe_redirect_history", ()))
        normalized = urllib.parse.urlsplit(target).geturl()
        if normalized in history or normalized == req.full_url or len(history) >= self.max_redirects:
            raise SourceError("redirect loop or redirect limit exceeded")
        redirected = super().redirect_request(req, fp, code, msg, headers, target)
        if redirected is None:
            raise SourceError("redirect was not permitted")
        redirected._safe_redirect_history = history + (req.full_url,)
        return redirected


def _open_url(request, hosts=APPROVED_HOSTS, timeout=30):
    opener = urllib.request.build_opener(SafeRedirectHandler(hosts))
    return opener.open(request, timeout=timeout)


def github_archive_url(repo, ref="main", ref_type="branch"):
    _valid_repo(repo)
    if ref_type not in {"branch", "tag", "commit"}:
        raise ValueError("GitHub ref type must be branch, tag, or commit")
    if ref_type == "commit":
        if not re.fullmatch(r"[0-9a-fA-F]{40}", ref):
            raise ValueError("GitHub commits must be full 40-character SHA values")
        return f"https://github.com/{repo}/archive/{ref}.zip"
    if not isinstance(ref, str) or not REF_RE.fullmatch(ref) or ref.startswith("/") or ref.endswith("/"):
        raise ValueError("invalid GitHub ref")
    kind = "heads" if ref_type == "branch" else "tags"
    return f"https://github.com/{repo}/archive/refs/{kind}/{urllib.parse.quote(ref, safe='')}.zip"


def npm_metadata_url(package):
    return "https://registry.npmjs.org/" + urllib.parse.quote(_valid_package(package), safe="")


def npm_tarball_url(package, version):
    package, version = _valid_package(package), _valid_version(version)
    base = package.rsplit("/", 1)[-1]
    return f"https://registry.npmjs.org/{package}/-/{base}-{version}.tgz"


def download(url, destination, max_bytes=100 * 1024 * 1024):
    _validate_url(url)
    destination = Path(destination)
    partial = destination.with_name(destination.name + ".part")
    partial.unlink(missing_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": "skill-security-auditor/0.1"})
    try:
        with _open_url(request) as response, partial.open("xb") as output:
            _validate_url(response.geturl())
            total = 0
            while chunk := response.read(64 * 1024):
                total += len(chunk)
                if total > max_bytes:
                    raise SourceError("download exceeds size limit")
                output.write(chunk)
        partial.replace(destination)
    except Exception:
        partial.unlink(missing_ok=True)
        destination.unlink(missing_ok=True)
        raise
    return destination


def resolve_npm_tarball(package, version=None, metadata_max_bytes=MAX_NPM_METADATA_BYTES):
    package = _valid_package(package)
    if version is not None:
        _valid_version(version)
    request = urllib.request.Request(npm_metadata_url(package), headers={"User-Agent": "skill-security-auditor/0.1"})
    with _open_url(request, {"registry.npmjs.org"}) as response:
        _validate_url(response.geturl() if hasattr(response, "geturl") else npm_metadata_url(package), {"registry.npmjs.org"})
        raw = response.read(metadata_max_bytes + 1)
        if len(raw) > metadata_max_bytes:
            raise SourceError("npm metadata exceeds size limit")
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise SourceError("npm metadata is invalid JSON") from exc
    version = version or data["dist-tags"]["latest"]
    _valid_version(version)
    tarball = data["versions"][version]["dist"]["tarball"]
    return _validate_url(tarball, {"registry.npmjs.org"})