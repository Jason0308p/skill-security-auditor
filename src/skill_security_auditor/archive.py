import os
import shutil
import stat
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath


class ArchiveError(ValueError):
    pass


def _safe_name(name):
    path = PurePosixPath(name.replace("\\", "/"))
    if not path.parts or path.is_absolute() or ".." in path.parts or ":" in path.parts[0]:
        raise ArchiveError(f"unsafe archive path: {name}")
    return path


def _preflight(entries, destination, max_files, max_bytes):
    if len(entries) > max_files or sum(size for _, _, size in entries) > max_bytes:
        raise ArchiveError("archive exceeds extraction limits")
    seen = {}
    root = destination.absolute()
    if destination.exists() and (destination.is_symlink() or not destination.is_dir()):
        raise ArchiveError("destination must be a real directory")
    for name, kind, _ in entries:
        key = name.as_posix().rstrip("/")
        folded = key.casefold()
        if folded in seen:
            raise ArchiveError(f"duplicate archive path: {key}")
        seen[folded] = kind
        parts = name.parts
        for index in range(1, len(parts)):
            if seen.get(PurePosixPath(*parts[:index]).as_posix().casefold()) == "file":
                raise ArchiveError("archive file/directory collision")
        for index in range(1, len(parts) + 1):
            existing = destination.joinpath(*parts[:index])
            if existing.exists() or existing.is_symlink():
                if existing.is_symlink() or not existing.resolve().is_relative_to(root.resolve()):
                    raise ArchiveError("destination contains a link outside extraction root")
        target = destination.joinpath(*parts)
        if target.exists() or target.is_symlink():
            raise ArchiveError(f"destination collision: {key}")
    for key, kind in seen.items():
        if kind == "file" and any(other.startswith(key + "/") for other in seen):
            raise ArchiveError("archive file/directory collision")


def _copy_limited(src, dst, counter, max_bytes):
    while chunk := src.read(64 * 1024):
        counter[0] += len(chunk)
        if counter[0] > max_bytes:
            raise ArchiveError("archive exceeds extraction limits")
        dst.write(chunk)


def extract_archive(archive, destination, max_files=5000, max_bytes=100 * 1024 * 1024):
    archive, destination = Path(archive), Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".skill-audit-extract-", dir=destination.parent))
    try:
        if zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as source:
                members = source.infolist()
                entries = []
                for member in members:
                    name = _safe_name(member.filename)
                    mode = member.external_attr >> 16
                    file_type = stat.S_IFMT(mode)
                    if stat.S_ISLNK(mode) or file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                        raise ArchiveError("archive links and special files are not allowed")
                    entries.append((name, "dir" if member.is_dir() else "file", member.file_size))
                _preflight(entries, destination, max_files, max_bytes)
                counter = [0]
                for member, (name, kind, _) in zip(members, entries):
                    target = stage.joinpath(*name.parts)
                    if kind == "dir":
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with source.open(member) as src, target.open("xb") as dst:
                            _copy_limited(src, dst, counter, max_bytes)
        else:
            try:
                source = tarfile.open(archive, "r:*")
            except tarfile.TarError as exc:
                raise ArchiveError("unsupported or corrupt archive") from exc
            with source:
                members = source.getmembers()
                entries = []
                for member in members:
                    name = _safe_name(member.name)
                    if member.isdir():
                        kind = "dir"
                    elif member.isfile():
                        kind = "file"
                    else:
                        raise ArchiveError("archive links and special files are not allowed")
                    entries.append((name, kind, member.size))
                _preflight(entries, destination, max_files, max_bytes)
                counter = [0]
                for member, (name, kind, _) in zip(members, entries):
                    target = stage.joinpath(*name.parts)
                    if kind == "dir":
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        src = source.extractfile(member)
                        if src is None:
                            raise ArchiveError("archive member could not be read")
                        with src, target.open("xb") as dst:
                            _copy_limited(src, dst, counter, max_bytes)
        if destination.exists():
            if any(destination.iterdir()):
                raise ArchiveError("destination must be empty")
            destination.rmdir()
        os.replace(stage, destination)
        return destination
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise