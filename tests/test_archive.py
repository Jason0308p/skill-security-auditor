import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
import warnings

from skill_security_auditor.archive import ArchiveError, _copy_limited, extract_archive


class ArchiveTests(unittest.TestCase):
    def test_extracts_safe_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "safe.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("pkg/SKILL.md", "safe")
            output = Path(tmp) / "out"
            extract_archive(archive, output)
            self.assertEqual("safe", (output / "pkg" / "SKILL.md").read_text())

    def test_rejects_zip_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "bad.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("../escape", "bad")
            with self.assertRaises(ArchiveError):
                extract_archive(archive, Path(tmp) / "out")

    def test_rejects_tar_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "bad.tgz"
            with tarfile.open(archive, "w:gz") as tf:
                info = tarfile.TarInfo("link")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
            with self.assertRaises(ArchiveError):
                extract_archive(archive, Path(tmp) / "out")

    def test_enforces_size_and_file_count_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "many.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("a", "1234")
                zf.writestr("b", "5678")
            with self.assertRaises(ArchiveError):
                extract_archive(archive, Path(tmp) / "out1", max_files=1)
            with self.assertRaises(ArchiveError):
                extract_archive(archive, Path(tmp) / "out2", max_bytes=7)

    def test_preflights_all_members_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "mixed.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("safe.txt", "safe")
                zf.writestr("../escape", "bad")
            output = Path(tmp) / "out"
            with self.assertRaises(ArchiveError):
                extract_archive(archive, output)
            self.assertFalse((output / "safe.txt").exists())

    def test_rejects_existing_destination_symlink_and_collisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            output = root / "out"
            output.mkdir()
            try:
                (output / "pkg").symlink_to(outside, target_is_directory=True)
            except OSError:
                self.skipTest("symlinks unavailable")
            archive = root / "safe.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("pkg/file.txt", "bad")
            with self.assertRaises(ArchiveError):
                extract_archive(archive, output)
            self.assertFalse((outside / "file.txt").exists())

    def test_rejects_duplicate_and_file_directory_collisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "collision.zip"
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(archive, "w") as zf:
                    zf.writestr("same", "one")
                    zf.writestr("same", "two")
            with self.assertRaises(ArchiveError):
                extract_archive(archive, Path(tmp) / "out")

    def test_runtime_byte_counter_removes_partial_output(self):
        output = io.BytesIO()
        with self.assertRaises(ArchiveError):
            _copy_limited(io.BytesIO(b"12345678"), output, [0], 4)
        self.assertEqual(b"", output.getvalue())


if __name__ == "__main__":
    unittest.main()
