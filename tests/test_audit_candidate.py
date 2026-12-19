import copy
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.audit_candidate import AuditError, audit, blob_sha


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], stderr=subprocess.DEVNULL).decode().strip()


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        git(self.root, "init")
        # Exact Git blob audit is deliberately byte-for-byte. Avoid Windows
        # host Git settings and Python text-mode newline conversion in fixtures.
        git(self.root, "config", "core.autocrlf", "false")
        (self.root / "sample.py").write_bytes(b"from brutus import Brutus\n")
        git(self.root, "add", ".")
        git(self.root, "-c", "user.name=Local Test", "-c", "user.email=local@example.invalid", "commit", "-m", "synthetic test")
        self.manifest = {
            "commit": git(self.root, "rev-parse", "HEAD"),
            "tree": git(self.root, "rev-parse", "HEAD^{tree}"),
            "tracked_files": 1,
            "python_files": 1,
            "critical_blobs": {"sample.py": git(self.root, "rev-parse", "HEAD:sample.py")},
        }

    def test_valid(self):
        report = audit(self.root, self.manifest)
        self.assertEqual(report["verified_tracked_files"], 1)
        self.assertEqual(report["python_files_parsed"], 1)
        self.assertEqual(report["missing_dependency_import_sites"], [{"file": "sample.py", "line": 1, "module": "brutus"}])
        self.assertFalse(report["runtime_executed"])

    def test_wrong_commit(self):
        manifest = dict(self.manifest, commit="0" * 40)
        with self.assertRaises(AuditError):
            audit(self.root, manifest)

    def test_wrong_tree(self):
        manifest = dict(self.manifest, tree="0" * 40)
        with self.assertRaises(AuditError):
            audit(self.root, manifest)

    def test_wrong_counts(self):
        for field in ("tracked_files", "python_files"):
            with self.subTest(field=field), self.assertRaises(AuditError):
                audit(self.root, dict(self.manifest, **{field: 2}))

    def test_modified_file(self):
        (self.root / "sample.py").write_text("pass\n")
        with self.assertRaises(AuditError):
            audit(self.root, self.manifest)

    def test_changed_line_endings_rejected(self):
        (self.root / "sample.py").write_bytes(b"from brutus import Brutus\r\n")
        with self.assertRaises(AuditError):
            audit(self.root, self.manifest)

    def test_untracked_file(self):
        (self.root / "untrusted.py").write_text("pass\n")
        with self.assertRaises(AuditError):
            audit(self.root, self.manifest)

    def test_critical_blob_mismatch(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["critical_blobs"]["sample.py"] = "0" * 40
        with self.assertRaises(AuditError):
            audit(self.root, manifest)

    def test_blob_hash(self):
        self.assertEqual(blob_sha(b"test\n"), "9daeafb9864cf43055ae93beb0afd6c7d144bfa4")


if __name__ == "__main__":
    unittest.main()
