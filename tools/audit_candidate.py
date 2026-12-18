"""Verify a local, unmodified AZUL checkout without importing its code."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys


class AuditError(Exception):
    pass


def git(root: Path, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        raise AuditError(f"git {args[0]} failed (exit {result.returncode})")
    return result.stdout


def blob_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def tracked_entries(root: Path) -> dict[str, tuple[str, bytes]]:
    files = {}
    for entry in git(root, "ls-tree", "-rz", "--full-tree", "HEAD").split(b"\0"):
        if not entry:
            continue
        meta, raw_name = entry.split(b"\t", 1)
        mode, kind, sha = meta.decode("ascii").split()
        name = raw_name.decode("utf-8")
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or kind != "blob" or mode not in ("100644", "100755"):
            raise AuditError(f"Unsupported tree entry: {name}")
        local = root
        for part in path.parts:
            local = local / part
            if local.is_symlink():
                raise AuditError(f"Symlink is not allowed: {name}")
        try:
            if not stat.S_ISREG(local.stat().st_mode):
                raise AuditError(f"Not a regular file: {name}")
            data = local.read_bytes()
        except OSError as exc:
            raise AuditError(f"Cannot read tracked file: {name}") from exc
        if blob_sha(data) != sha:
            raise AuditError(f"Blob mismatch: {name}")
        files[name] = (sha, data)
    return files


def audit(root: Path, manifest: dict) -> dict:
    root = root.resolve()
    if Path(git(root, "rev-parse", "--show-toplevel").decode().strip()).resolve() != root:
        raise AuditError("Candidate must be the root of a Git checkout")
    head = git(root, "rev-parse", "HEAD").decode().strip()
    tree = git(root, "rev-parse", "HEAD^{tree}").decode().strip()
    if head != manifest["commit"] or tree != manifest["tree"]:
        raise AuditError("Unexpected commit or tree; use the pinned revision")
    git(root, "fsck", "--full", "--no-reflogs")
    if git(root, "status", "--porcelain=v1", "--untracked-files=all"):
        raise AuditError("Candidate contains tracked changes or untracked files")
    files = tracked_entries(root)
    if len(files) != manifest["tracked_files"]:
        raise AuditError("Tracked file count mismatch")
    for name, sha in manifest["critical_blobs"].items():
        if name not in files or files[name][0] != sha:
            raise AuditError(f"Critical blob mismatch: {name}")
    imports = []
    py_count = 0
    for name, (_, data) in sorted(files.items()):
        if not name.endswith(".py"):
            continue
        py_count += 1
        try:
            syntax = ast.parse(data, filename=name)
        except SyntaxError as exc:
            raise AuditError(f"Python syntax error: {name}:{exc.lineno}") from exc
        for node in ast.walk(syntax):
            roots = []
            if isinstance(node, ast.Import):
                roots = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                roots = [node.module.split(".")[0]]
            for dependency in sorted(set(roots).intersection({"brutus", "insclient"})):
                imports.append({"file": name, "line": node.lineno, "module": dependency})
    if py_count != manifest["python_files"]:
        raise AuditError("Python file count mismatch")
    return {
        "commit": head,
        "tree": tree,
        "verified_tracked_files": len(files),
        "python_files_parsed": py_count,
        "missing_dependency_import_sites": sorted(imports, key=lambda x: (x["file"], x["line"])),
        "runtime_executed": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--manifest", type=Path, default=Path(__file__).resolve().parents[1] / "upstream.json")
    args = parser.parse_args()
    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        print(json.dumps(audit(args.checkout, manifest), indent=2, ensure_ascii=False))
    except (AuditError, OSError, ValueError, KeyError) as exc:
        print(f"Audit failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
