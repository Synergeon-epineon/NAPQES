"""Scanner registry and the shared file walk.

The tree is walked once.  Each file is read once (up to ``max_bytes``) and
offered to every file scanner; each scanner decides whether it applies.
"""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Callable, Iterable
from pathlib import Path

from ..model import ScanResult

DEFAULT_EXCLUDES = (
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "target", ".idea", ".vscode",
)
MAX_BYTES = 64 * 1024 * 1024
TEXT_MAX_BYTES = 4 * 1024 * 1024

# (path, data, is_binary, result) -> None
FileScanner = Callable[[Path, bytes, bool, ScanResult], None]


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def iter_files(paths: Iterable[str], excludes: Iterable[str] = DEFAULT_EXCLUDES,
               max_bytes: int = MAX_BYTES) -> Iterable[Path]:
    excl = list(excludes)

    def excluded(p: Path) -> bool:
        s = p.as_posix()
        return any(p.name == e or fnmatch.fnmatch(p.name, e) or fnmatch.fnmatch(s, e) for e in excl)

    for root in paths:
        rp = Path(root)
        if rp.is_file():
            yield rp
            continue
        for dirpath, dirnames, filenames in os.walk(rp):
            dirnames[:] = sorted(d for d in dirnames if not excluded(Path(dirpath) / d))
            for fn in sorted(filenames):
                fp = Path(dirpath) / fn
                if excluded(fp) or fp.is_symlink():
                    continue
                try:
                    if fp.stat().st_size > max_bytes:
                        continue
                except OSError:
                    continue
                yield fp


def scan_paths(paths: Iterable[str], result: ScanResult, scanners: list[FileScanner],
               excludes: Iterable[str] = DEFAULT_EXCLUDES, max_bytes: int = MAX_BYTES) -> None:
    for fp in iter_files(paths, excludes, max_bytes):
        try:
            data = fp.read_bytes()
        except OSError as e:
            result.errors.append(f"{fp}: {e}")
            continue
        result.scanned_files += 1
        binary = is_binary(data)
        for scan in scanners:
            try:
                scan(fp, data, binary, result)
            except Exception as e:  # noqa: BLE001 - one bad file must not abort the inventory
                result.errors.append(f"{fp}: {scan.__module__.rsplit('.', 1)[-1]}: {type(e).__name__}: {e}")


def default_file_scanners() -> list[FileScanner]:
    from . import code, deps, files

    return [files.scan_file, code.scan_file, deps.scan_file]
