"""Fail CI if a title-, vendor- or machine-specific string appears anywhere.

The needles are assembled from fragments on purpose: this file must pass its
own check, so the literal banned strings never appear in the repository even
inside the scanner.
"""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SKIP_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "build",
    "dist",
    ".venv",
    "venv",
    "node_modules",
}
SKIP_SUFFIXES = {
    ".pyc",
    ".pyo",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".exe",
    ".dll",
    ".zip",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
}
MAX_BYTES = 2 * 1024 * 1024


def banned_needles() -> list[str]:
    return [
        "gt" + "a",
        "ameri" + "cas",
        "cyber" + "leek",
        "game_" + "scar" + "lett" + "_master",
        "scar" + "lett",
        "gt" + "a6",
        "device" + "x",
        "vi" + "kit",
        "0x0875" + "9d00",
        "e950" + "20b2",
        "h:" + "\\xo" + "bxgdk",
        "c:" + "\\users" + "\\dek" + "i",
        "vice-" + "runtime",
        "1.0.2.1-" + "cyber",
    ]


def repository_files() -> list[Path]:
    files = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(ROOT)
        if any(part in SKIP_DIRECTORIES for part in relative.parts):
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        files.append(path)
    return files


class PublicScrubCase(unittest.TestCase):
    def test_no_banned_strings(self):
        needles = banned_needles()
        hits: list[str] = []
        scanned = 0
        for path in repository_files():
            relative = path.relative_to(ROOT).as_posix()
            lowered_path = relative.lower()
            for needle in needles:
                if needle in lowered_path:
                    hits.append(f"{relative}: banned path fragment {needle!r}")
            data = path.read_bytes()
            if len(data) > MAX_BYTES:
                hits.append(f"{relative}: file exceeds 2 MiB")
                continue
            scanned += 1
            text = data.decode("utf-8", "replace").lower()
            for needle in needles:
                if needle in text:
                    index = text.index(needle)
                    line = text.count("\n", 0, index) + 1
                    hits.append(f"{relative}:{line}: banned fragment {needle!r}")
        self.assertGreater(scanned, 0, "no repository files were scanned")
        self.assertEqual(hits, [], "banned title/vendor/path references found:\n" + "\n".join(hits))

    def test_repository_stays_small(self):
        total = sum(path.stat().st_size for path in repository_files())
        self.assertLess(total, 2 * 1024 * 1024, f"repository is {total} bytes")


if __name__ == "__main__":
    unittest.main()
