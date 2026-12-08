"""Tests for AOB scanning, annotations, symbols and binary diffing."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for _candidate in (ROOT / "src", HERE):
    if str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

import _pe  # noqa: E402
from remap import query  # noqa: E402
from remap.db import Index  # noqa: E402
from remap.diff import diff_indexes, render_diff  # noqa: E402
from remap.index_pe import build_index  # noqa: E402


class ScanAnnotateDiffCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="remap-test-")
        cls.tmp = Path(cls._tmp.name)
        cls.pe_v1 = _pe.build(cls.tmp / "v1.exe", version=1)
        cls.pe_v2 = _pe.build(cls.tmp / "v2.exe", version=2)
        cls.db_v1 = cls.tmp / "v1.remap.sqlite"
        cls.db_v2 = cls.tmp / "v2.remap.sqlite"
        build_index(cls.pe_v1, cls.db_v1, log=lambda _message: None)
        build_index(cls.pe_v2, cls.db_v2, log=lambda _message: None)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _index(self, path: Path = None) -> Index:
        return Index(path or self.db_v1)

    def _fresh(self, name: str) -> tuple[Path, Index]:
        db = self.tmp / name
        build_index(self.pe_v1, db, log=lambda _message: None)
        return db, Index(db)

    def test_scan_exact_pattern(self):
        with self._index() as index:
            result = query.scan(index, "48 8D 0D ?? ?? ?? ??")
            self.assertEqual(result["length"], 7)
            self.assertEqual(result["returned"], 1)
            match = result["matches"][0]
            self.assertEqual(match["rva"], 0x1000)
            self.assertEqual(match["section"], ".text")
            self.assertEqual(match["function"], 0x1000)
            self.assertEqual(match["function_label"], "sub_00001000")
            self.assertTrue(any(item["target"] for item in match["window"]))
            self.assertEqual(match["bytes"], "48 8d 0d f9 0f 00 00")

    def test_scan_second_pattern_and_section_filter(self):
        with self._index() as index:
            result = query.scan(index, "488B05????????", section=".text")
            self.assertEqual(result["returned"], 1)
            self.assertEqual(result["matches"][0]["rva"], 0x1040)

    def test_scan_no_match_and_bad_pattern(self):
        with self._index() as index:
            self.assertEqual(query.scan(index, "DE AD BE EF DE AD BE EF")["returned"], 0)
            with self.assertRaises(ValueError):
                query.scan(index, "48 8D 0Z")
            with self.assertRaises(ValueError):
                query.scan(index, "?? ?? ??")

    def test_annotate_renders_everywhere(self):
        _db, index = self._fresh("annotate.remap.sqlite")
        with index:
            query.annotate(index, 0x1000, "entry_setup", kind="func", note="unit test")
            query.annotate(index, 0x1040, "helper_call", kind="func")
            query.annotate(index, 0x3000, "g_pointer_slot", kind="global")

            self.assertEqual(index.func_label(0x1000), "entry_setup")
            self.assertEqual(index.describe(0x3000), "g_pointer_slot")

            disasm = query.disassemble(index, 0x1000, lines=2)
            self.assertTrue(
                any("helper_call" in comment for comment in disasm["instructions"][1]["comments"])
            )
            report = query.function_report(index, 0x1000)
            self.assertEqual(report["label"], "entry_setup")
            self.assertTrue(any(call["label"] == "helper_call" for call in report["callees"]))
            graph = query.callgraph(index, 0x1000, depth=1)
            self.assertEqual(graph["callees"][0]["label"], "helper_call")
            xrefs = query.list_xrefs(index, 0x2000)
            self.assertEqual(xrefs["xrefs"][0]["function_label"], "entry_setup")
            traced = query.trace(index, 0x101B, "rax")
            self.assertIn("entry_setup", traced["rendered"])

    def test_symbols_export_import_roundtrip(self):
        _db, index = self._fresh("symbols.remap.sqlite")
        with index:
            query.annotate(index, 0x1000, "alpha", kind="func", note="one")
            query.annotate(index, 0x2000, "greeting", kind="global")
            payload = query.export_symbols(index)
            self.assertEqual(len(payload["annotations"]), 2)
            json.dumps(payload)

            query.annotate(index, 0x1040, "to_be_removed", kind="func")
            result = query.import_symbols(index, payload, replace=True)
            self.assertEqual(result["imported"], 2)
            self.assertEqual(index.func_label(0x1000), "alpha")
            self.assertEqual(index.describe(0x2000), "greeting")
            self.assertNotEqual(index.func_label(0x1040), "to_be_removed")

            merged = query.import_symbols(index, {"symbols": {"beta": 0x1040}})
            self.assertEqual(merged["imported"], 1)
            self.assertEqual(index.func_label(0x1040), "beta")

    def test_reindex_preserves_annotations(self):
        db, index = self._fresh("reindex.remap.sqlite")
        with index:
            query.annotate(index, 0x1000, "persisted_label", kind="func")
        summary = build_index(self.pe_v1, db, log=lambda _message: None)
        self.assertEqual(summary["annotations_preserved"], 1)
        with Index(db) as reloaded:
            self.assertEqual(reloaded.func_label(0x1000), "persisted_label")

    def test_diff_reports_changes(self):
        report = diff_indexes(self.db_v1, self.db_v2)
        self.assertEqual(report["functions"]["delta_count"], 0)
        self.assertEqual(report["imports"]["added_count"], 0)
        self.assertEqual(report["imports"]["removed_count"], 0)
        self.assertGreaterEqual(report["strings"]["added_count"], 2)
        self.assertGreaterEqual(report["strings"]["removed_count"], 1)
        self.assertIn("new_version_marker", report["strings"]["added"])
        self.assertIn("hello_from_fixture", report["strings"]["removed"])
        self.assertGreaterEqual(report["anchors"]["matched"], 2)
        self.assertFalse(report["same_sha256"])
        text = render_diff(report)
        self.assertIn("functions", text)
        self.assertIn("new_version_marker", text)

    def test_diff_same_index(self):
        report = diff_indexes(self.db_v1, self.db_v1)
        self.assertTrue(report["same_sha256"])
        self.assertEqual(report["strings"]["added_count"], 0)
        self.assertEqual(report["strings"]["removed_count"], 0)

    def test_groups_on_v2(self):
        with self._index(self.db_v2) as index:
            result = query.groups(index, "version_marker|hello_from_fixture")
            self.assertEqual(result["matched_strings"], 2)
            self.assertEqual(result["unreferenced_count"], 1)
            self.assertEqual(result["registrar_count"], 1)

    def test_memory_audit_header_driven(self):
        from remap.memory_audit import audit, read_headers

        header = self.tmp / "sample_api.h"
        header.write_text(
            "#define SAMPLE_FLAG 0x2\n"
            "int example_close(void *object, unsigned long long flags);\n",
            encoding="utf-8",
        )
        with self._index() as index:
            parsed = read_headers([header])
            self.assertIn("example_close", parsed["signatures"])
            self.assertIn(2, parsed["flags"])
            report = audit(index, [header], [0x1050])
            self.assertEqual(len(report["functions"]), 1)
            events = report["functions"][0]["events"]
            self.assertEqual(len(events), 1)
            event = events[0]
            self.assertEqual(event["api"], "example_close")
            self.assertEqual(event["dll"], "example.dll")
            self.assertEqual([argument["name"] for argument in event["arguments"]],
                             ["object", "flags"])

    def test_legacy_index_without_annotations(self):
        import shutil
        import sqlite3

        legacy = self.tmp / "legacy.remap.sqlite"
        shutil.copyfile(self.db_v1, legacy)
        conn = sqlite3.connect(legacy)
        conn.execute("DROP TABLE annotations")
        conn.execute("UPDATE meta SET v='1' WHERE k='schema_version'")
        conn.commit()
        conn.close()
        with Index(legacy) as index:
            result = query.stats(index)
            self.assertNotIn("annotations", result["counts"])
            self.assertEqual(query.export_symbols(index)["annotations"], [])
            query.annotate(index, 0x1000, "upgraded_label", kind="func")
            self.assertEqual(index.func_label(0x1000), "upgraded_label")

    def test_named_global_profile(self):
        profile = self.tmp / "profile.json"
        profile.write_text(
            json.dumps({"globals": {"greeting": "0x2000"}}), encoding="utf-8"
        )
        with Index(self.db_v1, profile_path=profile) as index:
            self.assertEqual(index.globals["greeting"], 0x2000)
            result = query.callsites(index, 0x20, window=8, refs_globals=["greeting"])
            self.assertEqual(result["total_sites"], 1)
            with self.assertRaises(ValueError):
                query.callsites(index, 0x20, refs_globals=["not_in_profile"])


if __name__ == "__main__":
    unittest.main()
