"""End-to-end indexing and query tests on a synthetic x64 PE."""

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
from remap.index_pe import build_index  # noqa: E402


class FixtureCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="remap-test-")
        cls.tmp = Path(cls._tmp.name)
        cls.pe = _pe.build(cls.tmp / "fixture.exe", version=1)
        cls.db = cls.tmp / "fixture.remap.sqlite"
        cls.summary = build_index(cls.pe, cls.db, log=lambda _message: None)
        cls.index = Index(cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.index.close()
        cls._tmp.cleanup()

    def test_summary_counts(self):
        counts = self.summary["counts"]
        self.assertEqual(counts["funcs"], 4)
        self.assertEqual(counts["imports"], 2)
        self.assertEqual(counts["exports"], 1)
        self.assertGreaterEqual(counts["xrefs"], 4)
        self.assertGreaterEqual(counts["calls"], 1)
        self.assertEqual(counts["vcalls"], 1)
        self.assertEqual(counts["vtables"], 1)

    def test_stats_and_sections(self):
        result = query.stats(self.index, top_vcalls=3)
        self.assertEqual(result["image_base"], _pe.IMAGE_BASE)
        self.assertEqual(result["entry_rva"], _pe.TEXT_RVA)
        self.assertEqual(result["counts"]["funcs"], 4)
        sections = {item["name"] for item in result["sections"]}
        self.assertIn(".text", sections)
        self.assertIn(".pdata", sections)
        self.assertEqual(len(result["top_vcall_offsets"]), 1)
        self.assertEqual(result["top_vcall_offsets"][0]["offset"], 0x20)

    def test_strings_with_xrefs(self):
        result = query.list_strings(self.index, "hello_from_fixture")
        self.assertEqual(result["total"], 1)
        item = result["strings"][0]
        self.assertEqual(item["rva"], 0x2000)
        self.assertEqual(item["encoding"], "ascii")
        self.assertTrue(item["xrefs"])
        self.assertEqual(item["xrefs"][0]["function"], 0x1000)
        self.assertEqual(item["functions"][0]["label"], "sub_00001000")

    def test_utf16_string(self):
        result = query.list_strings(self.index, "wide_marker")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["strings"][0]["encoding"], "utf16")

    def test_imports_and_callers(self):
        result = query.list_imports(self.index, "example")
        self.assertEqual(result["total"], 2)
        by_name = {item["name"]: item for item in result["imports"]}
        self.assertIn("example_open", by_name)
        self.assertIn("example_close", by_name)
        close = by_name["example_close"]
        self.assertGreaterEqual(close["direct_sites"], 1)
        self.assertEqual(close["callers"][0]["rva"], 0x1050)

        with_sites = query.list_imports(self.index, "example/close", sites=True)
        self.assertEqual(with_sites["total"], 1)
        sites = with_sites["imports"][0]["sites"]
        self.assertTrue(any(site["rva"] == 0x1050 for site in sites))

    def test_exports(self):
        result = query.list_exports(self.index, "fixture")
        self.assertEqual(result["total"], 1)
        item = result["exports"][0]
        self.assertEqual(item["name"], "fixture_entry")
        self.assertEqual(item["rva"], 0x1070)

    def test_function_report(self):
        result = query.function_report(self.index, 0x1000)
        self.assertEqual(result["label"], "sub_00001000")
        self.assertEqual(result["end"], 0x101C)
        self.assertTrue(any(call["rva"] == 0x1040 for call in result["callees"]))
        self.assertTrue(any(text["text"] == "hello_from_fixture" for text in result["strings"]))
        self.assertEqual(result["vcall_slots"][0]["offset"], 0x20)

    def test_disassembly_annotations(self):
        result = query.disassemble(self.index, 0x1000, lines=8)
        instructions = result["instructions"]
        self.assertEqual(instructions[0]["rva"], 0x1000)
        self.assertEqual(instructions[0]["mnemonic"], "lea")
        self.assertTrue(any("hello_from_fixture" in c for c in instructions[0]["comments"]))
        self.assertTrue(any("sub_00001040" in c for c in instructions[1]["comments"]))
        self.assertTrue(any("vcall +0x20" in c for c in instructions[3]["comments"]))
        self.assertEqual(instructions[4]["mnemonic"], "mov")
        self.assertEqual(instructions[4]["op_str"], "eax, 0x2a")

    def test_xrefs_and_refs(self):
        xrefs = query.list_xrefs(self.index, 0x2000)
        self.assertGreaterEqual(xrefs["total"], 1)
        self.assertEqual(xrefs["xrefs"][0]["function"], 0x1000)

        refs = query.refs(self.index, 0x2000)
        self.assertGreaterEqual(refs["total"], 1)
        self.assertTrue(any(item["rva"] == 0x1000 for item in refs["refs"]))

    def test_callgraph(self):
        result = query.callgraph(self.index, 0x1000, depth=2, direction="both")
        self.assertEqual(result["root"], 0x1000)
        self.assertTrue(any(node["rva"] == 0x1040 for node in result["callees"]))
        self.assertFalse(result["truncated"])

    def test_vtable(self):
        result = query.vtable_report(self.index, 0x2170)
        self.assertTrue(result["contains"])
        self.assertTrue(result["canonical"])
        self.assertEqual(result["table"]["count"], 4)
        self.assertEqual(result["entries"][0]["target_rva"], 0x1040)
        self.assertEqual(result["entries"][1]["target_rva"], 0x1050)

    def test_vcalls(self):
        histogram = query.list_vcalls(self.index, top=5)
        self.assertEqual(histogram["offsets"][0]["offset"], 0x20)
        self.assertEqual(histogram["offsets"][0]["sites"], 1)

        by_offset = query.list_vcalls(self.index, offset=0x20)
        self.assertEqual(by_offset["total"], 1)
        self.assertEqual(by_offset["sites"][0]["rva"], 0x1013)

        by_func = query.list_vcalls(self.index, func=0x1000)
        self.assertEqual(by_func["scope"], "function")
        self.assertEqual(by_func["sites"][0]["offset"], 0x20)

    def test_callsites(self):
        result = query.callsites(self.index, 0x20, window=4, limit=5)
        self.assertEqual(result["total_sites"], 1)
        site = result["sites"][0]
        self.assertEqual(site["rva"], 0x1013)
        self.assertTrue(any(item["text"].startswith("call") for item in site["window"]))

    def test_ptrs_and_read(self):
        ptrs = query.list_ptrs(self.index, [0x1070])
        locations = {hit["rva"] for hit in ptrs["targets"][0]["hits"]}
        self.assertIn(0x3000, locations)
        self.assertIn(0x2188, locations)

        data = query.read_bytes(self.index, 0x1000, 16)
        self.assertEqual(data["length"], 16)
        self.assertTrue(data["hex"].startswith("488d0d"))

    def test_window(self):
        result = query.window(self.index, 0x1013, before=2, after=1)
        self.assertEqual(result["function"], 0x1000)
        self.assertTrue(any(item["target"] for item in result["instructions"]))

    def test_trace_constant_and_address(self):
        constant = query.trace(self.index, 0x101B, "rax")
        self.assertEqual(constant["proof"], "PROVEN")
        self.assertEqual(constant["root"]["kind"], "expression")
        self.assertIn(0x1016, constant["evidence_rvas"])

        address = query.trace(self.index, 0x1007, "rcx")
        self.assertEqual(address["proof"], "PROVEN")
        self.assertEqual(address["root"]["kind"], "expression")
        leaves = address["root"]["inputs"]
        self.assertEqual(leaves[0]["kind"], "address")
        self.assertEqual(leaves[0]["rva"], 0x2000)

    def test_trace_json_serialisable(self):
        report = query.trace(self.index, 0x101B, "rax")
        json.dumps(report)

    def test_groups(self):
        result = query.groups(self.index, "hello|example|fixture")
        self.assertGreaterEqual(result["registrar_count"], 1)
        labels = {item["label"] for item in result["registrars"]}
        self.assertIn("sub_00001000", labels)

    def test_meta_roundtrip(self):
        meta = query.metadata(self.index)
        self.assertEqual(int(meta["image_base"]), _pe.IMAGE_BASE)
        self.assertEqual(meta["pe"], str(Path(self.pe).resolve()))

    def test_graceful_without_pdata(self):
        pe = _pe.build(self.tmp / "no_pdata.exe", pdata=False)
        db = self.tmp / "no_pdata.remap.sqlite"
        summary = build_index(pe, db, log=lambda _message: None)
        self.assertEqual(summary["counts"]["funcs"], 2)
        with Index(db) as index:
            self.assertEqual(index.func_of(0x1040), 0x1000)
            self.assertEqual(index.func_of(0x1070), 0x1070)
            self.assertEqual(query.list_exports(index)["total"], 1)

    def test_pure_python_scan_fallback(self):
        import remap.index_pe as index_pe

        pe = _pe.build(self.tmp / "pure_python.exe", pdata=False)
        db = self.tmp / "pure_python.remap.sqlite"
        original = index_pe._np
        index_pe._np = None
        try:
            summary = build_index(pe, db, log=lambda _message: None)
        finally:
            index_pe._np = original
        self.assertEqual(summary["counts"]["funcs"], 2)
        self.assertGreaterEqual(summary["counts"]["xrefs"], 1)


if __name__ == "__main__":
    unittest.main()
