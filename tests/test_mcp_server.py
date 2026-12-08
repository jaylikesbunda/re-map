"""Tests for the zero-dependency MCP server and tool ergonomics."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for _candidate in (ROOT / "src", HERE):
    if str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

import _pe  # noqa: E402
from remap import mcp_server  # noqa: E402
from remap.index_pe import build_index  # noqa: E402

EXPECTED_TOOLS = {
    "remap_index",
    "remap_stats",
    "remap_strings",
    "remap_imports",
    "remap_exports",
    "remap_func",
    "remap_disasm",
    "remap_callgraph",
    "remap_xrefs",
    "remap_refs",
    "remap_vcalls",
    "remap_vtable",
    "remap_callsites",
    "remap_trace",
    "remap_ptrs",
    "remap_read",
    "remap_scan",
    "remap_annotate",
    "remap_symbols",
    "remap_diff",
}


class McpServerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="remap-mcp-")
        cls.tmp = Path(cls._tmp.name)
        cls.pe_v1 = _pe.build(cls.tmp / "v1.exe", version=1)
        cls.pe_v2 = _pe.build(cls.tmp / "v2.exe", version=2)
        cls.db_v1 = cls.tmp / "v1.remap.sqlite"
        cls.db_v2 = cls.tmp / "v2.remap.sqlite"
        build_index(cls.pe_v1, cls.db_v1, log=lambda _message: None)
        build_index(cls.pe_v2, cls.db_v2, log=lambda _message: None)
        cls.config = mcp_server.Config(db=str(cls.db_v1))

    @classmethod
    def tearDownClass(cls):
        for index in mcp_server._INDEX_CACHE.values():
            try:
                index.close()
            except Exception:
                pass
        mcp_server._INDEX_CACHE.clear()
        cls._tmp.cleanup()

    def rpc(self, method: str, params: dict | None = None, request_id: int = 1, config=None):
        message = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        return mcp_server.handle_message(message, config or self.config)

    def tool(self, name: str, arguments: dict | None = None, config=None):
        response = self.rpc(
            "tools/call", {"name": name, "arguments": arguments or {}}, config=config
        )
        return response["result"]

    def test_initialize(self):
        response = self.rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        )
        result = response["result"]
        self.assertEqual(result["protocolVersion"], "2024-11-05")
        self.assertIn("tools", result["capabilities"])
        self.assertEqual(result["serverInfo"]["name"], "remap")
        self.assertTrue(result["instructions"])

        newer = self.rpc("initialize", {"protocolVersion": "2025-06-18"})
        self.assertEqual(newer["result"]["protocolVersion"], "2025-06-18")

        unknown = self.rpc("initialize", {"protocolVersion": "1999-01-01"})
        self.assertEqual(unknown["result"]["protocolVersion"], mcp_server.PROTOCOL_VERSION)

    def test_tools_list(self):
        response = self.rpc("tools/list")
        tools = response["result"]["tools"]
        self.assertEqual(len(tools), 20)
        self.assertEqual({tool["name"] for tool in tools}, EXPECTED_TOOLS)
        for tool in tools:
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertIn("db", tool["inputSchema"]["properties"])
            self.assertTrue(tool["description"])

    def test_tool_stats_strings_disasm(self):
        stats = self.tool("remap_stats")
        self.assertFalse(stats["isError"])
        self.assertEqual(stats["structuredContent"]["counts"]["funcs"], 4)

        strings = self.tool("remap_strings", {"pattern": "hello_from_fixture"})
        self.assertEqual(strings["structuredContent"]["total"], 1)

        disasm = self.tool("remap_disasm", {"rva": 0x1000, "lines": 2})
        instructions = disasm["structuredContent"]["instructions"]
        self.assertEqual(instructions[0]["rva"], 0x1000)
        self.assertEqual(instructions[0]["mnemonic"], "lea")
        self.assertEqual(len(instructions), 2)

    def test_tool_scan_and_annotate(self):
        scan = self.tool("remap_scan", {"pattern": "48 8D 0D ?? ?? ?? ??"})
        self.assertFalse(scan["isError"])
        self.assertEqual(scan["structuredContent"]["matches"][0]["rva"], 0x1000)

        annotated = self.tool(
            "remap_annotate",
            {"rva": 0x1040, "name": "mcp_helper", "kind": "func", "note": "from MCP"},
        )
        self.assertFalse(annotated["isError"])
        self.assertEqual(annotated["structuredContent"]["label"], "mcp_helper")
        report = self.tool("remap_func", {"rva": 0x1000})
        self.assertTrue(
            any(call["label"] == "mcp_helper" for call in report["structuredContent"]["callees"])
        )

    def test_tool_db_override_and_diff(self):
        v2 = self.tool(
            "remap_strings",
            {"db": str(self.db_v2), "pattern": "new_version_marker"},
        )
        self.assertEqual(v2["structuredContent"]["total"], 1)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("REMAP_DB", None)
            diff = self.tool(
                "remap_diff", {"db_a": str(self.db_v1), "db_b": str(self.db_v2)}
            )
        self.assertFalse(diff["isError"])
        self.assertGreaterEqual(diff["structuredContent"]["anchors"]["matched"], 2)

    def test_tool_symbols_and_index(self):
        exported = self.tool("remap_symbols", {"action": "export"})
        self.assertFalse(exported["isError"])
        self.assertIn("annotations", exported["structuredContent"])

        new_db = self.tmp / "mcp_index.remap.sqlite"
        indexed = self.tool(
            "remap_index", {"pe": str(self.pe_v1), "out": str(new_db), "hash": False}
        )
        self.assertFalse(indexed["isError"])
        self.assertEqual(indexed["structuredContent"]["counts"]["funcs"], 4)
        imported = self.tool(
            "remap_symbols",
            {
                "action": "import",
                "db": str(new_db),
                "data": {"symbols": {"mcp_indexed": 0x1000}},
            },
        )
        self.assertEqual(imported["structuredContent"]["imported"], 1)

    def test_tool_ptrs_read_refs(self):
        ptrs = self.tool("remap_ptrs", {"rvas": [0x1070]})
        locations = {hit["rva"] for hit in ptrs["structuredContent"]["targets"][0]["hits"]}
        self.assertIn(0x3000, locations)

        read = self.tool("remap_read", {"rva": 0x1000, "length": 16})
        self.assertTrue(read["structuredContent"]["hex"].startswith("488d0d"))

        refs = self.tool("remap_refs", {"rva": 0x2000})
        self.assertGreaterEqual(refs["structuredContent"]["total"], 1)

    def test_reindex_while_cached(self):
        db = self.tmp / "cache_reindex.remap.sqlite"
        first = self.tool(
            "remap_index", {"pe": str(self.pe_v1), "out": str(db), "hash": False}
        )
        self.assertFalse(first["isError"])
        stats_before = self.tool("remap_stats", {"db": str(db)})
        self.assertEqual(stats_before["structuredContent"]["counts"]["funcs"], 4)
        annotated = self.tool(
            "remap_annotate", {"db": str(db), "rva": 0x1000, "name": "cached_label"}
        )
        self.assertFalse(annotated["isError"])
        second = self.tool(
            "remap_index", {"pe": str(self.pe_v1), "out": str(db), "hash": False}
        )
        self.assertFalse(second["isError"])
        stats_after = self.tool("remap_stats", {"db": str(db)})
        self.assertEqual(stats_after["structuredContent"]["counts"]["annotations"], 1)
        func = self.tool("remap_func", {"db": str(db), "rva": 0x1000})
        self.assertEqual(func["structuredContent"]["label"], "cached_label")

    def test_tool_callsites_with_named_global(self):
        profile = self.tmp / "mcp_profile.json"
        profile.write_text(json.dumps({"globals": {"greeting": 0x2000}}), encoding="utf-8")
        config = mcp_server.Config(db=str(self.db_v1), profile=str(profile))
        result = self.tool(
            "remap_callsites",
            {"offset": 0x20, "window": 8, "refs_globals": ["greeting"]},
            config=config,
        )
        self.assertFalse(result["isError"])
        self.assertEqual(result["structuredContent"]["total_sites"], 1)

    def test_unknown_tool_and_bad_arguments(self):
        unknown = self.tool("remap_does_not_exist")
        self.assertTrue(unknown["isError"])
        self.assertIn("unknown tool", unknown["content"][0]["text"])

        bad = self.tool("remap_disasm", {"rva": "not-an-int"})
        self.assertTrue(bad["isError"])
        self.assertIn("integer", bad["content"][0]["text"])

        missing = self.tool("remap_stats", {}, config=mcp_server.Config())
        self.assertTrue(missing["isError"])
        self.assertIn("no index selected", missing["content"][0]["text"])

    def test_unknown_method_and_notifications(self):
        response = self.rpc("does/not/exist")
        self.assertEqual(response["error"]["code"], -32601)
        notification = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        self.assertIsNone(mcp_server.handle_message(notification, self.config))

    def test_truncate_text(self):
        text = mcp_server.truncate_text("x" * 50_000)
        self.assertLessEqual(len(text), mcp_server.MAX_TEXT_CHARS)
        self.assertIn("output truncated", text)
        self.assertEqual(mcp_server.truncate_text("short"), "short")

    def test_serve_stdio_parse_error_and_calls(self):
        payload = (
            "this is not json\n"
            + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            + "\n"
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "remap_stats", "arguments": {}},
                }
            )
            + "\n"
        )
        output = io.StringIO()
        mcp_server.serve_stdio(self.config, instream=io.StringIO(payload), outstream=output)
        lines = [json.loads(line) for line in output.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["id"], 1)
        self.assertEqual(lines[2]["id"], 2)
        self.assertFalse(lines[2]["result"]["isError"])

    def test_stdio_subprocess_handshake(self):
        source = str(ROOT / "src")
        bootstrap = (
            "import sys; "
            f"sys.path.insert(0, {source!r}); "
            "from remap.mcp_server import main; "
            "raise SystemExit(main())"
        )
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "remap_stats", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "remap_strings",
                    "arguments": {"pattern": "hello_from_fixture"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "remap_disasm",
                    "arguments": {"rva": 0x1000, "lines": 2},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "remap_annotate",
                    "arguments": {"rva": 0x1040, "name": "stdio_helper", "kind": "func"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "remap_scan",
                    "arguments": {"pattern": "48 8D 0D ?? ?? ?? ??"},
                },
            },
        ]
        payload = "\n".join(json.dumps(request) for request in requests) + "\n"
        completed = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                bootstrap,
                "--jsonrpc",
                "--db",
                str(self.db_v2),
            ],
            input=payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        lines = [
            json.loads(line)
            for line in completed.stdout.splitlines()
            if line.strip().startswith("{")
        ]
        self.assertEqual(len(lines), 7, completed.stdout + completed.stderr)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "remap")
        self.assertEqual(len(lines[1]["result"]["tools"]), 20)
        self.assertEqual(lines[2]["result"]["structuredContent"]["counts"]["funcs"], 4)
        self.assertEqual(
            lines[3]["result"]["structuredContent"]["strings"][0]["rva"], 0x2000
        )
        self.assertEqual(
            lines[4]["result"]["structuredContent"]["instructions"][0]["mnemonic"], "lea"
        )
        self.assertEqual(
            lines[5]["result"]["structuredContent"]["label"], "stdio_helper"
        )
        self.assertEqual(
            lines[6]["result"]["structuredContent"]["matches"][0]["rva"], 0x1000
        )


if __name__ == "__main__":
    unittest.main()
