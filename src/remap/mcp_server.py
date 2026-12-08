"""``remap-mcp`` -- a stdio MCP server for re-map indexes.

Two transports are supported:

* the official ``mcp`` Python SDK (low-level ``Server`` + ``stdio_server``)
  when the ``mcp`` package is installed (``pip install 'remap-re[mcp]'``);
* a zero-dependency, newline-delimited JSON-RPC 2.0 implementation that
  implements the same tools and works on a bare Python install.

Both paths share :mod:`remap.query`, so CLI and agent results are identical.
Every tool accepts an optional ``db`` argument, defaulting to ``REMAP_DB`` or
the server's ``--db``; one server can therefore query several indexed images.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .db import Index, resolve_db
from .diff import diff_indexes
from .index_pe import build_index
from .query import (
    annotate,
    callgraph,
    callsites,
    disassemble,
    export_symbols,
    function_report,
    import_symbols,
    list_exports,
    list_imports,
    list_ptrs,
    list_strings,
    list_vcalls,
    list_xrefs,
    read_bytes,
    refs,
    scan,
    stats,
    trace,
    vtable_report,
)

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18"}
MAX_TEXT_CHARS = 18_000
MAX_TOOL_LIMIT = 500

_INDEX_CACHE: dict[tuple[str, str | None, str | None, str | None], Index] = {}


class ToolError(Exception):
    """Raised for invalid tool arguments (reported as an MCP tool error)."""


# ---------------------------------------------------------------------------
# config + index access
# ---------------------------------------------------------------------------


class Config:
    def __init__(
        self,
        db: str | None = None,
        slots: str | None = None,
        guids: str | None = None,
        profile: str | None = None,
    ):
        self.db = db
        self.slots = slots
        self.guids = guids
        self.profile = profile


def _db_for(arguments: dict[str, Any], config: Config) -> Path:
    chosen = arguments.get("db") or config.db
    try:
        return resolve_db(chosen)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


def _index(arguments: dict[str, Any], config: Config, *, require_pe: bool = False) -> Index:
    db = _db_for(arguments, config)
    key = (str(db.resolve()), config.slots, config.guids, config.profile)
    index = _INDEX_CACHE.get(key)
    if index is None or index.conn is None:
        try:
            index = Index(
                db,
                slots_path=config.slots,
                guids_path=config.guids,
                profile_path=config.profile,
            )
        except FileNotFoundError as exc:
            raise ToolError(str(exc)) from exc
        _INDEX_CACHE[key] = index
    if require_pe:
        try:
            index.require_pe()
        except FileNotFoundError as exc:
            raise ToolError(str(exc)) from exc
    return index


def _int(args: dict[str, Any], key: str, default: int | None = None) -> int | None:
    value = args.get(key, default)
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"{key} must be an integer") from exc


def _str(args: dict[str, Any], key: str, default: str = "") -> str:
    value = args.get(key, default)
    return str(value) if value is not None else default


def _bool(args: dict[str, Any], key: str, default: bool = False) -> bool:
    value = args.get(key, default)
    if isinstance(value, str):
        return value.lower() in {"1", "true", "yes", "on"}
    return bool(value)


# ---------------------------------------------------------------------------
# tool handlers
# ---------------------------------------------------------------------------


def tool_index(args: dict[str, Any], config: Config) -> dict[str, Any]:
    pe = _str(args, "pe")
    if not pe:
        raise ToolError("pe is required")
    out = args.get("out")
    target = Path(out).expanduser().resolve() if out else Path(pe).expanduser().with_name(
        Path(pe).stem + ".remap.sqlite"
    )
    # Close any cached read connection first: replacing an open SQLite file
    # fails on Windows.
    for key in list(_INDEX_CACHE):
        if Path(key[0]) == target:
            try:
                _INDEX_CACHE[key].close()
            finally:
                del _INDEX_CACHE[key]
    summary = build_index(pe, out, hash_file=_bool(args, "hash", True), log=lambda _m: None)
    indexed_path = Path(summary["db"]).resolve()
    for key in list(_INDEX_CACHE):
        if Path(key[0]) == indexed_path:
            try:
                _INDEX_CACHE[key].close()
            finally:
                del _INDEX_CACHE[key]
    return summary


def tool_stats(args: dict[str, Any], config: Config) -> dict[str, Any]:
    return stats(_index(args, config), top_vcalls=_int(args, "top", 12) or 12)


def tool_strings(args: dict[str, Any], config: Config) -> dict[str, Any]:
    pattern = _str(args, "pattern")
    if not pattern:
        raise ToolError("pattern is required")
    return list_strings(
        _index(args, config),
        pattern,
        limit=_int(args, "limit", 40) or 40,
        include_text=_bool(args, "include_text", False),
        section=args.get("section"),
        ignore_case=_bool(args, "ignore_case", False),
        by_refs=_bool(args, "by_refs", False),
    )


def tool_imports(args: dict[str, Any], config: Config) -> dict[str, Any]:
    return list_imports(
        _index(args, config),
        args.get("spec"),
        sites=_bool(args, "sites", False),
        limit=_int(args, "limit", 200) or 200,
    )


def tool_exports(args: dict[str, Any], config: Config) -> dict[str, Any]:
    return list_exports(
        _index(args, config), args.get("spec"), limit=_int(args, "limit", 200) or 200
    )


def tool_func(args: dict[str, Any], config: Config) -> dict[str, Any]:
    rva = _int(args, "rva")
    if rva is None:
        raise ToolError("rva is required")
    return function_report(_index(args, config), rva, limit=_int(args, "limit", 20) or 20)


def tool_disasm(args: dict[str, Any], config: Config) -> dict[str, Any]:
    rva = _int(args, "rva")
    if rva is None:
        raise ToolError("rva is required")
    return disassemble(
        _index(args, config),
        rva,
        end=_int(args, "end"),
        lines=_int(args, "lines", 40) or 40,
    )


def tool_callgraph(args: dict[str, Any], config: Config) -> dict[str, Any]:
    rva = _int(args, "rva")
    if rva is None:
        raise ToolError("rva is required")
    return callgraph(
        _index(args, config),
        rva,
        depth=_int(args, "depth", 2) or 2,
        direction=_str(args, "direction", "both"),
        max_nodes=_int(args, "max_nodes", 120) or 120,
    )


def tool_xrefs(args: dict[str, Any], config: Config) -> dict[str, Any]:
    rva = _int(args, "rva")
    if rva is None:
        raise ToolError("rva is required")
    return list_xrefs(_index(args, config), rva, limit=_int(args, "limit", 40) or 40)


def tool_refs(args: dict[str, Any], config: Config) -> dict[str, Any]:
    rva = _int(args, "rva")
    if rva is None:
        raise ToolError("rva is required")
    return refs(_index(args, config, require_pe=True), rva, limit=_int(args, "limit", 40) or 40)


def tool_vcalls(args: dict[str, Any], config: Config) -> dict[str, Any]:
    return list_vcalls(
        _index(args, config),
        offset=_int(args, "offset"),
        func=_int(args, "func"),
        top=_int(args, "top", 20) or 20,
        limit=_int(args, "limit", 40) or 40,
    )


def tool_vtable(args: dict[str, Any], config: Config) -> dict[str, Any]:
    rva = _int(args, "rva")
    if rva is None:
        raise ToolError("rva is required")
    return vtable_report(_index(args, config), rva, limit=_int(args, "limit", 64) or 64)


def tool_callsites(args: dict[str, Any], config: Config) -> dict[str, Any]:
    offset = _int(args, "offset")
    if offset is None:
        raise ToolError("offset is required")
    refs_globals = args.get("refs_globals") or args.get("refs_global") or []
    if isinstance(refs_globals, (int, str)):
        refs_globals = [refs_globals]
    return callsites(
        _index(args, config, require_pe=True),
        offset,
        window=_int(args, "window", 8) or 8,
        limit=_int(args, "limit", 10) or 10,
        func=_int(args, "func"),
        refs_globals=list(refs_globals),
        require_guid=_bool(args, "require_guid", False),
        summary=_bool(args, "summary", False),
    )


def tool_trace(args: dict[str, Any], config: Config) -> dict[str, Any]:
    rva = _int(args, "rva")
    if rva is None:
        raise ToolError("rva is required")
    return trace(
        _index(args, config, require_pe=True),
        rva,
        _str(args, "value", "rcx") or "rcx",
        max_depth=_int(args, "max_depth", 8) or 8,
        max_nodes=_int(args, "max_nodes", 120) or 120,
        max_callers=_int(args, "max_callers", 8) or 8,
        max_writers=_int(args, "max_writers", 8) or 8,
        max_alternatives=_int(args, "max_alternatives", 6) or 6,
        max_lines=_int(args, "max_lines", 80) or 80,
    )


def tool_ptrs(args: dict[str, Any], config: Config) -> dict[str, Any]:
    raw = args.get("rvas", args.get("rva"))
    if raw is None:
        raise ToolError("rvas is required")
    values = raw if isinstance(raw, list) else [raw]
    try:
        rvas = [int(value) for value in values]
    except (TypeError, ValueError) as exc:
        raise ToolError("rvas must be a list of integers") from exc
    return list_ptrs(_index(args, config), rvas, limit=_int(args, "limit", 20) or 20)


def tool_read(args: dict[str, Any], config: Config) -> dict[str, Any]:
    rva = _int(args, "rva")
    if rva is None:
        raise ToolError("rva is required")
    return read_bytes(_index(args, config, require_pe=True), rva, _int(args, "length", 128) or 128)


def tool_scan(args: dict[str, Any], config: Config) -> dict[str, Any]:
    pattern = _str(args, "pattern")
    if not pattern:
        raise ToolError("pattern is required")
    return scan(
        _index(args, config, require_pe=True),
        pattern,
        section=args.get("section"),
        limit=_int(args, "limit", 25) or 25,
        window=_bool(args, "window", True),
    )


def tool_annotate(args: dict[str, Any], config: Config) -> dict[str, Any]:
    rva = _int(args, "rva")
    name = _str(args, "name")
    if rva is None or not name:
        raise ToolError("rva and name are required")
    return annotate(
        _index(args, config),
        rva,
        name,
        kind=args.get("kind"),
        note=_str(args, "note"),
    )


def tool_symbols(args: dict[str, Any], config: Config) -> dict[str, Any]:
    action = _str(args, "action", "export").lower()
    index = _index(args, config)
    if action == "export":
        return export_symbols(index)
    if action == "import":
        payload = args.get("data")
        if payload is None and args.get("path"):
            try:
                payload = json.loads(Path(str(args["path"])).read_text(encoding="utf-8"))
            except OSError as exc:
                raise ToolError(f"cannot read symbols file: {exc}") from exc
            except json.JSONDecodeError as exc:
                raise ToolError(f"invalid symbols JSON: {exc}") from exc
        if payload is None:
            raise ToolError("data or path is required for import")
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError as exc:
                raise ToolError(f"invalid symbols JSON: {exc}") from exc
        return import_symbols(index, payload, replace=_bool(args, "replace", False))
    raise ToolError("action must be export or import")


def tool_diff(args: dict[str, Any], config: Config) -> dict[str, Any]:
    first, second = args.get("db_a"), args.get("db_b")
    if not first or not second:
        raise ToolError("db_a and db_b are required")
    return diff_indexes(
        first, second, limit=_int(args, "limit", 30) or 30, slots_path=config.slots
    )


# ---------------------------------------------------------------------------
# tool registry
# ---------------------------------------------------------------------------

_DB_PROP = {"type": "string", "description": "Index path; defaults to REMAP_DB or --db"}
_RVA_PROP = {"type": "integer", "description": "Image-relative virtual address"}


def _object(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required or [],
        "additionalProperties": True,
    }


def _tool(
    name: str,
    description: str,
    handler: Callable[[dict[str, Any], Config], Any],
    properties: dict[str, Any],
    required: list[str] | None = None,
) -> dict[str, Any]:
    props = dict(properties)
    props.setdefault("db", _DB_PROP)
    return {
        "name": name,
        "description": description,
        "inputSchema": _object(props, required),
        "handler": handler,
    }


def tool_specs() -> list[dict[str, Any]]:
    return [
        _tool(
            "remap_index",
            "Index an x64 PE image into a SQLite database (functions, imports, exports, "
            "strings, xrefs, calls, dispatch sites, tables, RTTI). Returns counts and timings.",
            tool_index,
            {
                "pe": {"type": "string", "description": "Path to the PE image"},
                "out": {"type": "string", "description": "Output .sqlite path"},
                "hash": {"type": "boolean", "description": "Compute SHA-256 (default true)"},
            },
            ["pe"],
        ),
        _tool(
            "remap_stats",
            "Index overview: metadata, section table, table counts and top indirect-dispatch offsets.",
            tool_stats,
            {"top": {"type": "integer", "description": "Dispatch offsets to list (default 12)"}},
        ),
        _tool(
            "remap_strings",
            "Regex search over indexed strings with referencing functions and xref sites.",
            tool_strings,
            {
                "pattern": {"type": "string", "description": "Regular expression"},
                "limit": {"type": "integer", "description": "Max results (default 40)"},
                "include_text": {"type": "boolean", "description": "Include code-section noise"},
                "section": {"type": "string"},
                "ignore_case": {"type": "boolean"},
                "by_refs": {"type": "boolean", "description": "Sort by referencing functions"},
            },
            ["pattern"],
        ),
        _tool(
            "remap_imports",
            "Imports with IAT slots, direct call sites, thunk sites and caller functions.",
            tool_imports,
            {
                "spec": {"type": "string", "description": "dll or dll/function substring"},
                "sites": {"type": "boolean", "description": "Include exact sites"},
                "limit": {"type": "integer"},
            },
        ),
        _tool(
            "remap_exports",
            "Export table with labels and annotations.",
            tool_exports,
            {"spec": {"type": "string"}, "limit": {"type": "integer"}},
        ),
        _tool(
            "remap_func",
            "Function report: range, callers, callees, referenced strings/imports, dispatch slots.",
            tool_func,
            {"rva": _RVA_PROP, "limit": {"type": "integer"}},
            ["rva"],
        ),
        _tool(
            "remap_disasm",
            "Annotated capstone disassembly with string/import/table labels and dispatch slots.",
            tool_disasm,
            {
                "rva": _RVA_PROP,
                "end": {"type": "integer", "description": "Exclusive end RVA"},
                "lines": {"type": "integer", "description": "Max instructions (default 40)"},
            },
            ["rva"],
        ),
        _tool(
            "remap_callgraph",
            "Bounded callers/callees tree derived from direct call edges.",
            tool_callgraph,
            {
                "rva": _RVA_PROP,
                "depth": {"type": "integer"},
                "direction": {"type": "string", "enum": ["callers", "callees", "both"]},
                "max_nodes": {"type": "integer"},
            },
            ["rva"],
        ),
        _tool(
            "remap_xrefs",
            "Indexed cross-references to an RVA.",
            tool_xrefs,
            {"rva": _RVA_PROP, "limit": {"type": "integer"}},
            ["rva"],
        ),
        _tool(
            "remap_refs",
            "All RIP-relative references to an arbitrary RVA, including unindexed globals.",
            tool_refs,
            {"rva": _RVA_PROP, "limit": {"type": "integer"}},
            ["rva"],
        ),
        _tool(
            "remap_vcalls",
            "Indirect dispatch sites: histogram, one byte offset, or one function.",
            tool_vcalls,
            {
                "offset": {"type": "integer", "description": "Byte offset into the dispatch table"},
                "func": _RVA_PROP,
                "top": {"type": "integer"},
                "limit": {"type": "integer"},
            },
        ),
        _tool(
            "remap_vtable",
            "Code-pointer table at or containing an RVA, with entries and labels.",
            tool_vtable,
            {"rva": _RVA_PROP, "limit": {"type": "integer"}},
            ["rva"],
        ),
        _tool(
            "remap_callsites",
            "Windows around dispatch sites with referenced globals, immediates and GUID hints.",
            tool_callsites,
            {
                "offset": {"type": "integer"},
                "window": {"type": "integer"},
                "limit": {"type": "integer"},
                "func": _RVA_PROP,
                "refs_globals": {
                    "type": "array",
                    "items": {"type": ["integer", "string"]},
                    "description": "RVA or named global from --profile",
                },
                "require_guid": {"type": "boolean"},
                "summary": {"type": "boolean"},
            },
            ["offset"],
        ),
        _tool(
            "remap_trace",
            "Backward value provenance with PROVEN/INFERRED/UNRESOLVED verdicts.",
            tool_trace,
            {
                "rva": _RVA_PROP,
                "value": {"type": "string", "description": "rcx, [rsp+0x20], stack5, mem:0xRVA"},
                "max_depth": {"type": "integer"},
                "max_nodes": {"type": "integer"},
                "max_callers": {"type": "integer"},
                "max_writers": {"type": "integer"},
                "max_alternatives": {"type": "integer"},
                "max_lines": {"type": "integer"},
            },
            ["rva"],
        ),
        _tool(
            "remap_ptrs",
            "Absolute qword pointers to one or more RVAs in non-code sections.",
            tool_ptrs,
            {
                "rvas": {"type": "array", "items": {"type": "integer"}},
                "rva": {"type": "integer"},
                "limit": {"type": "integer"},
            },
        ),
        _tool(
            "remap_read",
            "Hexdump an RVA range.",
            tool_read,
            {"rva": _RVA_PROP, "length": {"type": "integer"}},
            ["rva"],
        ),
        _tool(
            "remap_scan",
            "Masked AOB byte-pattern scan (48 8B 05 ?? ?? ?? ??) mapped to functions.",
            tool_scan,
            {
                "pattern": {"type": "string"},
                "section": {"type": "string"},
                "limit": {"type": "integer"},
                "window": {"type": "boolean", "description": "Include an instruction window"},
            },
            ["pattern"],
        ),
        _tool(
            "remap_annotate",
            "Persist a function/global/table annotation; labels appear everywhere afterwards.",
            tool_annotate,
            {
                "rva": _RVA_PROP,
                "name": {"type": "string"},
                "kind": {
                    "type": "string",
                    "enum": ["func", "global", "vtable", "import", "string", "other"],
                },
                "note": {"type": "string"},
            },
            ["rva", "name"],
        ),
        _tool(
            "remap_symbols",
            "Export or import annotations as JSON (progressive RE labels).",
            tool_symbols,
            {
                "action": {"type": "string", "enum": ["export", "import"]},
                "data": {"type": "object", "description": "Symbols payload for import"},
                "path": {"type": "string", "description": "Symbols file for import"},
                "replace": {"type": "boolean"},
            },
            ["action"],
        ),
        _tool(
            "remap_diff",
            "Compare two indexed builds: imports, exports, strings, function counts, anchors.",
            tool_diff,
            {
                "db_a": {"type": "string"},
                "db_b": {"type": "string"},
                "limit": {"type": "integer"},
            },
            ["db_a", "db_b"],
        ),
    ]


def list_tools() -> list[dict[str, Any]]:
    return [
        {
            "name": spec["name"],
            "description": spec["description"],
            "inputSchema": spec["inputSchema"],
        }
        for spec in tool_specs()
    ]


# ---------------------------------------------------------------------------
# dispatch + truncation
# ---------------------------------------------------------------------------


def truncate_text(text: str, limit: int = MAX_TEXT_CHARS) -> str:
    if len(text) <= limit:
        return text
    marker = f"\n... output truncated ({len(text)} characters) ...\n"
    keep = max(0, limit - len(marker))
    head = keep * 2 // 3
    tail = keep - head
    return text[:head] + marker + text[-tail:]


def call_tool(name: str, arguments: dict[str, Any] | None, config: Config | None = None) -> dict[str, Any]:
    """Execute one tool and return an MCP ``tools/call`` result dict."""
    config = config or Config()
    arguments = arguments or {}
    if not isinstance(arguments, dict):
        return {
            "content": [{"type": "text", "text": "error: arguments must be an object"}],
            "isError": True,
        }
    spec = next((item for item in tool_specs() if item["name"] == name), None)
    if spec is None:
        return {
            "content": [{"type": "text", "text": f"error: unknown tool {name!r}"}],
            "isError": True,
        }
    try:
        payload = spec["handler"](arguments, config)
        text = payload if isinstance(payload, str) else json.dumps(
            payload, indent=1, ensure_ascii=False
        )
        result: dict[str, Any] = {
            "content": [{"type": "text", "text": truncate_text(text)}],
            "isError": False,
        }
        if isinstance(payload, dict):
            result["structuredContent"] = payload
        return result
    except (ToolError, FileNotFoundError, ValueError, OSError) as exc:
        return {
            "content": [{"type": "text", "text": f"error: {exc}"}],
            "isError": True,
        }
    except Exception as exc:  # pragma: no cover - defensive boundary
        return {
            "content": [{"type": "text", "text": f"error: {type(exc).__name__}: {exc}"}],
            "isError": True,
        }


# ---------------------------------------------------------------------------
# zero-dependency JSON-RPC 2.0 MCP server
# ---------------------------------------------------------------------------


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def handle_message(message: Any, config: Config | None = None) -> Any:
    """Handle one JSON-RPC message.  Returns a response or ``None``."""
    config = config or Config()
    if isinstance(message, list):
        responses = [handle_message(item, config) for item in message]
        return [item for item in responses if item is not None]
    if not isinstance(message, dict):
        return _error(None, -32600, "invalid request")
    if "method" not in message:
        # A response to a server-initiated request; nothing to do.
        return None
    request_id = message.get("id")
    is_notification = "id" not in message
    method = message.get("method")
    params = message.get("params") or {}
    if not isinstance(params, dict):
        params = {}

    try:
        if method == "initialize":
            requested = str(params.get("protocolVersion") or PROTOCOL_VERSION)
            version = requested if requested in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
            result: Any = {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "remap", "version": __version__},
                "instructions": (
                    "re-map exposes a read-only static index of an x64 PE image plus "
                    "persistent annotations. Addresses are RVAs. Pass db per call to "
                    "query multiple indexed images."
                ),
            }
        elif method in ("notifications/initialized", "notifications/cancelled"):
            return None
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": list_tools()}
        elif method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str):
                return _error(request_id, -32602, "tool name is required")
            result = call_tool(name, params.get("arguments") or {}, config)
        elif method == "resources/list":
            result = {"resources": []}
        elif method == "resources/templates/list":
            result = {"resourceTemplates": []}
        elif method == "prompts/list":
            result = {"prompts": []}
        elif method == "logging/setLevel":
            result = {}
        else:
            return _error(request_id, -32601, f"method not found: {method}")
    except Exception as exc:  # pragma: no cover - defensive boundary
        return _error(request_id, -32603, f"internal error: {exc}")

    if is_notification:
        return None
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def serve_stdio(
    config: Config | None = None,
    instream=None,
    outstream=None,
) -> int:
    """Newline-delimited JSON-RPC loop (MCP stdio transport)."""
    config = config or Config()
    instream = instream or sys.stdin
    outstream = outstream or sys.stdout
    for line in instream:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            response: Any = _error(None, -32700, f"parse error: {exc}")
        else:
            response = handle_message(message, config)
        if response is None:
            continue
        if isinstance(response, list) and not response:
            continue
        try:
            outstream.write(json.dumps(response, ensure_ascii=False) + "\n")
            outstream.flush()
        except BrokenPipeError:
            return 0
    return 0


# ---------------------------------------------------------------------------
# optional official SDK path
# ---------------------------------------------------------------------------


def _run_sdk(config: Config) -> int:
    import asyncio

    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    import mcp.types as types

    server = Server("remap")

    @server.list_tools()
    async def _list_tools() -> list[Any]:
        return [
            types.Tool(
                name=spec["name"],
                description=spec["description"],
                inputSchema=spec["inputSchema"],
            )
            for spec in tool_specs()
        ]

    @server.call_tool()
    async def _call_tool(name: str, arguments: dict[str, Any]) -> list[Any]:
        result = call_tool(name, arguments, config)
        return [
            types.TextContent(type="text", text=item["text"])
            for item in result["content"]
        ]

    async def _serve() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream, write_stream, server.create_initialization_options()
            )

    asyncio.run(_serve())
    return 0


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="remap-mcp",
        description="Stdio MCP server for re-map PE indexes.",
    )
    parser.add_argument("--db", help="default index path (REMAP_DB also works)")
    parser.add_argument("--slots", help="slot profile JSON")
    parser.add_argument("--guids", help="GUID profile JSON")
    parser.add_argument("--profile", help="named-globals profile JSON")
    parser.add_argument(
        "--jsonrpc",
        action="store_true",
        help="force the built-in zero-dependency JSON-RPC transport",
    )
    parser.add_argument(
        "--sdk",
        action="store_true",
        help="force the official mcp SDK transport (falls back if unavailable)",
    )
    parser.add_argument("--list-tools", action="store_true", help="print the tool catalog as JSON")
    parser.add_argument("--version", action="version", version=f"remap-mcp {__version__}")
    args = parser.parse_args(argv)
    config = Config(db=args.db, slots=args.slots, guids=args.guids, profile=args.profile)
    if args.list_tools:
        print(json.dumps(list_tools(), indent=1))
        return 0
    if not args.jsonrpc:
        try:
            import mcp  # noqa: F401
        except ImportError:
            pass
        else:
            try:
                return _run_sdk(config)
            except Exception as exc:  # pragma: no cover - SDK environment dependent
                print(
                    f"remap-mcp: SDK transport unavailable ({exc}); using JSON-RPC fallback",
                    file=sys.stderr,
                )
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    return serve_stdio(config)


if __name__ == "__main__":
    sys.exit(main())
