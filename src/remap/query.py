"""Structured query library shared by the CLI and the MCP server.

Every public function returns JSON-serialisable dictionaries or lists, never
formatted text.  The CLI is a thin renderer on top of this module; the MCP
server exposes the same functions as tools.
"""

from __future__ import annotations

import re
import struct
from collections import Counter
from typing import Any, Iterable

from . import __version__
from .db import (
    ANNOTATION_KINDS,
    Index,
    ensure_schema,
    read_annotations,
    table_names,
    write_annotations,
)
from .index_pe import _rel32_candidates
from .scan import instruction_window, scan
from .value_trace import render_trace, trace_value


def _clamp(value: int | None, default: int, maximum: int) -> int:
    try:
        number = int(value) if value is not None else default
    except (TypeError, ValueError):
        number = default
    return max(1, min(number, maximum))


def _func_name(ix: Index, rva: int) -> str:
    return ix.func_label(rva) if rva else "-"


def resolve_global_refs(ix: Index, values: Iterable[int | str]) -> list[int]:
    """Resolve ``--refs-global`` values: RVAs or names from ``--profile``."""
    resolved: list[int] = []
    for value in values:
        if isinstance(value, bool):
            raise ValueError("global reference must be an RVA or a profile name")
        if isinstance(value, int):
            resolved.append(value)
            continue
        text = str(value).strip()
        try:
            resolved.append(int(text, 0))
            continue
        except ValueError:
            pass
        if text in ix.globals:
            resolved.append(ix.globals[text])
            continue
        raise ValueError(
            f"unknown global reference {text!r}; pass an RVA or add it to --profile"
        )
    return resolved


# ---------------------------------------------------------------------------
# overview
# ---------------------------------------------------------------------------


def stats(ix: Index, top_vcalls: int = 12) -> dict[str, Any]:
    names = table_names(ix.conn)
    counts = {
        table: ix.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        for table in (
            "funcs",
            "imports",
            "exports",
            "strings",
            "xrefs",
            "calls",
            "vcalls",
            "vtables",
            "vtable_entries",
            "rtti",
            "annotations",
        )
        if table in names
    }
    top = []
    for row in ix.conn.execute(
        "SELECT off, COUNT(*) n, COUNT(DISTINCT func) f FROM vcalls "
        "GROUP BY off ORDER BY n DESC LIMIT ?",
        (int(top_vcalls),),
    ):
        top.append(
            {
                "offset": int(row["off"]),
                "sites": int(row["n"]),
                "functions": int(row["f"]),
                "candidates": ix.slots.get(int(row["off"]), []),
            }
        )
    return {
        "tool": "remap",
        "tool_version": __version__,
        "db": str(ix.db_path),
        "pe": str(ix.pe_path) if ix.pe_path else None,
        "sha256": ix.meta.get("sha256", ""),
        "image_base": ix.image_base,
        "entry_rva": ix.entry_rva,
        "pdb": ix.meta.get("pdb", ""),
        "indexed_utc": ix.meta.get("indexed_utc", ""),
        "counts": counts,
        "sections": ix.sections,
        "top_vcall_offsets": top,
    }


def section_table(ix: Index) -> list[dict[str, Any]]:
    return list(ix.sections)


def metadata(ix: Index) -> dict[str, Any]:
    return dict(ix.meta)


# ---------------------------------------------------------------------------
# strings / imports / exports
# ---------------------------------------------------------------------------


def _code_section_names(ix: Index) -> list[str]:
    names = [
        s["name"]
        for s in ix.sections
        if s.get("code") or s["name"].lower() in (".text", ".code", "text", "code")
    ]
    return names or [".text"]


def _string_rows(ix: Index, include_text: bool, section: str | None):
    if section:
        return ix.conn.execute(
            "SELECT rva,end,section,enc,term,text FROM strings WHERE section=? ORDER BY rva",
            (section,),
        ).fetchall()
    if include_text:
        return ix.conn.execute(
            "SELECT rva,end,section,enc,term,text FROM strings ORDER BY rva"
        ).fetchall()
    code_names = _code_section_names(ix)
    marks = ",".join("?" * len(code_names))
    return ix.conn.execute(
        f"SELECT rva,end,section,enc,term,text FROM strings "
        f"WHERE section NOT IN ({marks}) ORDER BY rva",
        code_names,
    ).fetchall()


def list_strings(
    ix: Index,
    pattern: str,
    *,
    limit: int = 60,
    include_text: bool = False,
    section: str | None = None,
    ignore_case: bool = False,
    by_refs: bool = False,
) -> dict[str, Any]:
    limit = _clamp(limit, 60, 5000)
    try:
        regex = re.compile(pattern, re.I if ignore_case else 0)
    except re.error as exc:
        raise ValueError(f"bad regex: {exc}") from exc

    rows = [row for row in _string_rows(ix, include_text, section) if regex.search(row["text"])]
    total = len(rows)
    if by_refs:
        def refcount(row):
            return ix.conn.execute(
                "SELECT COUNT(DISTINCT func) FROM xrefs WHERE target=?", (row["rva"],)
            ).fetchone()[0]

        rows.sort(key=lambda row: (-refcount(row), row["rva"]))
    else:
        rows.sort(key=lambda row: int(row["rva"]))
    rows = rows[:limit]

    out = []
    for row in rows:
        xrefs = ix.xrefs_to(int(row["rva"]))
        functions = sorted({int(x["func"]) for x in xrefs if x["func"]})
        out.append(
            {
                "rva": int(row["rva"]),
                "section": row["section"],
                "encoding": row["enc"],
                "terminated": bool(row["term"]),
                "text": row["text"],
                "xrefs": [
                    {
                        "rva": int(x["frm"]),
                        "function": int(x["func"]) or None,
                        "function_label": _func_name(ix, int(x["func"])),
                        "kind": x["kind"],
                        "instruction": x["insn"],
                    }
                    for x in xrefs
                ],
                "functions": [
                    {"rva": f, "label": _func_name(ix, f)} for f in functions
                ],
            }
        )
    return {
        "pattern": pattern,
        "total": total,
        "returned": len(out),
        "truncated": total > len(out),
        "strings": out,
    }


def _match_import(imp: dict[str, Any], spec: str) -> bool:
    if not spec:
        return True
    spec = spec.lower()
    name = (imp["name"] or f"ord#{imp['ordinal']}").lower()
    dll = imp["dll"].lower()
    if "/" in spec:
        dll_part, name_part = spec.split("/", 1)
        return dll_part in dll and name_part in name
    return spec in dll or spec in name


def list_imports(
    ix: Index,
    spec: str | None = None,
    *,
    sites: bool = False,
    limit: int = 500,
) -> dict[str, Any]:
    limit = _clamp(limit, 500, 20000)
    matched = [imp for imp in ix.imports if _match_import(imp, spec or "")]
    total = len(matched)
    matched = matched[:limit]
    out = []
    for imp in matched:
        direct, via, thunks = ix.import_callers(int(imp["iat_rva"]))
        callers = sorted(
            {int(r["func"]) for r in direct if r["func"]}
            | {int(r["func"]) for r in via if r["func"]}
        )
        entry: dict[str, Any] = {
            "dll": imp["dll"],
            "name": imp["name"] or f"ord#{imp['ordinal']}",
            "ordinal": imp["ordinal"],
            "iat_rva": int(imp["iat_rva"]),
            "direct_sites": len(direct),
            "thunk_sites": len(via),
            "thunks": [int(t) for t in thunks],
            "callers": [
                {"rva": f, "label": _func_name(ix, f)} for f in callers
            ],
        }
        if sites:
            rows = [
                {
                    "rva": int(r["frm"]),
                    "function": int(r["func"]) or None,
                    "function_label": ix.func_label(int(r["func"])) if r["func"] else None,
                    "instruction": "call",
                    "target": int(imp["iat_rva"]),
                    "target_kind": "iat",
                }
                for r in direct
            ]
            rows.extend(
                {
                    "rva": int(r["frm"]),
                    "function": int(r["func"]) or None,
                    "function_label": ix.func_label(int(r["func"])) if r["func"] else None,
                    "instruction": r["kind"],
                    "target": int(r["to_"]),
                    "target_kind": "thunk",
                }
                for r in via
            )
            rows.extend(
                {
                    "rva": int(rva),
                    "function": ix.func_of(int(rva)) or None,
                    "function_label": _func_name(ix, ix.func_of(int(rva))),
                    "instruction": "jmp",
                    "target": int(imp["iat_rva"]),
                    "target_kind": "iat",
                }
                for rva in thunks
            )
            entry["sites"] = sorted(rows, key=lambda row: (row["rva"], row["target"]))
        out.append(entry)
    return {
        "spec": spec,
        "total": total,
        "returned": len(out),
        "truncated": total > len(out),
        "imports": out,
    }


def list_exports(ix: Index, spec: str | None = None, *, limit: int = 500) -> dict[str, Any]:
    limit = _clamp(limit, 500, 20000)
    rows = [
        dict(row)
        for row in ix.conn.execute("SELECT name,rva,ordinal FROM exports ORDER BY rva")
    ]
    if spec:
        needle = spec.lower()
        rows = [
            row
            for row in rows
            if needle in (row["name"] or "").lower() or needle == str(row["rva"])
        ]
    total = len(rows)
    rows = rows[:limit]
    for row in rows:
        row["label"] = ix.func_label(int(row["rva"]))
        annotation = ix.annotations.get(int(row["rva"]))
        row["annotation"] = annotation
    return {
        "spec": spec,
        "total": total,
        "returned": len(rows),
        "truncated": total > len(rows),
        "exports": rows,
    }


# ---------------------------------------------------------------------------
# function reports and disassembly
# ---------------------------------------------------------------------------


def _edge_callees(ix: Index, func: int) -> list[tuple[int, int]]:
    return [
        (int(row[0]), int(row[1]))
        for row in ix.conn.execute(
            "SELECT to_, COUNT(*) n FROM calls WHERE func=? GROUP BY to_ ORDER BY n DESC",
            (func,),
        )
    ]


def _edge_callers(ix: Index, func: int) -> list[tuple[int, int]]:
    return [
        (int(row[0]), int(row[1]))
        for row in ix.conn.execute(
            "SELECT func, COUNT(*) n FROM calls WHERE to_=? AND func!=0 "
            "GROUP BY func ORDER BY n DESC",
            (func,),
        )
    ]


def function_report(ix: Index, rva: int, *, limit: int = 20) -> dict[str, Any]:
    limit = _clamp(limit, 20, 1000)
    start = ix.func_of(rva)
    if not start:
        raise ValueError(f"{rva:08X} is not inside an indexed function")
    end = ix.func_end(start)
    annotation = ix.annotations.get(start)
    callers = _edge_callers(ix, start)
    callees = _edge_callees(ix, start)
    strings = ix.conn.execute(
        "SELECT DISTINCT s.rva, s.text FROM xrefs x JOIN strings s ON s.rva=x.target "
        "WHERE x.func=? ORDER BY s.rva",
        (start,),
    ).fetchall()
    imports = ix.conn.execute(
        "SELECT DISTINCT i.dll, i.name, i.ordinal, i.iat_rva FROM xrefs x "
        "JOIN imports i ON i.iat_rva=x.target WHERE x.func=? ORDER BY i.dll, i.name",
        (start,),
    ).fetchall()
    import_map: dict[tuple[str, Any], dict[str, Any]] = {}
    for row in imports:
        import_map[(row[0], row[1] or f"ord#{row[2]}")] = {
            "dll": row[0],
            "name": row[1] or f"ord#{row[2]}",
            "iat_rva": int(row[3]),
        }
    for imp in ix.imports:
        _direct, via, _thunks = ix.import_callers(int(imp["iat_rva"]))
        if any(int(row["func"]) == start for row in via):
            key = (imp["dll"], imp["name"] or f"ord#{imp['ordinal']}")
            import_map.setdefault(
                key,
                {"dll": imp["dll"], "name": key[1], "iat_rva": int(imp["iat_rva"])},
            )
    import_list = list(import_map.values())
    vcalls = ix.conn.execute(
        "SELECT off, COUNT(*) n FROM vcalls WHERE func=? GROUP BY off ORDER BY n DESC LIMIT 12",
        (start,),
    ).fetchall()
    tables = ix.conn.execute(
        "SELECT DISTINCT vtable FROM vtable_entries WHERE func=? LIMIT ?", (start, limit)
    ).fetchall()
    return {
        "rva": start,
        "end": end,
        "size": end - start,
        "label": ix.func_label(start),
        "annotation": annotation,
        "entry_rva": start,
        "callers": [
            {"rva": f, "label": _func_name(ix, f), "count": count} for f, count in callers[:limit]
        ],
        "caller_functions": len(callers),
        "caller_sites": sum(count for _f, count in callers),
        "callees": [
            {
                "rva": t,
                "label": ix.describe(t),
                "count": count,
                "resolved": bool(ix.func_end(t)),
            }
            for t, count in callees[:limit]
        ],
        "callee_functions": len(callees),
        "strings": [
            {"rva": int(row[0]), "text": row[1]} for row in strings[:limit]
        ],
        "imports": [
            {"dll": row["dll"], "name": row["name"], "iat_rva": row["iat_rva"]}
            for row in import_list[:limit]
        ],
        "vcall_slots": [
            {
                "offset": int(row["off"]),
                "sites": int(row["n"]),
                "candidates": ix.slots.get(int(row["off"]), []),
            }
            for row in vcalls
        ],
        "code_tables": [int(row[0]) for row in tables],
    }


def disassemble(
    ix: Index,
    rva: int,
    *,
    end: int | None = None,
    lines: int = 40,
    slot_profile: bool = True,
) -> dict[str, Any]:
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

    lines = _clamp(lines, 40, 4000)
    if end is not None and end <= rva:
        raise ValueError("end must be greater than rva")
    size = (end - rva) if end is not None else max(16 * lines, 64)
    size = min(size, 1 << 20)
    data = ix.read_rva(rva, size)
    if not data:
        raise ValueError(f"cannot read RVA {rva:08X} (no PE image or unmapped range)")
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    func = ix.func_of(rva)
    func_end = ix.func_end(func) if func else 0

    instructions = []
    for insn in engine.disasm(data, ix.image_base + rva):
        item_rva = insn.address - ix.image_base
        if end is not None and item_rva >= end:
            break
        comments = []
        vcall_offset = None
        for operand in insn.operands:
            if operand.type == X86_OP_MEM:
                if operand.mem.base == X86_REG_RIP:
                    target = insn.address + insn.size + operand.mem.disp - ix.image_base
                    comments.append(ix.describe(target))
                elif (
                    slot_profile
                    and insn.mnemonic in ("call", "jmp")
                    and operand.mem.disp > 0
                    and operand.mem.base != X86_REG_RIP
                ):
                    vcall_offset = int(operand.mem.disp)
            elif operand.type == X86_OP_IMM and insn.mnemonic in ("call", "jmp"):
                target = operand.imm - ix.image_base
                if ix.func_of(target):
                    comments.append(ix.describe(target))
        if vcall_offset is not None:
            comments.append(f"vcall +0x{vcall_offset:X} [{ix.slot_label(vcall_offset)}]")
        instructions.append(
            {
                "rva": item_rva,
                "bytes": insn.bytes.hex(" "),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
                "text": f"{insn.mnemonic} {insn.op_str}".strip(),
                "comments": comments,
            }
        )
        if end is None and len(instructions) >= lines:
            break
    return {
        "rva": rva,
        "function": func or None,
        "function_label": _func_name(ix, func),
        "function_start": func or None,
        "function_end": func_end or None,
        "instructions": instructions,
        "returned": len(instructions),
    }


def window(ix: Index, rva: int, *, before: int = 8, after: int = 2) -> dict[str, Any]:
    before = _clamp(before, 8, 200)
    after = _clamp(after, 2, 200)
    rows = instruction_window(ix, rva, before=before, after=after)
    return {
        "rva": rva,
        "function": ix.func_of(rva) or None,
        "function_label": _func_name(ix, ix.func_of(rva)),
        "instructions": rows,
    }


# ---------------------------------------------------------------------------
# call graph
# ---------------------------------------------------------------------------


def callgraph(
    ix: Index,
    rva: int,
    *,
    depth: int = 2,
    direction: str = "both",
    max_nodes: int = 200,
) -> dict[str, Any]:
    depth = _clamp(depth, 2, 12)
    max_nodes = _clamp(max_nodes, 200, 5000)
    root = ix.func_of(rva) or rva
    if not ix.func_end(root):
        raise ValueError(f"{rva:08X} is not inside an indexed function")

    import_by_thunk: dict[int, dict[str, Any]] = {}
    for imp in ix.imports:
        _direct, _via, thunks = ix.import_callers(int(imp["iat_rva"]))
        for thunk in thunks:
            import_by_thunk[int(thunk)] = imp

    def label(target: int) -> str:
        imp = import_by_thunk.get(target)
        if imp:
            return f"{imp['dll']}!{imp['name'] or '#' + str(imp['ordinal'])}"
        return ix.func_label(target)

    budget = {"used": 0, "truncated": False}

    def walk_down(func: int, level: int) -> list[dict[str, Any]]:
        if level >= depth:
            return []
        children = []
        for target, count in _edge_callees(ix, func):
            if budget["used"] >= max_nodes:
                budget["truncated"] = True
                break
            budget["used"] += 1
            child = {
                "rva": target,
                "label": label(target),
                "count": count,
                "resolved": bool(ix.func_end(target)),
            }
            if ix.func_end(target):
                child["children"] = walk_down(target, level + 1)
            children.append(child)
        return children

    def walk_up(func: int, level: int) -> list[dict[str, Any]]:
        if level >= depth:
            return []
        parents = []
        for caller, count in _edge_callers(ix, func):
            if budget["used"] >= max_nodes:
                budget["truncated"] = True
                break
            budget["used"] += 1
            parent = {"rva": caller, "label": ix.func_label(caller), "count": count}
            parent["parents"] = walk_up(caller, level + 1)
            parents.append(parent)
        return parents

    result: dict[str, Any] = {
        "root": root,
        "root_label": ix.func_label(root),
        "root_end": ix.func_end(root),
        "depth": depth,
        "direction": direction,
    }
    if direction in ("callees", "both"):
        result["callees"] = walk_down(root, 0)
    if direction in ("callers", "both"):
        result["callers"] = walk_up(root, 0)
    result["nodes"] = budget["used"]
    result["truncated"] = budget["truncated"]
    return result


# ---------------------------------------------------------------------------
# xrefs / refs / pointers
# ---------------------------------------------------------------------------


def list_xrefs(ix: Index, rva: int, *, limit: int = 80) -> dict[str, Any]:
    limit = _clamp(limit, 80, 5000)
    rows = ix.xrefs_to(rva)
    return {
        "rva": rva,
        "description": ix.describe(rva),
        "total": len(rows),
        "returned": min(len(rows), limit),
        "truncated": len(rows) > limit,
        "xrefs": [
            {
                "rva": int(row["frm"]),
                "function": int(row["func"]) or None,
                "function_label": _func_name(ix, int(row["func"])),
                "kind": row["kind"],
                "instruction": row["insn"],
            }
            for row in rows[:limit]
        ],
    }


def refs(ix: Index, rva: int, *, limit: int = 60) -> dict[str, Any]:
    """All RIP-relative references to an arbitrary RVA, including globals."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_MEM, X86_REG_RIP

    limit = _clamp(limit, 60, 5000)
    found: dict[int, dict[str, Any]] = {}

    for row in ix.xrefs_to(rva):
        found[int(row["frm"])] = {
            "rva": int(row["frm"]),
            "function": int(row["func"]) or None,
            "function_label": _func_name(ix, int(row["func"])),
            "instruction": row["insn"],
            "kind": row["kind"],
        }

    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    for section in ix.sections:
        if not section.get("code") or not section["raw_size"]:
            continue
        raw, text_va = ix.section_bytes(section["name"])
        for position, _target in _rel32_candidates(raw, text_va, [rva]):
            end = position + 4
            for length in range(15, 1, -1):
                start = end - length
                if start < 0:
                    continue
                insn = next(
                    engine.disasm(raw[start : start + 16], ix.image_base + text_va + start, count=1),
                    None,
                )
                if insn is None or insn.size != length:
                    continue
                rip = None
                for operand in insn.operands:
                    if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                        rip = insn.address + insn.size + operand.mem.disp - ix.image_base
                if rip == rva:
                    frm = start + text_va
                    found[frm] = {
                        "rva": frm,
                        "function": ix.func_of(frm) or None,
                        "function_label": _func_name(ix, ix.func_of(frm)),
                        "instruction": f"{insn.mnemonic} {insn.op_str}".strip(),
                        "kind": "rip",
                    }
                    break
    rows = sorted(found.values(), key=lambda row: row["rva"])
    return {
        "rva": rva,
        "description": ix.describe(rva),
        "total": len(rows),
        "returned": min(len(rows), limit),
        "truncated": len(rows) > limit,
        "refs": rows[:limit],
    }


def list_ptrs(ix: Index, rvas: Iterable[int], *, limit: int = 30) -> dict[str, Any]:
    limit = _clamp(limit, 30, 2000)
    results = []
    for rva in rvas:
        rva = int(rva)
        pattern = struct.pack("<Q", ix.image_base + rva)
        hits = []
        for section in ix.sections:
            if section["code"] or not section["raw_size"]:
                continue
            raw, section_va = ix.section_bytes(section["name"])
            position = raw.find(pattern)
            while position >= 0 and len(hits) < limit:
                location = section_va + position
                vtable = ix.vtable_at(location)
                func = ix.func_of(location)
                hits.append(
                    {
                        "rva": location,
                        "section": section["name"],
                        "table": vtable["rva"] if vtable else None,
                        "table_kind": vtable["kind"] if vtable else None,
                        "function": func or None,
                        "function_label": _func_name(ix, func),
                    }
                )
                position = raw.find(pattern, position + 1)
        results.append(
            {
                "rva": rva,
                "description": ix.describe(rva),
                "hits": hits,
                "truncated": len(hits) >= limit,
            }
        )
    return {"targets": results}


def read_bytes(ix: Index, rva: int, length: int = 128) -> dict[str, Any]:
    length = _clamp(length, 128, 65536)
    data = ix.read_rva(rva, length)
    rows = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        rows.append(
            {
                "rva": rva + offset,
                "hex": chunk.hex(" "),
                "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in chunk),
            }
        )
    return {
        "rva": rva,
        "length": len(data),
        "hex": data.hex(),
        "rows": rows,
        "truncated": len(data) < length,
    }


# ---------------------------------------------------------------------------
# vcalls / vtable / callsites
# ---------------------------------------------------------------------------


def list_vcalls(
    ix: Index,
    *,
    offset: int | None = None,
    func: int | None = None,
    top: int = 40,
    limit: int = 80,
) -> dict[str, Any]:
    limit = _clamp(limit, 80, 5000)
    top = _clamp(top, 40, 500)
    if func is not None:
        start = ix.func_of(func) or func
        rows = ix.conn.execute(
            "SELECT frm,off,insn FROM vcalls WHERE func=? ORDER BY frm LIMIT ?", (start, limit)
        ).fetchall()
        return {
            "scope": "function",
            "function": start,
            "label": ix.func_label(start),
            "total": ix.conn.execute(
                "SELECT COUNT(*) FROM vcalls WHERE func=?", (start,)
            ).fetchone()[0],
            "sites": [
                {
                    "rva": int(row["frm"]),
                    "offset": int(row["off"]),
                    "instruction": row["insn"],
                    "candidates": ix.slots.get(int(row["off"]), []),
                }
                for row in rows
            ],
        }
    if offset is not None:
        rows = ix.conn.execute(
            "SELECT frm,func,insn FROM vcalls WHERE off=? ORDER BY frm LIMIT ?", (offset, limit)
        ).fetchall()
        total = ix.conn.execute(
            "SELECT COUNT(*) FROM vcalls WHERE off=?", (offset,)
        ).fetchone()[0]
        return {
            "scope": "offset",
            "offset": offset,
            "total": total,
            "functions": ix.conn.execute(
                "SELECT COUNT(DISTINCT func) FROM vcalls WHERE off=?", (offset,)
            ).fetchone()[0],
            "candidates": ix.slots.get(offset, []),
            "sites": [
                {
                    "rva": int(row["frm"]),
                    "function": int(row["func"]) or None,
                    "function_label": _func_name(ix, int(row["func"])),
                    "instruction": row["insn"],
                }
                for row in rows
            ],
        }
    rows = ix.conn.execute(
        "SELECT off, COUNT(*) n, COUNT(DISTINCT func) f FROM vcalls "
        "GROUP BY off ORDER BY n DESC LIMIT ?",
        (top,),
    ).fetchall()
    return {
        "scope": "histogram",
        "offsets": [
            {
                "offset": int(row["off"]),
                "sites": int(row["n"]),
                "functions": int(row["f"]),
                "candidates": ix.slots.get(int(row["off"]), []),
            }
            for row in rows
        ],
    }


def vtable_report(ix: Index, rva: int, *, limit: int = 96) -> dict[str, Any]:
    limit = _clamp(limit, 96, 4096)
    table = ix.vtable_at(rva)
    if not table:
        rows = ix.conn.execute(
            "SELECT DISTINCT v.* FROM vtable_entries e JOIN vtables v ON v.rva=e.vtable "
            "WHERE e.func=? ORDER BY v.rva",
            (rva,),
        ).fetchall()
        if not rows:
            raise ValueError(f"no code table at or containing {rva:08X}")
        return {
            "rva": rva,
            "contains": False,
            "tables": [dict(row) for row in rows[:limit]],
        }
    entries = []
    for row in ix.conn.execute(
        "SELECT idx,func,raw FROM vtable_entries WHERE vtable=? ORDER BY idx LIMIT ?",
        (int(table["rva"]), limit),
    ):
        target = int(row["raw"]) - ix.image_base
        func = int(row["func"])
        entries.append(
            {
                "index": int(row["idx"]),
                "offset": int(row["idx"]) * 8,
                "target_rva": target,
                "function": func or None,
                "function_label": _func_name(ix, func),
                "mid_function_offset": (target - func) if func else None,
            }
        )
    annotation = ix.annotations.get(int(table["rva"]))
    return {
        "rva": rva,
        "contains": True,
        "table": dict(table),
        "annotation": annotation,
        "canonical": table["kind"] == "vtable?",
        "entries": entries,
        "truncated": int(table["count"]) > len(entries),
    }


def _window_instructions(ix: Index, rva: int, before: int):
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs

    func = ix.func_of(rva)
    start = func if func else rva
    size = min(262144, max(64, (rva - start) + 16 * 12 + 64))
    data = ix.read_rva(start, size)
    if not data:
        return [], -1
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    instructions = []
    for insn in engine.disasm(data, ix.image_base + start):
        instructions.append(insn)
        if insn.address - ix.image_base > rva + 12 * 15 + 32:
            break
    index = next(
        (i for i, insn in enumerate(instructions) if insn.address - ix.image_base == rva), None
    )
    if index is None:
        return instructions[: before + 1], -1
    low = max(0, index - before)
    high = min(len(instructions), index + 2)
    return instructions[low:high], index - low


def _features(ix: Index, instructions) -> dict[str, Any]:
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RBP, X86_REG_RIP, X86_REG_RSP

    rip_targets = []
    immediates = []
    stack_immediates = []
    lea_targets = []
    for insn in instructions:
        for operand in insn.operands:
            if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                target = insn.address + insn.size + operand.mem.disp - ix.image_base
                rip_targets.append(target)
                if insn.mnemonic == "lea":
                    lea_targets.append(target)
            elif operand.type == X86_OP_IMM:
                immediates.append(int(operand.imm))
        if insn.mnemonic == "mov" and len(insn.operands) == 2:
            dest, src = insn.operands
            if (
                dest.type == X86_OP_MEM
                and dest.mem.base in (X86_REG_RSP, X86_REG_RBP)
                and src.type == X86_OP_IMM
            ):
                stack_immediates.append([int(dest.mem.disp), int(src.imm)])
    guid = any(ix.is_known_guid(target) for target in lea_targets)
    return {
        "rip": rip_targets,
        "immediates": immediates,
        "stack_immediates": stack_immediates,
        "guid": guid,
    }


def callsites(
    ix: Index,
    offset: int,
    *,
    window: int = 8,
    limit: int = 20,
    func: int | None = None,
    refs_globals: Iterable[int] = (),
    require_guid: bool = False,
    summary: bool = False,
) -> dict[str, Any]:
    window = _clamp(window, 8, 100)
    limit = _clamp(limit, 20, 500)
    refs_globals = resolve_global_refs(ix, refs_globals)

    sql = "SELECT frm,func,insn FROM vcalls WHERE off=?"
    args: list[Any] = [offset]
    if func is not None:
        sql += " AND func=?"
        args.append(ix.func_of(func) or func)
    sql += " ORDER BY frm"
    rows = ix.conn.execute(sql, args).fetchall()

    features_by_site = []
    for row in rows:
        instructions, target = _window_instructions(ix, int(row["frm"]), window)
        features = _features(ix, instructions)
        if refs_globals and not any(global_rva in features["rip"] for global_rva in refs_globals):
            continue
        if require_guid and not features["guid"]:
            continue
        features_by_site.append((row, instructions, target, features))

    if summary:
        total = len(features_by_site)
        funcs = Counter(int(row["func"]) for row, *_ in features_by_site)
        rip = Counter(target for _row, _ins, _t, feats in features_by_site for target in feats["rip"])
        stack = Counter(
            (disp, value)
            for _row, _ins, _t, feats in features_by_site
            for disp, value in feats["stack_immediates"]
        )
        immediates = Counter(
            value for _row, _ins, _t, feats in features_by_site for value in feats["immediates"]
        )
        return {
            "offset": offset,
            "total": total,
            "total_sites": len(rows),
            "functions": len(funcs),
            "guid_sites": sum(1 for _row, _ins, _t, feats in features_by_site if feats["guid"]),
            "top_functions": [
                {"rva": f, "label": ix.func_label(f), "sites": n} for f, n in funcs.most_common(8)
            ],
            "top_rip_targets": [
                {"rva": t, "description": ix.describe(t), "sites": n}
                for t, n in rip.most_common(10)
            ],
            "top_stack_immediates": [
                {"disp": d, "value": v, "sites": n} for (d, v), n in stack.most_common(10)
            ],
            "top_immediates": [{"value": v, "sites": n} for v, n in immediates.most_common(10)],
        }

    sites = []
    for row, instructions, target, features in features_by_site[:limit]:
        sites.append(
            {
                "rva": int(row["frm"]),
                "function": int(row["func"]) or None,
                "function_label": _func_name(ix, int(row["func"])),
                "instruction": row["insn"],
                "rip_targets": [
                    {"rva": t, "description": ix.describe(t)} for t in features["rip"]
                ],
                "immediates": features["immediates"],
                "stack_immediates": features["stack_immediates"],
                "guid": features["guid"],
                "window": [
                    {
                        "rva": insn.address - ix.image_base,
                        "text": f"{insn.mnemonic} {insn.op_str}".strip(),
                        "target": index == target,
                    }
                    for index, insn in enumerate(instructions)
                ],
            }
        )
    return {
        "offset": offset,
        "total": len(sites),
        "total_sites": len(rows),
        "matched_sites": len(features_by_site),
        "truncated": len(features_by_site) > len(sites),
        "candidates": ix.slots.get(offset, []),
        "sites": sites,
    }


# ---------------------------------------------------------------------------
# trace / groups
# ---------------------------------------------------------------------------


def trace(
    ix: Index,
    rva: int,
    value: str = "rcx",
    *,
    max_depth: int = 8,
    max_nodes: int = 120,
    max_callers: int = 8,
    max_writers: int = 8,
    max_alternatives: int = 6,
    max_lines: int = 160,
) -> dict[str, Any]:
    max_nodes = _clamp(max_nodes, 120, 5000)
    report = trace_value(
        ix,
        rva,
        value,
        max_depth=_clamp(max_depth, 8, 32),
        max_nodes=max_nodes,
        max_callers=_clamp(max_callers, 8, 64),
        max_writers=_clamp(max_writers, 8, 64),
        max_alternatives=_clamp(max_alternatives, 6, 32),
    )
    report["rendered"] = render_trace(report, ix, max_lines=_clamp(max_lines, 160, 2000))
    return report


def groups(
    ix: Index,
    pattern: str,
    *,
    limit: int = 40,
    show_unref: bool = False,
    include_text: bool = False,
) -> dict[str, Any]:
    """Group matching strings by the function that references them.

    Useful for engine-style name registrars: one function that interns many
    shader/pass/resource names will surface as a large group.
    """
    limit = _clamp(limit, 40, 1000)
    try:
        regex = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"bad regex: {exc}") from exc
    rows = _string_rows(ix, include_text, None)
    grouped: dict[int, list[str]] = {}
    unref: list[dict[str, Any]] = []
    matched = 0
    for row in rows:
        text = row["text"]
        if not regex.search(text):
            continue
        matched += 1
        xrefs = ix.xrefs_to(int(row["rva"]))
        if not xrefs:
            unref.append({"rva": int(row["rva"]), "text": text})
            continue
        for xref in xrefs:
            func = int(xref["func"])
            if func:
                grouped.setdefault(func, []).append(text)
    result = []
    for func, names in sorted(grouped.items(), key=lambda item: -len(set(item[1]))):
        unique = sorted(set(names))
        annotation = ix.annotations.get(func)
        result.append(
            {
                "function": func,
                "label": ix.func_label(func),
                "annotation": annotation,
                "strings": unique[:limit],
                "count": len(unique),
                "truncated": len(unique) > limit,
            }
        )
    return {
        "pattern": pattern,
        "matched_strings": matched,
        "registrars": result,
        "registrar_count": len(result),
        "unreferenced": unref[:limit],
        "unreferenced_count": len(unref),
        "show_unref": show_unref,
    }


# ---------------------------------------------------------------------------
# annotations / symbols
# ---------------------------------------------------------------------------


def annotate(
    ix: Index,
    rva: int,
    name: str,
    *,
    kind: str | None = None,
    note: str = "",
) -> dict[str, Any]:
    kind = (kind or "").lower() or _infer_kind(ix, int(rva))
    if kind not in ANNOTATION_KINDS:
        raise ValueError(f"kind must be one of {', '.join(ANNOTATION_KINDS)}")
    import sqlite3

    conn = sqlite3.connect(str(ix.db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_schema(conn)
        write_annotations(
            conn, [{"rva": int(rva), "name": name, "kind": kind, "note": note}]
        )
    finally:
        conn.close()
    ix._annotations = None
    ix._funcs = None
    return {
        "rva": int(rva),
        "name": name,
        "kind": kind,
        "note": note,
        "label": ix.func_label(int(rva)) if ix.func_end(int(rva)) else ix.data_label(int(rva)),
    }


def _infer_kind(ix: Index, rva: int) -> str:
    if ix.func_end(rva):
        return "func"
    if ix.vtable_at(rva):
        return "vtable"
    if ix.string_at(rva):
        return "string"
    if rva in ix.import_by_iat:
        return "import"
    return "global"


def export_symbols(ix: Index) -> dict[str, Any]:
    return {
        "schema": 1,
        "pe": str(ix.pe_path) if ix.pe_path else None,
        "sha256": ix.meta.get("sha256", ""),
        "annotations": read_annotations(ix.conn),
    }


def _coerce_annotations(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        if isinstance(payload.get("annotations"), list):
            return payload["annotations"]
        symbols = payload.get("symbols")
        if isinstance(symbols, list):
            return symbols
        if isinstance(symbols, dict):
            return [{"rva": value, "name": key} for key, value in symbols.items()]
        if isinstance(payload.get("rvas"), dict):
            return [{"rva": value, "name": key} for key, value in payload["rvas"].items()]
    if isinstance(payload, list):
        return payload
    raise ValueError('symbols JSON must contain an "annotations" list or a "symbols" map')


def import_symbols(
    ix: Index,
    payload: Any,
    *,
    replace: bool = False,
    default_kind: str = "func",
) -> dict[str, Any]:
    rows = _coerce_annotations(payload)
    prepared = []
    for row in rows:
        if not isinstance(row, dict) or "rva" not in row:
            raise ValueError("each annotation needs an rva")
        rva = row["rva"]
        if isinstance(rva, str):
            rva = int(rva, 0)
        prepared.append(
            {
                "rva": int(rva),
                "name": row.get("name", ""),
                "kind": row.get("kind") or _infer_kind(ix, int(rva)),
                "note": row.get("note", ""),
            }
        )
    import sqlite3

    conn = sqlite3.connect(str(ix.db_path))
    conn.row_factory = sqlite3.Row
    try:
        ensure_schema(conn)
        written = write_annotations(conn, prepared, replace=replace)
    finally:
        conn.close()
    ix._annotations = None
    ix._funcs = None
    return {
        "imported": written,
        "replaced": bool(replace),
        "total": len(read_annotations(ix.conn)),
    }


# Re-exported for convenience: both the CLI and MCP server expose `scan`.
__all__ = [
    "stats",
    "section_table",
    "metadata",
    "list_strings",
    "list_imports",
    "list_exports",
    "function_report",
    "disassemble",
    "window",
    "callgraph",
    "list_xrefs",
    "refs",
    "list_ptrs",
    "read_bytes",
    "list_vcalls",
    "vtable_report",
    "callsites",
    "trace",
    "groups",
    "annotate",
    "export_symbols",
    "import_symbols",
    "scan",
    "instruction_window",
    "resolve_global_refs",
]
