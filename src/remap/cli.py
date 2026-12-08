"""``remap`` command line interface.

The CLI only renders the structured results from :mod:`remap.query`; the same
functions back the MCP server.  All addresses are RVAs unless stated
otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .db import Index, resolve_db
from .diff import diff_indexes, render_diff
from .index_pe import build_index
from .memory_audit import audit, print_report
from .query import (
    annotate,
    callgraph,
    callsites,
    disassemble,
    export_symbols,
    function_report,
    groups,
    import_symbols,
    list_exports,
    list_imports,
    list_ptrs,
    list_strings,
    list_vcalls,
    list_xrefs,
    metadata,
    read_bytes,
    refs,
    scan,
    section_table,
    stats,
    trace,
    vtable_report,
    window,
)
from .scan import PatternError


def _parse_int(value: str | int) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def eprint(*args: Any) -> None:
    print(*args, file=sys.stderr)


def _json(payload: Any) -> None:
    print(json.dumps(payload, indent=1, ensure_ascii=False))


# ---------------------------------------------------------------------------
# global option extraction (so flags work before or after the subcommand)
# ---------------------------------------------------------------------------

_GLOBAL_FLAGS = {
    "--db": "db",
    "--pe": "pe",
    "--slots": "slots",
    "--guids": "guids",
    "--profile": "profile",
}


def extract_globals(argv: list[str]) -> tuple[dict[str, str | None], list[str]]:
    options: dict[str, str | None] = {value: None for value in _GLOBAL_FLAGS.values()}
    remaining: list[str] = []
    index = 0
    while index < len(argv):
        token = argv[index]
        matched = False
        for flag, key in _GLOBAL_FLAGS.items():
            if token == flag and index + 1 < len(argv):
                options[key] = argv[index + 1]
                index += 2
                matched = True
                break
            if token.startswith(flag + "="):
                options[key] = token.split("=", 1)[1]
                index += 1
                matched = True
                break
        if not matched:
            remaining.append(token)
            index += 1
    return options, remaining


def open_index(options: dict[str, str | None], *, require_pe: bool = False) -> Index:
    db = resolve_db(options.get("db"))
    index = Index(
        db,
        pe_path=options.get("pe"),
        slots_path=options.get("slots"),
        guids_path=options.get("guids"),
        profile_path=options.get("profile"),
    )
    if require_pe:
        index.require_pe()
    return index


# ---------------------------------------------------------------------------
# renderers
# ---------------------------------------------------------------------------


def render_stats(index: Index, result: dict[str, Any]) -> None:
    print(f"db         {result['db']}")
    print(f"pe         {result['pe']}")
    print(f"sha256     {result['sha256']}")
    print(f"imagebase  0x{result['image_base']:X}   entry 0x{result['entry_rva']:X}")
    if result["pdb"]:
        print(f"pdb        {result['pdb']}")
    print("counts")
    for key, value in result["counts"].items():
        print(f"  {key:16s} {value}")
    print("sections")
    print(f"  {'name':<10} {'rva':>10} {'vsize':>10} {'raw':>10}  flags")
    for section in result["sections"]:
        flags = "code" if section.get("code") else "data"
        print(
            f"  {section['name']:<10} {section['va']:10X} {section['vsize']:10X} "
            f"{section['raw_size']:10X}  {flags}"
        )
    if result["top_vcall_offsets"]:
        print("top indirect-dispatch offsets")
        for item in result["top_vcall_offsets"]:
            print(
                f"  +0x{item['offset']:03X}  {item['sites']:6d} sites / "
                f"{item['functions']:5d} functions  {index.slot_label(item['offset'])}"
            )


def render_strings(result: dict[str, Any], *, show_refs: bool = True) -> None:
    print(
        f"{result['total']} matching strings ({result['returned']} shown)"
        + (" [truncated]" if result["truncated"] else "")
    )
    for item in result["strings"]:
        print(
            f"{item['rva']:08X}  {item['section']:<8} {item['encoding']:<5} {item['text'][:110]}"
        )
        if not show_refs:
            continue
        if not item["xrefs"]:
            print("          xrefs: -")
            continue
        sites = ", ".join(
            f"{xref['rva']:08X}({xref['function_label']})" for xref in item["xrefs"][:8]
        )
        extra = "" if len(item["xrefs"]) <= 8 else f" ... (+{len(item['xrefs']) - 8})"
        print(f"          xrefs: {sites}{extra}")
        labels = [entry["label"] for entry in item["functions"]]
        print(
            "          funcs: "
            + ", ".join(labels[:12])
            + ("" if len(labels) <= 12 else f" ... (+{len(labels) - 12})")
        )


def render_imports(result: dict[str, Any], *, show_sites: bool = False) -> None:
    print(
        f"{result['total']} matching imports ({result['returned']} shown)"
        + (" [truncated]" if result["truncated"] else "")
    )
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in result["imports"]:
        grouped.setdefault(item["dll"], []).append(item)
    for dll, entries in grouped.items():
        print(dll)
        for item in entries:
            print(
                f"  {item['name']:<48} iat={item['iat_rva']:08X}  "
                f"direct={item['direct_sites']} via_thunk={item['thunk_sites']}"
            )
            if item["thunks"]:
                print("      thunks: " + ", ".join(f"{t:08X}" for t in item["thunks"][:6]))
            if item["callers"]:
                labels = [entry["label"] for entry in item["callers"]]
                print(
                    "      callers: "
                    + ", ".join(labels[:14])
                    + ("" if len(labels) <= 14 else f" ... (+{len(labels) - 14})")
                )
            else:
                print("      callers: -")
            if show_sites:
                for site in item.get("sites", []):
                    print(
                        f"      {site['rva']:08X}  {site['function_label'] or '-':<16} "
                        f"{site['instruction']} {site['target_kind']} {site['target']:08X}"
                    )


def render_exports(result: dict[str, Any]) -> None:
    print(
        f"{result['total']} matching exports ({result['returned']} shown)"
        + (" [truncated]" if result["truncated"] else "")
    )
    for item in result["exports"]:
        print(
            f"  {item['rva']:08X}  ord={item['ordinal']:<5} {item['name'] or '<unnamed>':<48} "
            f"{item['label']}"
        )


def render_func(index: Index, result: dict[str, Any]) -> None:
    print(
        f"{result['label']}  {result['rva']:08X}-{result['end']:08X}  size={result['size']}"
    )
    if result["annotation"]:
        print(
            f"annotation: {result['annotation']['name']} "
            f"({result['annotation']['kind']}) {result['annotation']['note']}"
        )
    print(
        f"callers: {result['caller_functions']} functions, "
        f"{result['caller_sites']} call sites"
    )
    for caller in result["callers"]:
        print(f"  <- {caller['label']} x{caller['count']}")
    print(f"callees: {result['callee_functions']} functions")
    for callee in result["callees"]:
        print(f"  -> {callee['label']} x{callee['count']}")
    if result["strings"]:
        print("strings referenced:")
        for item in result["strings"]:
            print(f"  {item['rva']:08X}  {item['text'][:100]}")
    if result["imports"]:
        print("imports used:")
        for item in result["imports"]:
            print(f"  {item['dll']}!{item['name']}")
    if result["vcall_slots"]:
        print("vcall slots:")
        for item in result["vcall_slots"]:
            print(
                f"  +0x{item['offset']:03X} x{item['sites']}  "
                f"{index.slot_label(item['offset'])}"
            )
    if result["code_tables"]:
        print(
            "appears in code tables: "
            + ", ".join(f"{rva:08X}" for rva in result["code_tables"])
        )


def render_disasm(result: dict[str, Any]) -> None:
    start = result["rva"]
    if result["function"]:
        print(
            f"; rva {start:08X}  func {result['function_label']} "
            f"[{result['function_start']:08X}-{result['function_end']:08X}]"
        )
    else:
        print(f"; rva {start:08X}")
    for item in result["instructions"]:
        line = (
            f"{item['rva']:08X}  {item['bytes']:<30} "
            f"{item['mnemonic']:<8} {item['op_str']}"
        )
        if item["comments"]:
            line += "   ; " + " ; ".join(item["comments"])
        print(line)


def render_callgraph(result: dict[str, Any]) -> None:
    print(
        f"root {result['root_label']} ({result['root']:08X}-{result['root_end']:08X})"
    )

    def walk(nodes: list[dict[str, Any]], prefix: str, key: str) -> None:
        for node in nodes:
            print(f"{prefix}{node['label']} x{node['count']}")
            children = node.get(key) or []
            if children:
                walk(children, prefix + "  ", key)

    if "callees" in result:
        print("callees:")
        walk(result["callees"], "  ", "children")
    if "callers" in result:
        print("callers:")
        walk(result["callers"], "  ", "parents")
    if result["truncated"]:
        print("; node cap reached")


def render_vcalls(index: Index, result: dict[str, Any]) -> None:
    if result["scope"] == "function":
        print(f"vcalls in {result['label']} ({result['total']}):")
        for site in result["sites"]:
            print(
                f"  {site['rva']:08X}  +0x{site['offset']:03X}  "
                f"{site['instruction']:<34} {index.slot_label(site['offset'])}"
            )
        return
    if result["scope"] == "offset":
        print(
            f"+0x{result['offset']:X}: {result['total']} sites, "
            f"{result['functions']} functions"
        )
        print(f"  {index.slot_label(result['offset'])}")
        for site in result["sites"]:
            print(
                f"  {site['rva']:08X}  func={site['function_label']}  {site['instruction']}"
            )
        return
    for item in result["offsets"]:
        print(
            f"+0x{item['offset']:03X}  {item['sites']:6d} sites / "
            f"{item['functions']:5d} functions  {index.slot_label(item['offset'])}"
        )


def render_vtable(index: Index, result: dict[str, Any]) -> None:
    if not result["contains"]:
        print(f"{len(result['tables'])} table(s) reference {result['rva']:08X}:")
        for table in result["tables"]:
            print(
                f"  {table['rva']:08X} {table['kind']} {table['count']} entries "
                f"funcs={table['func_entries']}"
            )
        return
    table = result["table"]
    print(
        f"{table['rva']:08X}  {table['kind']}  entries={table['count']}  "
        f"func_entries={table['func_entries']}"
        + (f"  rtti={table['rtti']}" if table["rtti"] else "  rtti=-")
    )
    if result["annotation"]:
        print(f"; annotation: {result['annotation']['name']}")
    if not result["canonical"]:
        print("; not a canonical C++ vtable: entries may point into mid-function code")
    for entry in result["entries"]:
        mid = entry["mid_function_offset"]
        tag = "" if not mid else f"  (mid-function +0x{mid:x})"
        print(
            f"  +0x{entry['offset']:04X}  {entry['target_rva']:08X}  "
            f"{entry['function_label']}{tag}"
        )
    if result["truncated"]:
        print("; entry cap reached")


def render_xrefs(result: dict[str, Any]) -> None:
    print(
        f"{result['total']} xrefs to {result['rva']:08X} ({result['description']})"
    )
    for item in result["xrefs"]:
        print(
            f"  {item['rva']:08X}  func={item['function_label']:<16} "
            f"{item['kind']:<4} {item['instruction']}"
        )
    if result["truncated"]:
        print("; limit reached")


def render_refs(result: dict[str, Any]) -> None:
    print(f"{result['total']} refs to {result['rva']:08X} ({result['description']})")
    for item in result["refs"]:
        print(
            f"  {item['rva']:08X}  func={item['function_label']:<16} {item['instruction']}"
        )
    if result["truncated"]:
        print("; limit reached")


def render_ptrs(result: dict[str, Any]) -> None:
    for target in result["targets"]:
        print(f"== {target['rva']:08X} ({target['description']}) ==")
        if not target["hits"]:
            print("  no absolute qword pointer found")
        for hit in target["hits"]:
            extra = ""
            if hit["table"]:
                extra = f" table={hit['table']:08X}({hit['table_kind']})"
            elif hit["function"]:
                extra = f" func={hit['function_label']}"
            print(f"  {hit['section']:<8} {hit['rva']:08X}{extra}")


def render_read(result: dict[str, Any]) -> None:
    for row in result["rows"]:
        print(f"{row['rva']:08X}  {row['hex']:<47}  {row['ascii']}")


def render_callsites(index: Index, result: dict[str, Any]) -> None:
    if "top_functions" in result:
        print(
            f"+0x{result['offset']:X}: {result['total']} sites / "
            f"{result['total_sites']} total  guid={result['guid_sites']}  "
            f"funcs={result['functions']}"
        )
        print(
            "top funcs: "
            + ", ".join(f"{item['label']}({item['sites']})" for item in result["top_functions"])
        )
        print(
            "top rip targets: "
            + ", ".join(
                f"{item['rva']:08X}({item['sites']})" for item in result["top_rip_targets"]
            )
        )
        print(
            "top stack imms: "
            + ", ".join(
                f"[rsp+{item['disp']:X}]={item['value']:X}({item['sites']})"
                for item in result["top_stack_immediates"]
            )
        )
        print(
            "top imms: "
            + ", ".join(
                f"{item['value']:X}({item['sites']})" for item in result["top_immediates"]
            )
        )
        return
    for site in result["sites"]:
        print(
            f"\n--- {site['rva']:08X}  func={site['function_label']}  {site['instruction']}"
        )
        if site["guid"]:
            print("    guid-shaped reference detected")
        for item in site["window"]:
            marker = ">>" if item["target"] else "  "
            print(f"{marker} {item['rva']:08X}  {item['text']}")
    print(
        f"\n+0x{result['offset']:X}: {len(result['sites'])} shown / "
        f"{result['total_sites']} total  {index.slot_label(result['offset'])}"
    )


def render_trace(result: dict[str, Any]) -> None:
    print(result["rendered"])
    print(
        f"; nodes={result['stats']['nodes']} functions={result['stats']['functions']} "
        f"unresolved={result['stats']['unresolved']} "
        f"evidence={len(result['evidence_rvas'])}"
    )
    print(
        "; direct CFG/ABI tracing only; memory writers are static candidates. "
        "Use --json for exact limits."
    )


def render_scan(result: dict[str, Any]) -> None:
    print(
        f"pattern {result['pattern']}  ({result['length']} bytes, "
        f"{result['scanned_bytes']} bytes scanned)"
    )
    for match in result["matches"]:
        print(
            f"\n{match['rva']:08X}  {match['section']:<8} "
            f"func={match['function_label'] or '-'}  bytes={match['bytes']}"
        )
        if match.get("annotation"):
            print(f"  annotation: {match['annotation']['name']}")
        for item in match.get("window") or []:
            marker = ">>" if item["target"] else "  "
            print(f"{marker} {item['rva']:08X}  {item['text']}")
    if result["truncated"]:
        print("\n; match limit reached")


def render_groups(result: dict[str, Any]) -> None:
    print(
        f"{result['registrar_count']} registrars, {result['matched_strings']} matching strings, "
        f"{result['unreferenced_count']} unreferenced"
    )
    for item in result["registrars"]:
        names = ", ".join(item["strings"][:8])
        extra = "" if not item["truncated"] else f" ... (+{item['count'] - 8})"
        print(f"{item['label']:<18} {item['count']:4d}  {names}{extra}")
    if result["show_unref"] and result["unreferenced"]:
        print("unreferenced:")
        for item in result["unreferenced"]:
            print(f"  {item['rva']:08X}  {item['text']}")


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def cmd_index(options: dict[str, str | None], args: argparse.Namespace) -> int:
    summary = build_index(
        args.pe_path,
        args.out,
        hash_file=not args.no_hash,
        log=(lambda message: None) if args.quiet else print,
    )
    if args.json:
        _json(summary)
    elif args.quiet:
        print(summary["db"])
    return 0


def cmd_stats(index: Index, args: argparse.Namespace) -> int:
    result = stats(index, top_vcalls=args.top)
    if args.json:
        _json(result)
    else:
        render_stats(index, result)
    return 0


def cmd_sections(index: Index, args: argparse.Namespace) -> int:
    _json(section_table(index)) if args.json else print(
        "\n".join(
            f"{s['name']:<10} rva={s['va']:08X} vsize={s['vsize']:08X} "
            f"raw={s['raw_ptr']:08X}/{s['raw_size']:08X} chars={s['chars']:08X} "
            f"{'code' if s.get('code') else 'data'}"
            for s in section_table(index)
        )
    )
    return 0


def cmd_meta(index: Index, args: argparse.Namespace) -> int:
    _json(metadata(index))
    return 0


def cmd_strings(index: Index, args: argparse.Namespace) -> int:
    result = list_strings(
        index,
        args.pattern,
        limit=args.limit,
        include_text=args.all,
        section=args.section,
        ignore_case=args.ignore_case,
        by_refs=args.by_refs,
    )
    if args.json:
        _json(result)
    else:
        render_strings(result, show_refs=not args.no_refs)
    return 0


def cmd_imports(index: Index, args: argparse.Namespace) -> int:
    result = list_imports(index, args.spec, sites=args.sites, limit=args.limit)
    if args.json:
        _json(result)
    else:
        render_imports(result, show_sites=args.sites)
    return 0


def cmd_exports(index: Index, args: argparse.Namespace) -> int:
    result = list_exports(index, args.spec, limit=args.limit)
    if args.json:
        _json(result)
    else:
        render_exports(result)
    return 0


def cmd_func(index: Index, args: argparse.Namespace) -> int:
    result = function_report(index, args.rva, limit=args.limit)
    if args.json:
        _json(result)
    else:
        render_func(index, result)
    return 0


def cmd_disasm(index: Index, args: argparse.Namespace) -> int:
    result = disassemble(index, args.rva, end=args.end, lines=args.lines)
    if args.json:
        _json(result)
    else:
        render_disasm(result)
    return 0


def cmd_callgraph(index: Index, args: argparse.Namespace) -> int:
    result = callgraph(
        index,
        args.rva,
        depth=args.depth,
        direction=args.direction,
        max_nodes=args.max_nodes,
    )
    if args.json:
        _json(result)
    else:
        render_callgraph(result)
    return 0


def cmd_vcalls(index: Index, args: argparse.Namespace) -> int:
    result = list_vcalls(
        index, offset=args.offset, func=args.func, top=args.top, limit=args.limit
    )
    if args.json:
        _json(result)
    else:
        render_vcalls(index, result)
    return 0


def cmd_vtable(index: Index, args: argparse.Namespace) -> int:
    result = vtable_report(index, args.rva, limit=args.limit)
    if args.json:
        _json(result)
    else:
        render_vtable(index, result)
    return 0


def cmd_xrefs(index: Index, args: argparse.Namespace) -> int:
    result = list_xrefs(index, args.rva, limit=args.limit)
    if args.json:
        _json(result)
    else:
        render_xrefs(result)
    return 0


def cmd_refs(index: Index, args: argparse.Namespace) -> int:
    result = refs(index, args.rva, limit=args.limit)
    if args.json:
        _json(result)
    else:
        render_refs(result)
    return 0


def cmd_window(index: Index, args: argparse.Namespace) -> int:
    result = window(index, args.rva, before=args.before, after=args.after)
    if args.json:
        _json(result)
    else:
        print(f"; window {args.rva:08X}  func {result['function_label']}")
        for item in result["instructions"]:
            marker = ">>" if item["target"] else "  "
            print(f"{marker} {item['rva']:08X}  {item['text']}")
    return 0


def cmd_callsites(index: Index, args: argparse.Namespace) -> int:
    result = callsites(
        index,
        args.offset,
        window=args.window,
        limit=args.limit,
        func=args.func,
        refs_globals=args.refs_global,
        require_guid=args.require_guid,
        summary=args.summary,
    )
    if args.json:
        _json(result)
    else:
        render_callsites(index, result)
    return 0


def cmd_trace(index: Index, args: argparse.Namespace) -> int:
    result = trace(
        index,
        args.rva,
        args.value,
        max_depth=args.max_depth,
        max_nodes=args.max_nodes,
        max_callers=args.max_callers,
        max_writers=args.max_writers,
        max_alternatives=args.max_alternatives,
        max_lines=args.max_lines,
    )
    if args.json:
        _json(result)
    else:
        render_trace(result)
    return 0


def cmd_ptrs(index: Index, args: argparse.Namespace) -> int:
    result = list_ptrs(index, args.rva, limit=args.limit)
    if args.json:
        _json(result)
    else:
        render_ptrs(result)
    return 0


def cmd_read(index: Index, args: argparse.Namespace) -> int:
    result = read_bytes(index, args.rva, args.length)
    if args.json:
        _json(result)
    else:
        render_read(result)
    return 0


def cmd_scan(index: Index, args: argparse.Namespace) -> int:
    result = scan(
        index,
        args.pattern,
        section=args.section,
        limit=args.limit,
        window=not args.no_window,
    )
    if args.json:
        _json(result)
    else:
        render_scan(result)
    return 0


def cmd_annotate(index: Index, args: argparse.Namespace) -> int:
    result = annotate(index, args.rva, args.name, kind=args.kind, note=args.note)
    if args.json:
        _json(result)
    else:
        print(
            f"annotated {result['rva']:08X} as {result['kind']} {result['name']!r}"
            + (f" ({result['note']})" if result["note"] else "")
        )
    return 0


def cmd_symbols(index: Index, args: argparse.Namespace) -> int:
    if args.action == "export":
        payload = export_symbols(index)
        text = json.dumps(payload, indent=1)
        if args.path and args.path != "-":
            Path(args.path).write_text(text + "\n", encoding="utf-8")
            print(f"{len(payload['annotations'])} annotations written to {args.path}")
        else:
            print(text)
        return 0
    raw = sys.stdin.read() if (not args.path or args.path == "-") else Path(args.path).read_text(
        encoding="utf-8"
    )
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid symbols JSON: {exc}") from exc
    result = import_symbols(index, payload, replace=args.replace)
    if args.json:
        _json(result)
    else:
        print(
            f"imported {result['imported']} annotations"
            + (" (replaced existing)" if result["replaced"] else "")
            + f"; {result['total']} total"
        )
    return 0


def cmd_diff(options: dict[str, str | None], args: argparse.Namespace) -> int:
    report = diff_indexes(args.db_a, args.db_b, limit=args.limit, slots_path=options.get("slots"))
    if args.json:
        _json(report)
    else:
        print(render_diff(report))
    return 0


def cmd_groups(index: Index, args: argparse.Namespace) -> int:
    result = groups(
        index,
        args.pattern,
        limit=args.limit,
        show_unref=args.show_unref,
        include_text=args.all,
    )
    if args.json:
        _json(result)
    else:
        render_groups(result)
    return 0


def cmd_memory_audit(index: Index, args: argparse.Namespace) -> int:
    report = audit(
        index,
        args.headers or [],
        args.function,
        profile=args.profile,
        apis=args.api,
    )
    if args.ghidra_home:
        from .memory_ghidra import enrich

        project_dir = args.ghidra_project_dir or index.db_path.parent / "ghidra-projects"
        enrich(index, report, args.ghidra_home, project_dir)
    if args.json:
        _json(report)
    else:
        print_report(report)
    return 0


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remap",
        description="Static index and query toolkit for x64 PE images (read-only).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  remap index target.exe\n"
            "  remap --db target.remap.sqlite stats\n"
            "  remap strings 'pattern' --limit 20\n"
            "  remap scan '48 8B 05 ?? ?? ?? ??'\n"
            "  remap trace 0x1234 --value rcx\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"remap {__version__}")
    parser.add_argument("--db", help="index path (also: REMAP_DB)")
    parser.add_argument("--pe", help="override the recorded PE image path")
    parser.add_argument("--slots", help="slot profile JSON for dispatch candidates")
    parser.add_argument("--guids", help="GUID profile JSON")
    parser.add_argument("--profile", help="named-globals profile JSON (used by --refs-global)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("index", help="build a SQLite index from a PE image")
    p.add_argument("pe_path", help="path to the PE image")
    p.add_argument("-o", "--out", help="output .sqlite path (default: <stem>.remap.sqlite)")
    p.add_argument("--no-hash", action="store_true", help="skip the SHA-256 of the image")
    p.add_argument("--quiet", action="store_true", help="only print the output path")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_index, needs_index=False)

    p = sub.add_parser("stats", help="index counts, sections and dispatch histogram")
    p.add_argument("--top", type=int, default=12)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_stats)

    p = sub.add_parser("sections", help="section table")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_sections)

    p = sub.add_parser("meta", help="index metadata as JSON")
    p.set_defaults(handler=cmd_meta)

    p = sub.add_parser("strings", help="regex over indexed strings with referencing functions")
    p.add_argument("pattern")
    p.add_argument("--limit", type=int, default=60)
    p.add_argument("--all", action="store_true", help="include code-section string noise")
    p.add_argument("--section")
    p.add_argument("--no-refs", action="store_true")
    p.add_argument("--by-refs", action="store_true", help="sort by number of referencing functions")
    p.add_argument("-i", "--ignore-case", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_strings)

    p = sub.add_parser("imports", help="imports and their callers (IAT and thunk)")
    p.add_argument("spec", nargs="?", help="dll or dll/function substring")
    p.add_argument("--sites", action="store_true", help="show exact call/jump sites")
    p.add_argument("--limit", type=int, default=500)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_imports)

    p = sub.add_parser("exports", help="exports")
    p.add_argument("spec", nargs="?")
    p.add_argument("--limit", type=int, default=500)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_exports)

    p = sub.add_parser("func", help="one function: callers, callees, strings, imports")
    p.add_argument("rva", type=_parse_int)
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_func)

    p = sub.add_parser("disasm", help="annotated disassembly")
    p.add_argument("rva", type=_parse_int)
    p.add_argument("--end", type=_parse_int)
    p.add_argument("--lines", type=int, default=40)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_disasm)

    p = sub.add_parser("callgraph", help="callers/callees from function ranges and rel32 calls")
    p.add_argument("rva", type=_parse_int)
    p.add_argument("--depth", type=int, default=2)
    p.add_argument("--direction", choices=("callers", "callees", "both"), default="both")
    p.add_argument("--max-nodes", type=int, default=200)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_callgraph)

    p = sub.add_parser("vcalls", help="indirect dispatch histogram, sites, or one function")
    p.add_argument("--offset", type=_parse_int)
    p.add_argument("--func", type=_parse_int)
    p.add_argument("--top", type=int, default=40)
    p.add_argument("--limit", type=int, default=80)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_vcalls)

    p = sub.add_parser("vtable", help="code-pointer table at or containing an RVA")
    p.add_argument("rva", type=_parse_int)
    p.add_argument("--limit", type=int, default=96)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_vtable)

    p = sub.add_parser("xrefs", help="all indexed xrefs to an RVA")
    p.add_argument("rva", type=_parse_int)
    p.add_argument("--limit", type=int, default=80)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_xrefs)

    p = sub.add_parser("refs", help="RIP-relative refs to an arbitrary RVA (globals, tables)")
    p.add_argument("rva", type=_parse_int)
    p.add_argument("--limit", type=int, default=60)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_refs)

    p = sub.add_parser("window", help="instruction window around an RVA")
    p.add_argument("rva", type=_parse_int)
    p.add_argument("--before", type=int, default=8)
    p.add_argument("--after", type=int, default=2)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_window)

    p = sub.add_parser("callsites", help="indirect call sites for an offset with argument windows")
    p.add_argument("offset", type=_parse_int)
    p.add_argument("--window", type=int, default=8)
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--func", type=_parse_int)
    p.add_argument(
        "--refs-global",
        action="append",
        default=[],
        help="only windows referencing this global RVA or profile name (repeatable)",
    )
    p.add_argument(
        "--require-guid", action="store_true", help="only windows with a GUID-shaped RIP target"
    )
    p.add_argument("--summary", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_callsites)

    p = sub.add_parser("trace", help="backward value provenance through direct CFG and callers")
    p.add_argument("rva", type=_parse_int)
    p.add_argument(
        "--value",
        default="rcx",
        help="register, [rsp+0xNN], [rbp+0xNN], stack5, or mem:0xRVA",
    )
    p.add_argument("--max-depth", type=int, default=8)
    p.add_argument("--max-nodes", type=int, default=120)
    p.add_argument("--max-callers", type=int, default=8)
    p.add_argument("--max-writers", type=int, default=8)
    p.add_argument("--max-alternatives", type=int, default=6)
    p.add_argument("--max-lines", type=int, default=160)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_trace)

    p = sub.add_parser("ptrs", help="absolute qwords pointing at one or more RVAs")
    p.add_argument("rva", nargs="+", type=_parse_int)
    p.add_argument("--limit", type=int, default=30)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_ptrs)

    p = sub.add_parser("read", help="hexdump an RVA range")
    p.add_argument("rva", type=_parse_int)
    p.add_argument("--len", dest="length", type=int, default=128)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_read)

    p = sub.add_parser("scan", help="masked AOB byte-pattern scan")
    p.add_argument("pattern", help='e.g. "48 8B 05 ?? ?? ?? ??"')
    p.add_argument("--section")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--no-window", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_scan)

    p = sub.add_parser("annotate", help="persist a function/global/table label")
    p.add_argument("rva", type=_parse_int)
    p.add_argument("name")
    p.add_argument("--kind", choices=("func", "global", "vtable", "import", "string", "other"))
    p.add_argument("--note", default="")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_annotate)

    p = sub.add_parser("symbols", help="export or import annotations as JSON")
    p.add_argument("action", choices=("export", "import"))
    p.add_argument("path", nargs="?", help="file path, or - for stdin/stdout")
    p.add_argument("--replace", action="store_true", help="replace all annotations on import")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_symbols)

    p = sub.add_parser("diff", help="compare two indexed PE builds")
    p.add_argument("db_a")
    p.add_argument("db_b")
    p.add_argument("--limit", type=int, default=40)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_diff, needs_index=False)

    p = sub.add_parser("groups", help="group matching strings by registrar function")
    p.add_argument("--pattern", required=True, help="regex over indexed string text")
    p.add_argument("--limit", type=int, default=40)
    p.add_argument("--show-unref", action="store_true")
    p.add_argument("--all", action="store_true", help="include code-section string noise")
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_groups)

    p = sub.add_parser(
        "memory-audit", help="header-driven API call and argument audit for selected functions"
    )
    p.add_argument(
        "--function",
        type=_parse_int,
        action="append",
        required=True,
        help="exact function entry RVA (repeatable)",
    )
    p.add_argument(
        "--headers",
        action="append",
        default=[],
        help="header file or directory (repeatable)",
    )
    p.add_argument("--api-profile", dest="profile", help="JSON profile with extra prototypes, flags, operations")
    p.add_argument("--api", action="append", default=[], help="restrict to these API names")
    p.add_argument("--ghidra-home", type=Path, help="optional Ghidra install for p-code origins")
    p.add_argument("--ghidra-project-dir", type=Path)
    p.add_argument("--json", action="store_true")
    p.set_defaults(handler=cmd_memory_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    argv = list(sys.argv[1:] if argv is None else argv)
    options, remaining = extract_globals(argv)
    parser = build_parser()
    args = parser.parse_args(remaining)
    try:
        if not getattr(args, "needs_index", True):
            return int(args.handler(options, args) or 0)
        index = open_index(options)
        try:
            return int(args.handler(index, args) or 0)
        finally:
            index.close()
    except (FileNotFoundError, ValueError, PatternError, RuntimeError) as exc:
        eprint(f"remap: error: {exc}")
        return 2
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
