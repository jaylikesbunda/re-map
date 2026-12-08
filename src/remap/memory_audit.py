"""Header-driven API call and argument audit for x64 PE images.

Given one or more C/C++ headers (or a JSON profile), this module collects
function prototypes and integer constants, then walks selected functions and
reports API call sites with the best-effort value of every argument.

It is intentionally generic: nothing here knows about a particular engine,
platform SDK or title.  Point ``--headers`` at any directory containing the
declarations you care about; only imported APIs with a parsed prototype are
audited.

Evidence model
--------------
* Arguments are traced only inside each decoded basic block.
* Values are ``constant``, ``global``/``address``, or unknown (``None``).
* Calls clobber volatile registers; the fifth argument is tracked at
  ``[rsp+0x20]`` in the caller frame.
* Indirect calls that are not import thunks are reported as unresolved.
* Shared writable globals cover direct RIP-relative references in the
  selected functions only; alias exclusion is not proven.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

from capstone import (
    CS_AC_READ,
    CS_AC_WRITE,
    CS_ARCH_X86,
    CS_GRP_BRANCH_RELATIVE,
    CS_GRP_CALL,
    CS_GRP_INT,
    CS_GRP_IRET,
    CS_GRP_JUMP,
    CS_GRP_RET,
    CS_MODE_64,
    Cs,
)
from capstone.x86_const import (
    X86_INS_CALL,
    X86_INS_JMP,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_RIP,
    X86_REG_RSP,
)

ARG_REGISTERS = ("rcx", "rdx", "r8", "r9")
VOLATILE = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}

REGISTER_NAMES = {
    name: family[0]
    for family in (
        ("rax", "eax", "ax", "al", "ah"),
        ("rbx", "ebx", "bx", "bl", "bh"),
        ("rcx", "ecx", "cx", "cl", "ch"),
        ("rdx", "edx", "dx", "dl", "dh"),
        ("rsi", "esi", "si", "sil"),
        ("rdi", "edi", "di", "dil"),
        ("rbp", "ebp", "bp", "bpl"),
        ("rsp", "esp", "sp", "spl"),
        *((f"r{i}", f"r{i}d", f"r{i}w", f"r{i}b") for i in range(8, 16)),
    )
    for name in family
}
POINTER_TYPES = {
    "pvoid", "void*", "handle", "hmodule", "hprocess", "hthread", "hwnd",
    "lpvoid", "lpcvoid", "pv", "char*", "wchar_t*", "uintptr_t", "intptr_t",
    "size_t", "uint64_t", "int64_t", "ulong_ptr", "long_ptr", "pointer",
}
TYPE_WIDTHS = {
    "char": 1, "int8_t": 1, "uint8_t": 1, "unsigned char": 1, "signed char": 1,
    "bool": 1, "boolean": 1, "byte": 1, "u8": 1,
    "short": 2, "unsigned short": 2, "int16_t": 2, "uint16_t": 2, "word": 2,
    "int": 4, "unsigned": 4, "unsigned int": 4, "long": 4, "unsigned long": 4,
    "dword": 4, "uint": 4, "uint32_t": 4, "int32_t": 4, "float": 4, "u32": 4,
    "long long": 8, "unsigned long long": 8, "__int64": 8, "unsigned __int64": 8,
    "double": 8, "size_t": 8, "ssize_t": 8, "uintptr_t": 8, "intptr_t": 8,
    "uint64_t": 8, "int64_t": 8, "qword": 8, "u64": 8, "pointer": 8,
}
TYPE_MACROS = {
    "_in_", "_out_", "_inout_", "_in_opt_", "_out_opt_", "_inout_opt_",
    "_in_z_", "_out_z_", "in", "out", "inout", "optional", "const", "volatile",
    "struct", "enum", "union", "register", "winapi", "__stdcall", "__cdecl",
    "__fastcall", "api_entry", "sal_in", "sal_out", "notnull", "nullable",
}
COMMENT_RE = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
DEFINE_RE = re.compile(
    r"(?m)^\s*#\s*define\s+([A-Za-z_]\w*)\s+\(?\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\)?\s*$"
)
ENUM_RE = re.compile(r"\benum\b[^{]*\{(.*?)\}", re.S)
ENUM_ENTRY_RE = re.compile(r"([A-Za-z_]\w*)\s*(?:=\s*(0x[0-9A-Fa-f]+|\d+))?")
IDENT_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def _strip_comments(text: str) -> str:
    return COMMENT_RE.sub(" ", text)


def _split_params(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    current = []
    for char in text:
        if char in "([<":
            depth += 1
        elif char in ")]>":
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    if "".join(current).strip():
        parts.append("".join(current))
    return parts


def _clean_type(text: str) -> str:
    text = text.replace("&", " * ")
    text = re.sub(r"\[[^\]]*\]", " * ", text)
    text = re.sub(r"\s*\*\s*", " * ", text)
    tokens = [token for token in re.split(r"\s+", text) if token]
    tokens = [token for token in tokens if token.lower() not in TYPE_MACROS]
    return " ".join(tokens).strip()


def _type_width(c_type: str) -> int:
    if "*" in c_type:
        return 8
    lowered = c_type.lower().strip()
    if lowered in POINTER_TYPES:
        return 8
    if lowered in TYPE_WIDTHS:
        return TYPE_WIDTHS[lowered]
    if lowered.startswith("unsigned "):
        return _type_width(lowered[9:])
    return 8


def _parse_parameter(raw: str) -> dict[str, Any] | None:
    text = raw.strip()
    if not text or text == "void":
        return None
    text = re.sub(r"\s*=.*$", "", text)
    text = _clean_type(text)
    if not text:
        return None
    tokens = text.split()
    if tokens[-1] == "*":
        return {"name": "", "type": " ".join(tokens), "width": 8}
    if len(tokens) == 1:
        return {"name": "", "type": tokens[0], "width": _type_width(tokens[0])}
    name = tokens[-1]
    c_type = " ".join(tokens[:-1])
    if not c_type:
        c_type = tokens[0]
        name = tokens[-1]
    return {"name": name, "type": c_type, "width": _type_width(c_type)}


def _parse_prototype(text: str, start: int, end: int) -> dict[str, Any] | None:
    params_text = text[start + 1 : end]
    tail = text[end + 1 : end + 80]
    if not re.match(r"\s*(?:;|\{)", tail):
        return None
    params = []
    for raw in _split_params(params_text):
        parsed = _parse_parameter(raw)
        if parsed:
            params.append(parsed)
    if len(params) > 24:
        return None
    return {"parameters": params}


def read_headers(paths: Iterable[str | Path], *, max_files: int = 4000) -> dict[str, Any]:
    """Parse prototypes and integer constants from headers."""
    files: list[Path] = []
    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_dir():
            files.extend(sorted(path.rglob("*.h")))
            files.extend(sorted(path.rglob("*.hpp")))
            if not files:
                files.extend(sorted(path.rglob("*.hxx")))
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"header path not found: {path}")
    if not files:
        raise ValueError("no header files found")
    if len(files) > max_files:
        files = files[:max_files]

    signatures: dict[str, dict[str, Any]] = {}
    flags: dict[int, list[str]] = defaultdict(list)
    sources = []
    for path in files:
        try:
            raw = path.read_bytes()
            text = _strip_comments(raw.decode("utf-8-sig", "replace"))
        except OSError:
            continue
        sources.append(
            {"path": str(path.resolve()), "sha256": hashlib.sha256(raw).hexdigest()}
        )
        for match in DEFINE_RE.finditer(text):
            name, value = match.group(1), int(match.group(2), 0)
            if name not in flags[value]:
                flags[value].append(name)
        for block in ENUM_RE.finditer(text):
            for entry in ENUM_ENTRY_RE.finditer(block.group(1)):
                name, value = entry.group(1), entry.group(2)
                if value:
                    number = int(value, 0)
                    if name not in flags[number]:
                        flags[number].append(name)
        for match in IDENT_RE.finditer(text):
            name = match.group(1)
            if name.lower() in TYPE_MACROS or name in {"if", "while", "for", "switch", "sizeof"}:
                continue
            open_paren = match.end() - 1
            depth = 1
            position = open_paren + 1
            while position < len(text) and depth:
                if text[position] == "(":
                    depth += 1
                elif text[position] == ")":
                    depth -= 1
                position += 1
            if depth:
                continue
            close_paren = position - 1
            prefix = text[max(0, match.start() - 160) : match.start()]
            prefix = prefix.split(";")[-1].split("}")[-1].strip()
            if not prefix or re.search(r"\b(?:return|if|while|for|switch)\b\s*$", prefix):
                continue
            return_type = _clean_type(prefix.split("(")[-1])
            if not return_type or return_type in {"."}:
                continue
            prototype = _parse_prototype(text, open_paren, close_paren)
            if prototype is None:
                continue
            signature = {
                "name": name,
                "return_type": return_type,
                "parameters": prototype["parameters"],
            }
            current = signatures.get(name)
            if current is None or len(signature["parameters"]) > len(current["parameters"]):
                signatures[name] = signature
    return {
        "signatures": signatures,
        "flags": {value: names[:4] for value, names in flags.items()},
        "sources": sources,
    }


def load_profile(path: str | Path | None) -> dict[str, Any]:
    if not path:
        return {}
    raw = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("profile must be a JSON object")
    return raw


def merge_profile(base: dict[str, Any], profile: dict[str, Any]) -> dict[str, Any]:
    signatures = dict(base["signatures"])
    for name, signature in (profile.get("apis") or {}).items():
        params = signature.get("parameters") or []
        signatures[name] = {
            "name": name,
            "return_type": signature.get("return_type", "void"),
            "parameters": [
                {
                    "name": item.get("name", ""),
                    "type": item.get("type", "void *"),
                    "width": int(item.get("width") or _type_width(item.get("type", "void *"))),
                }
                for item in params
            ],
        }
    flags = dict(base["flags"])
    for key, value in (profile.get("flags") or {}).items():
        number = int(key, 0) if isinstance(key, str) else int(key)
        flags[number] = value if isinstance(value, list) else [str(value)]
    return {
        "signatures": signatures,
        "flags": flags,
        "sources": list(base["sources"]),
        "operations": profile.get("operations") or {},
    }


# ---------------------------------------------------------------------------
# intraprocedural value tracking
# ---------------------------------------------------------------------------


def _register(ins, reg) -> str:
    return REGISTER_NAMES.get(ins.reg_name(reg), ins.reg_name(reg))


def _rip_address(ins, op):
    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP and not op.mem.segment:
        return ins.address + ins.size + op.mem.disp
    return None


def _narrow(value: dict[str, Any] | None, width: int):
    if value is None:
        return None
    if value["kind"] == "constant":
        return {**value, "value": int(value["value"]) & ((1 << (width * 8)) - 1)}
    return value if width >= int(value.get("width", 8)) else None


def _source_value(ins, op, facts):
    if op.type == X86_OP_IMM:
        return {"kind": "constant", "value": int(op.imm), "source_rva": ins.address}
    if op.type == X86_OP_REG:
        return _narrow(facts.get(_register(ins, op.reg)), int(op.size))
    target = _rip_address(ins, op)
    if target is not None and ins.mnemonic == "mov":
        return {
            "kind": "global",
            "rva": target,
            "width": int(op.size),
            "source_rva": ins.address,
        }
    return None


def _transfer(ins, facts):
    operands = ins.operands
    _read, written = ins.regs_access()
    dest = operands[0] if operands else None
    new_value = None
    if len(operands) == 2:
        src = operands[1]
        if ins.mnemonic == "mov":
            new_value = _source_value(ins, src, facts)
        elif ins.mnemonic == "lea" and (address := _rip_address(ins, src)) is not None:
            new_value = {
                "kind": "address",
                "rva": address,
                "width": 8,
                "source_rva": ins.address,
            }
        elif (
            ins.mnemonic == "xor"
            and dest.type == src.type == X86_OP_REG
            and dest.reg == src.reg
        ):
            new_value = {"kind": "constant", "value": 0, "source_rva": ins.address}

    for reg in written:
        key = _register(ins, reg)
        facts.pop(key, None)
        if key == "rsp":
            facts.pop("stack5", None)
    for op in operands:
        if op.type == X86_OP_MEM and op.access & CS_AC_WRITE:
            on_stack = op.mem.base == X86_REG_RSP and not op.mem.index and not op.mem.segment
            if not on_stack or (op.mem.disp < 0x28 and op.mem.disp + op.size > 0x20):
                facts.pop("stack5", None)
    if ins.mnemonic in {"movsb", "movsw", "movsd", "movsq", "stosb", "stosw", "stosd", "stosq"}:
        facts.pop("stack5", None)
    if (
        dest is not None
        and dest.type == X86_OP_MEM
        and dest.mem.base == X86_REG_RSP
        and not dest.mem.index
        and not dest.mem.segment
        and dest.mem.disp == 0x20
        and dest.size >= 4
        and ins.mnemonic == "mov"
    ):
        facts["stack5"] = (_narrow(new_value, dest.size), dest.size)
    if dest is not None and dest.type == X86_OP_REG and dest.size >= 4:
        key = _register(ins, dest.reg)
        value = _narrow(new_value, dest.size)
        if key is not None and value is not None:
            facts[key] = value


def _call_arguments(signature, facts, tail_call: bool) -> list[dict[str, Any]]:
    arguments = []
    for index, param in enumerate(signature["parameters"]):
        width = int(param.get("width") or _type_width(param.get("type", "void *")))
        value = None
        if index < len(ARG_REGISTERS):
            value = _narrow(facts.get(ARG_REGISTERS[index]), width)
        elif index == 4 and not tail_call and "stack5" in facts:
            saved, saved_width = facts["stack5"]
            if saved_width >= width:
                value = _narrow(saved, width)
        arguments.append({**param, "value": value})
    return arguments


def _block_boundaries(ins):
    groups = set(ins.groups)
    branching = groups.intersection({CS_GRP_JUMP, CS_GRP_BRANCH_RELATIVE})
    terminator = groups.intersection({CS_GRP_RET, CS_GRP_IRET, CS_GRP_INT}) or ins.mnemonic == "ud2"
    if CS_GRP_CALL in groups or not (branching or terminator):
        return ()
    next_address = ins.address + ins.size
    if branching and ins.operands and ins.operands[0].type == X86_OP_IMM:
        return ins.operands[0].imm, next_address
    return (next_address,)


def _identify_import_sites(remap, signatures, selected):
    sites = defaultdict(list)
    for imp in remap.imports:
        name = imp["name"]
        if name not in signatures:
            continue
        _direct, via, _thunks = remap.import_callers(int(imp["iat_rva"]))
        for row in _direct:
            if int(row["func"]) in selected:
                sites[int(row["frm"])].append((imp, "iat", int(imp["iat_rva"])))
        for row in via:
            if int(row["func"]) in selected:
                sites[int(row["frm"])].append((imp, "thunk", int(row["to_"])))
    return sites


def _scan_function(
    remap,
    engine,
    start: int,
    end: int,
    imports,
    iat_targets,
    signatures,
    flags,
    operations,
):
    code = remap.read_rva(start, end - start)
    instructions = list(engine.disasm(code, start))
    leaders = {start}
    computed_jump = False
    for ins in instructions:
        leaders.update(_block_boundaries(ins))
        if ins.id == X86_INS_JMP and ins.operands and ins.operands[0].type != X86_OP_IMM:
            computed_jump |= _rip_address(ins, ins.operands[0]) not in iat_targets
    facts: dict[str, Any] = {}
    events, references, unresolved = [], [], []
    slots = {
        int(row["frm"]): int(row["off"])
        for row in remap.conn.execute("SELECT frm,off FROM vcalls WHERE func=?", (start,))
    }

    for ins in instructions:
        if ins.address in leaders:
            facts.clear()
        for op in ins.operands:
            target = _rip_address(ins, op)
            section = remap.section_of(target) if target is not None else None
            if section and int(section.get("chars", 0)) & 0x80000000:
                access = (
                    "address"
                    if ins.mnemonic == "lea"
                    else "read-write"
                    if op.access == (CS_AC_READ | CS_AC_WRITE)
                    else "write"
                    if op.access & CS_AC_WRITE
                    else "read"
                    if op.access & CS_AC_READ
                    else "unknown"
                )
                references.append(
                    {
                        "rva": target,
                        "function": start,
                        "site": ins.address,
                        "instruction": f"{ins.mnemonic} {ins.op_str}".strip(),
                        "access": access,
                    }
                )
        if ins.id in {X86_INS_CALL, X86_INS_JMP} and len(ins.operands) == 1:
            op = ins.operands[0]
            targets = {
                "iat": _rip_address(ins, op),
                "thunk": int(op.imm) if op.type == X86_OP_IMM else None,
            }
            matched = False
            for imp, kind, target in imports.get(ins.address, ()):
                if targets[kind] != target:
                    continue
                name = imp["name"]
                signature = signatures[name]
                arguments = _call_arguments(signature, facts, ins.id == X86_INS_JMP)
                constant_flags: dict[str, list[str]] = {}
                for argument in arguments:
                    value = argument["value"]
                    if value and value["kind"] == "constant":
                        names = flags.get(int(value["value"]))
                        if names:
                            constant_flags[argument["name"] or "?"] = list(names)
                operation = operations.get(name)
                if not operation:
                    lowered = name.lower()
                    if any(word in lowered for word in ("alloc", "create", "open", "map")):
                        operation = "acquire"
                    elif any(word in lowered for word in ("free", "release", "close", "destroy", "unmap")):
                        operation = "release"
                    else:
                        operation = "call"
                events.append(
                    {
                        "function": start,
                        "site": ins.address,
                        "api": name,
                        "dll": imp["dll"],
                        "target_kind": kind,
                        "target": int(target),
                        "iat_rva": int(imp["iat_rva"]),
                        "operation": operation,
                        "arguments": arguments,
                        "flags": constant_flags,
                    }
                )
                matched = True
                break
            if not matched and op.type != X86_OP_IMM and targets["iat"] not in iat_targets:
                slot = slots.get(ins.address)
                unresolved.append(
                    {
                        "site": ins.address,
                        "instruction": f"{ins.mnemonic} {ins.op_str}".strip(),
                        "slot": slot,
                        "candidates": remap.slot_label(slot) if slot is not None else None,
                    }
                )
            for volatile in VOLATILE:
                facts.pop(volatile, None)
            facts.pop("stack5", None)
            continue
        if not computed_jump:
            _transfer(ins, facts)

    decoded = sum(ins.size for ins in instructions)
    indexed = {site for site in imports if start <= site < end}
    return (
        {
            "entry": start,
            "end": end,
            "label": remap.func_label(start),
            "decoded_bytes": decoded,
            "events": events,
            "unverified_indexed_sites": sorted(indexed - {event["site"] for event in events}),
            "indirect_sites": unresolved,
            "argument_trace_suppressed": computed_jump,
        },
        references,
    )


def audit(
    remap,
    headers: Iterable[str | Path] | None,
    functions: Iterable[int],
    *,
    profile: str | Path | None = None,
    apis: Iterable[str] | None = None,
) -> dict[str, Any]:
    selected = {}
    for rva in functions:
        end = remap.func_end(int(rva))
        if not end:
            raise ValueError(f"0x{int(rva):08X} is not an exact function entry")
        selected[int(rva)] = end
    if not selected:
        raise ValueError("no functions selected")

    base = read_headers(headers or []) if headers else {
        "signatures": {}, "flags": {}, "sources": []
    }
    loaded_profile = load_profile(profile)
    merged = merge_profile(base, loaded_profile)
    signatures = merged["signatures"]
    flags = merged["flags"]
    operations = merged["operations"]

    allowed = {name for name in (apis or []) if name}
    if allowed:
        signatures = {name: sig for name, sig in signatures.items() if name in allowed}
    imported_names = {imp["name"] for imp in remap.imports if imp["name"]}
    signatures = {name: sig for name, sig in signatures.items() if name in imported_names}
    if not signatures:
        raise ValueError(
            "no auditable prototypes: pass --headers or a --profile whose APIs are "
            "imported by this image"
        )

    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    imports = _identify_import_sites(remap, signatures, set(selected))
    iat_targets = {int(imp["iat_rva"]) for imp in remap.imports}

    function_rows = []
    globals_: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for start, end in sorted(selected.items()):
        row, references = _scan_function(
            remap, engine, start, end, imports, iat_targets, signatures, flags, operations
        )
        function_rows.append(row)
        for reference in references:
            globals_[reference["rva"]].append(reference)
    shared = [
        {"rva": rva, "references": refs}
        for rva, refs in sorted(globals_.items())
        if len({ref["function"] for ref in refs}) > 1
    ]
    return {
        "schema": 1,
        "mode": "static-observations",
        "pe": str(getattr(remap, "pe_path", "") or ""),
        "sha256": remap.meta.get("sha256", ""),
        "image_base": remap.image_base,
        "headers": merged["sources"],
        "signature_count": len(signatures),
        "signatures": signatures,
        "flag_count": len(flags),
        "operations": operations,
        "functions": function_rows,
        "shared_writable_globals": shared,
        "limits": [
            "Arguments are traced only inside each decoded basic block.",
            "Shared globals cover direct RIP-relative references in the selected functions.",
            "Writer coverage, pointer aliases, runtime ordering and costs remain unproven.",
            "A prototype parsed from headers is an assumption; verify against the binary ABI.",
        ],
    }


def _hex_rva(rva: int) -> str:
    return f"0x{rva:08X}"


def _display_value(value: dict[str, Any] | None) -> str:
    if value is None:
        return "?"
    if value["kind"] == "constant":
        return hex(int(value["value"]))
    return f"{value['kind']}({_hex_rva(int(value['rva']))})"


def print_report(report: dict[str, Any]) -> None:
    sources = ", ".join(item["path"] for item in report["headers"][:3]) or "(profile)"
    print(f"Static API audit ({sources})")
    for function in report["functions"]:
        print(
            f"\n{_hex_rva(function['entry'])}..{_hex_rva(function['end'])} "
            f"({function['decoded_bytes']} bytes decoded) {function['label']}"
        )
        if function["argument_trace_suppressed"]:
            print("  argument tracing disabled: computed jump in function")
        for event in function["events"]:
            args = ", ".join(
                f"{argument['name'] or 'arg' + str(index)}={_display_value(argument['value'])}"
                for index, argument in enumerate(event["arguments"])
            )
            flags = ""
            if event["flags"]:
                flags = "  [" + ", ".join(
                    f"{name}={'/'.join(values[:2])}" for name, values in event["flags"].items()
                ) + "]"
            print(
                f"  {_hex_rva(event['site'])} {event['dll']}!{event['api']}"
                f"({args}) [{event['operation']}]{flags}"
            )
        for site in function["unverified_indexed_sites"]:
            print(f"  {_hex_rva(site)} indexed API site did not verify against the decode")
        for site in function["indirect_sites"]:
            label = f" ({site['candidates']})" if site["candidates"] else ""
            print(f"  {_hex_rva(site['site'])} unresolved {site['instruction']}{label}")
    if report["shared_writable_globals"]:
        print("\nWritable globals referenced by multiple selected functions")
        for item in report["shared_writable_globals"]:
            refs = ", ".join(
                f"{ref['access']}@{_hex_rva(ref['site'])}" for ref in item["references"]
            )
            print(f"  {_hex_rva(item['rva'])} {refs}")
    print("\n" + " ".join(report["limits"]))
