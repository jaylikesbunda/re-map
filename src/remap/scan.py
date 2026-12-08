"""Masked byte-pattern (AOB) scanning mapped back to functions.

Pattern syntax is IDA-style: hexadecimal bytes separated by spaces, with
``??`` or ``?`` as a single-byte wildcard.  Contiguous hex is accepted too::

    48 8B 05 ?? ?? ?? ??
    488B05????????
    48 8b 05 ? ? ? ?

Matches are reported with the exact RVA, PE section, containing function and
an instruction window when the bytes happen to start on an instruction
boundary.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterator

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

from .db import Index

_HEX = set("0123456789abcdefABCDEF")


class PatternError(ValueError):
    """Raised for malformed byte patterns."""


def parse_pattern(text: str) -> tuple[list[int | None], str]:
    """Return ``(values, normalized)`` where ``None`` marks a wildcard byte."""
    if not text or not text.strip():
        raise PatternError("empty pattern")
    cleaned = text.strip().lower()
    cleaned = cleaned.replace("\\x", "").replace("0x", "")
    cleaned = cleaned.replace(",", " ").replace("-", " ")
    cleaned = "".join(cleaned.split())
    if not cleaned:
        raise PatternError("pattern has no bytes")
    if not re.fullmatch(r"[0-9a-f?*]+", cleaned):
        raise PatternError(f"unsupported characters in pattern {text!r}")
    if len(cleaned) % 2:
        raise PatternError(f"odd-length hex pattern {text!r}")
    values: list[int | None] = []
    for index in range(0, len(cleaned), 2):
        pair = cleaned[index : index + 2]
        if pair[0] in "?*" or pair[1] in "?*":
            values.append(None)
        else:
            values.append(int(pair, 16))
    if not values:
        raise PatternError("pattern has no bytes")
    if all(value is None for value in values):
        raise PatternError("pattern must contain at least one fixed byte")
    if len(values) > 4096:
        raise PatternError("pattern is longer than 4096 bytes")
    normalized = " ".join("??" if value is None else f"{value:02X}" for value in values)
    return values, normalized


def find_matches(data: bytes, values: list[int | None], limit: int | None = None) -> Iterator[int]:
    """Yield offsets of ``values`` in ``data`` (wildcards match any byte)."""
    length = len(values)
    if length == 0 or length > len(data):
        return
    anchor_index = next(index for index, value in enumerate(values) if value is not None)
    anchor = bytes([values[anchor_index]])  # type: ignore[arg-type]
    fixed = [(index, value) for index, value in enumerate(values) if value is not None]
    start = 0
    found = 0
    while True:
        position = data.find(anchor, start)
        if position < 0:
            return
        candidate = position - anchor_index
        start = position + 1
        if candidate < 0 or candidate + length > len(data):
            continue
        ok = True
        for index, value in fixed:
            if data[candidate + index] != value:
                ok = False
                break
        if ok:
            yield candidate
            found += 1
            if limit is not None and found >= limit:
                return


def _is_code(section: dict[str, Any]) -> bool:
    return bool(section.get("code")) or section["name"].lower() in {
        ".text",
        ".code",
        "text",
        "code",
    }


def instruction_window(ix: Index, rva: int, before: int = 2, after: int = 3) -> list[dict[str, Any]]:
    """Small annotated window around ``rva``; returns dicts, marker on target."""
    section = ix.section_of(rva)
    if not section:
        return []
    func = ix.func_of(rva)
    func_end = ix.func_end(func) if func else 0
    window_start = rva - 24
    if func and func <= rva:
        window_start = func
    window_start = max(int(section["va"]), min(window_start, rva))
    if rva - window_start > 0x20000:
        window_start = rva - 32
    data = ix.read_rva(window_start, min(0x20000, rva - window_start + 64))
    if not data:
        return []
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    instructions = []
    target_index = -1
    for insn in engine.disasm(data, ix.image_base + window_start):
        item_rva = insn.address - ix.image_base
        if func_end and item_rva >= func_end and item_rva != rva:
            break
        instructions.append(
            {
                "rva": item_rva,
                "bytes": insn.bytes.hex(),
                "text": f"{insn.mnemonic} {insn.op_str}".strip(),
            }
        )
        if item_rva <= rva < item_rva + insn.size:
            target_index = len(instructions) - 1
        if item_rva > rva + 48:
            break
    if not instructions:
        return []
    if target_index < 0:
        target_index = min(range(len(instructions)), key=lambda i: abs(instructions[i]["rva"] - rva))
    low = max(0, target_index - before)
    high = min(len(instructions), target_index + after + 1)
    out = []
    for index in range(low, high):
        item = dict(instructions[index])
        item["target"] = index == target_index
        out.append(item)
    return out


def scan(
    ix: Index,
    pattern: str,
    *,
    section: str | None = None,
    limit: int = 50,
    pe_path: str | Path | None = None,
    window: bool = True,
) -> dict[str, Any]:
    """Scan the PE image for ``pattern`` and map hits to functions."""
    values, normalized = parse_pattern(pattern)
    path = Path(pe_path).expanduser() if pe_path else ix.require_pe()
    if not path.is_file():
        raise FileNotFoundError(f"PE image not available: {path}")
    blob = path.read_bytes()

    sections = [
        s
        for s in ix.sections
        if s["raw_size"] > 0 and (section is None or s["name"] == section)
    ]
    if section and not sections:
        raise ValueError(f"no such section: {section}")
    limit = max(1, min(int(limit or 50), 1000))

    matches: list[dict[str, Any]] = []
    scanned = 0
    truncated = False
    for sec in sections:
        start = int(sec["raw_ptr"])
        size = min(int(sec["vsize"]) if sec["vsize"] else int(sec["raw_size"]), int(sec["raw_size"]))
        raw = blob[start : start + size]
        scanned += len(raw)
        for offset in find_matches(raw, values):
            if len(matches) >= limit:
                truncated = True
                break
            rva = int(sec["va"]) + offset
            func = ix.func_of(rva)
            annotation = ix.annotations.get(func) if func else None
            item: dict[str, Any] = {
                "rva": rva,
                "virtual_address": ix.image_base + rva if ix.image_base else None,
                "file_offset": start + offset,
                "section": sec["name"],
                "bytes": raw[offset : offset + len(values)].hex(" "),
                "function": func or None,
                "function_label": ix.func_label(func) if func else None,
                "annotation": annotation,
            }
            if window:
                item["window"] = instruction_window(ix, rva) if _is_code(sec) else []
            matches.append(item)
        if len(matches) >= limit:
            truncated = len(matches) >= limit
            break

    return {
        "pattern": normalized,
        "length": len(values),
        "pe": str(path),
        "section": section,
        "scanned_bytes": scanned,
        "matches": matches,
        "returned": len(matches),
        "truncated": truncated,
    }
