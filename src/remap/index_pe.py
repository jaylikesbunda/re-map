"""Generic x64 PE -> SQLite indexer.

Everything here treats the image as data.  The PE is never mapped, loaded or
executed.  The index is engine- and title-agnostic: functions come from the
exception directory (``.pdata``) when present and fall back to exports and the
entry point for images that carry little or no unwind metadata.

Tables
------
``funcs``            function ranges (``.pdata`` or synthetic anchors)
``imports``          IAT slots, DLL and symbol names
``exports``          export table
``strings``          ASCII/UTF-16 runs with RVAs
``xrefs``            validated RIP-relative references to strings/IAT/tables
``calls``            validated direct ``call``/``jmp rel32`` edges
``vcalls``           indirect ``call/jmp [reg+disp]`` dispatch sites
``vtables``          runs of code pointers (tables) with a classification
``vtable_entries``   entries of those tables
``rtti``             best-effort MSVC RTTI descriptors
``annotations``      user/agent labels (see :mod:`remap.db`)
"""

from __future__ import annotations

import bisect
import hashlib
import os
import re
import struct
import time
from pathlib import Path
from typing import Any, Callable

import pefile
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

from . import __version__
from .db import (
    SCHEMA_VERSION,
    connect_rw,
    default_db_path,
    read_annotations,
    set_meta,
)

try:  # numpy makes the displacement sweep dramatically faster
    import numpy as _np
except ImportError:  # pragma: no cover - exercised on minimal installs
    _np = None

MAX_STRING = 512
MAX_VTABLE_ENTRIES = 2048
MAX_FALLBACK_FUNCTIONS = 20_000
STRING_SKIP_SECTIONS = {".reloc", ".bss"}
CODE_SECTION_NAMES = {".text", ".code", "text", "code", ".init", ".plt"}

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
VCALL_RE = re.compile(
    rb"\xff([\x10-\x17\x50-\x57\x90-\x97\x60-\x67\xa0-\xa7])", re.DOTALL
)

SCN_CNT_CODE = 0x00000020
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_WRITE = 0x80000000


def _is_code(name: str, characteristics: int) -> bool:
    if characteristics & (SCN_CNT_CODE | SCN_MEM_EXECUTE):
        return True
    return name.lower() in CODE_SECTION_NAMES


class PEImage:
    """Minimal pefile wrapper with RVA helpers."""

    def __init__(self, path: str | Path):
        self.path = str(Path(path).expanduser().resolve())
        self.pe = pefile.PE(self.path, fast_load=True)
        self.data = self.pe.__data__
        self.image_base = int(self.pe.OPTIONAL_HEADER.ImageBase)
        self.entry_rva = int(self.pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        self.sections: list[dict[str, Any]] = []
        for section in self.pe.sections:
            name = section.Name.rstrip(b"\0").decode("latin-1")
            characteristics = int(section.Characteristics)
            self.sections.append(
                {
                    "name": name,
                    "va": int(section.VirtualAddress),
                    "vsize": int(section.Misc_VirtualSize),
                    "raw_ptr": int(section.PointerToRawData),
                    "raw_size": int(section.SizeOfRawData),
                    "chars": characteristics,
                    "code": 1 if _is_code(name, characteristics) else 0,
                }
            )
        self.by_name = {s["name"]: s for s in self.sections}
        self.dirs = {
            d.name: (int(d.VirtualAddress), int(d.Size))
            for d in self.pe.OPTIONAL_HEADER.DATA_DIRECTORY
            if d.VirtualAddress or d.Size
        }
        self.imports: list[dict[str, Any]] = []
        self.exports: list[dict[str, Any]] = []
        self.pdb = ""
        self._parse_imports()
        self._parse_exports()
        self._parse_debug()

    # -- directories -------------------------------------------------------
    def _parse_imports(self) -> None:
        try:
            self.pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
        except (AttributeError, ValueError, pefile.PEFormatError):
            return
        for entry in getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = entry.dll.decode("latin-1") if entry.dll else "?"
            for imp in entry.imports:
                name = imp.name.decode("latin-1") if imp.name else None
                self.imports.append(
                    {
                        "dll": dll,
                        "name": name,
                        "ordinal": None if name else int(imp.ordinal or 0),
                        "iat_va": int(imp.address),
                        "iat_rva": int(imp.address) - self.image_base,
                    }
                )

    def _parse_exports(self) -> None:
        try:
            self.pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
            )
        except (AttributeError, ValueError, pefile.PEFormatError):
            return
        export = getattr(self.pe, "DIRECTORY_ENTRY_EXPORT", None)
        if not export:
            return
        for symbol in export.symbols:
            name = symbol.name.decode("latin-1") if symbol.name else None
            self.exports.append(
                {
                    "name": name,
                    "rva": int(symbol.address),
                    "ordinal": int(symbol.ordinal),
                }
            )

    def _parse_debug(self) -> None:
        try:
            self.pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]]
            )
        except (AttributeError, ValueError, pefile.PEFormatError):
            return
        for debug in getattr(self.pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
            entry = getattr(debug, "entry", None)
            pdb = getattr(entry, "PdbFileName", None) if entry else None
            if pdb:
                self.pdb = pdb.decode("latin-1", "replace").rstrip("\0")

    # -- RVA helpers -------------------------------------------------------
    def section_of_rva(self, rva: int):
        for s in self.sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["raw_size"]):
                return s
        return None

    def rva_to_off(self, rva: int):
        for s in self.sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["raw_size"]):
                delta = rva - s["va"]
                return s["raw_ptr"] + delta if delta < s["raw_size"] else None
        return None

    def read_rva(self, rva: int, size: int) -> bytes:
        offset = self.rva_to_off(rva)
        return b"" if offset is None else self.data[offset : offset + size]

    def section_bytes(self, section: dict[str, Any]) -> tuple[bytes, int]:
        size = min(int(section["vsize"]), int(section["raw_size"]))
        start = int(section["raw_ptr"])
        return self.data[start : start + size], int(section["va"])

    def code_sections(self) -> list[dict[str, Any]]:
        return [s for s in self.sections if s["code"] and s["raw_size"] > 0]


# ---------------------------------------------------------------------------
# functions
# ---------------------------------------------------------------------------


def parse_runtime_functions(pe: PEImage) -> list[tuple[int, int, int]]:
    rva, size = pe.dirs.get("IMAGE_DIRECTORY_ENTRY_EXCEPTION", (0, 0))
    if not rva or not size:
        return []
    offset = pe.rva_to_off(rva)
    if offset is None:
        return []
    raw = pe.data[offset : offset + size]
    rows: list[tuple[int, int, int]] = []
    for i in range(len(raw) // 12):
        begin, end, unwind = struct.unpack_from("<III", raw, i * 12)
        if begin and begin < end:
            rows.append((begin, end, unwind))
    rows.sort()
    merged: list[tuple[int, int, int]] = []
    for row in rows:
        if merged and merged[-1][0] == row[0]:
            if row[1] > merged[-1][1]:
                merged[-1] = row
        else:
            merged.append(row)
    return merged


def _section_end(pe: PEImage, rva: int) -> int:
    section = pe.section_of_rva(rva)
    if not section:
        return rva
    return int(section["va"]) + min(int(section["vsize"]), int(section["raw_size"]))


def synthetic_functions(pe: PEImage) -> list[tuple[int, int, int]]:
    """Exports and the entry point, used when ``.pdata`` is absent/sparse."""
    code = pe.code_sections()
    if not code:
        return []
    code_lo = min(int(s["va"]) for s in code)
    code_hi = max(_section_end(pe, int(s["va"])) for s in code)
    starts = {
        int(e["rva"])
        for e in pe.exports
        if code_lo <= int(e["rva"]) < code_hi
    }
    if code_lo <= pe.entry_rva < code_hi:
        starts.add(pe.entry_rva)
    if not starts:
        starts.add(code_lo)
    ordered = sorted(starts)[:MAX_FALLBACK_FUNCTIONS]
    out: list[tuple[int, int, int]] = []
    for index, start in enumerate(ordered):
        section_end = _section_end(pe, start)
        next_start = ordered[index + 1] if index + 1 < len(ordered) else section_end
        end = min(next_start, section_end, start + 0x4000)
        if end > start:
            out.append((start, end, 0))
    return out


def merge_functions(
    primary: list[tuple[int, int, int]],
    extra: list[tuple[int, int, int]],
) -> list[tuple[int, int, int]]:
    """Keep ``primary`` ranges and add non-overlapping ``extra`` anchors."""
    result = sorted(primary)
    if not result:
        return sorted(extra)
    starts = [r[0] for r in result]
    for candidate in sorted(extra):
        start, end, unwind = candidate
        index = bisect.bisect_right(starts, start) - 1
        if index >= 0 and start < result[index][1]:
            continue
        # Do not extend beyond the next primary function.
        if index + 1 < len(result) and end > result[index + 1][0]:
            end = result[index + 1][0]
        if end <= start:
            continue
        result.append((start, end, unwind))
        result.sort()
        starts = [r[0] for r in result]
    return result


# ---------------------------------------------------------------------------
# strings
# ---------------------------------------------------------------------------


def extract_strings(pe: PEImage) -> list[tuple[int, int, str, str, int, str]]:
    rows: list[tuple[int, int, str, str, int, str]] = []

    def add(rva: int, section: str, enc: str, term: int, text: str) -> None:
        if not text:
            return
        if len(text) > MAX_STRING:
            text = text[:MAX_STRING]
        rows.append(
            (int(rva), int(rva) + len(text) + (1 if term else 0), section, enc, int(term), text)
        )

    for section in pe.sections:
        name = section["name"]
        if name in STRING_SKIP_SECTIONS or section["raw_size"] == 0:
            continue
        code = bool(section["code"])
        min_len = 8 if code else 4
        require_term = code
        raw, section_va = pe.section_bytes(section)
        if not raw:
            continue
        for match in UTF16_RE.finditer(raw):
            run = match.group()
            term = 1 if match.end() + 1 < len(raw) and raw[match.end() : match.end() + 2] == b"\0\0" else 0
            text = run.decode("utf-16le", "replace")
            if len(text) >= min_len:
                add(section_va + match.start(), name, "utf16", term, text)
        for match in ASCII_RE.finditer(raw):
            run = match.group()
            if len(run) < min_len:
                continue
            odd = run[1::2]
            if odd and odd.count(0) * 2 >= len(odd):
                continue  # ASCII view of a UTF-16 run
            end = match.end()
            term = 1 if end < len(raw) and raw[end] == 0 else 0
            if require_term and not term:
                continue
            if code:
                letters = sum(1 for b in run if 65 <= b <= 90 or 97 <= b <= 122)
                digits = sum(1 for b in run if 48 <= b <= 57)
                spaces = run.count(0x20) + run.count(0x5F) + run.count(0x2E)
                if letters < 4 or (letters + digits + spaces) < len(run) * 0.8:
                    continue
            add(section_va + match.start(), name, "ascii", term, run.decode("latin-1"))
    rows.sort()
    return rows


# ---------------------------------------------------------------------------
# tables / RTTI
# ---------------------------------------------------------------------------


def _code_pointer_runs(raw: bytes, image_base: int, ranges: list[tuple[int, int]]):
    """Yield ``(start_index, total_count, values_prefix)`` for runs of qwords
    that point into executable ranges.

    Streaming on the pure-Python path and vectorised on the numpy path keeps
    memory bounded even for very large data sections.
    """
    count = len(raw) // 8
    if count <= 0:
        return
    limit = MAX_VTABLE_ENTRIES
    if _np is not None:
        values = _np.frombuffer(raw, dtype="<u8", count=count)
        mask = _np.zeros(count, dtype=bool)
        for low, high in ranges:
            mask |= (values >= image_base + low) & (values < image_base + high)
        padded = _np.concatenate((_np.zeros(1, dtype=bool), mask, _np.zeros(1, dtype=bool)))
        edges = _np.flatnonzero(padded[1:] != padded[:-1]).tolist()
        for start, end in zip(edges[0::2], edges[1::2]):
            total = end - start
            if total >= 3:
                prefix = values[start : min(end, start + limit)].tolist()
                yield start, total, prefix
        return

    start = None
    prefix: list[int] = []
    total = 0

    def in_code(target: int) -> bool:
        return any(low <= target < high for low, high in ranges)

    for index, (value,) in enumerate(struct.iter_unpack("<Q", raw[: count * 8])):
        if in_code(value - image_base):
            if start is None:
                start = index
                total = 0
                prefix = []
            total += 1
            if len(prefix) < limit:
                prefix.append(value)
        elif start is not None:
            if total >= 3:
                yield start, total, prefix
            start = None
    if start is not None and total >= 3:
        yield start, total, prefix


def scan_tables(pe: PEImage, funcs: list[tuple[int, int, int]]):
    starts = [f[0] for f in funcs]
    ends = [f[1] for f in funcs]
    start_set = set(starts)

    def containing(rva: int) -> int:
        index = bisect.bisect_right(starts, rva) - 1
        if index >= 0 and rva < ends[index]:
            return starts[index]
        return 0

    code = pe.code_sections()
    ranges = [(int(s["va"]), _section_end(pe, int(s["va"]))) for s in code]
    if not ranges:
        return [], []

    tables: list[tuple[int, str, int, str, int]] = []
    entries: list[tuple[int, int, int, int]] = []
    for section in pe.sections:
        if section["code"] or section["raw_size"] == 0:
            continue
        raw, section_va = pe.section_bytes(section)
        for run_start, total, values in _code_pointer_runs(raw, pe.image_base, ranges):
            count = min(total, len(values))
            exact = sum(
                1 for value in values if int(value) - pe.image_base in start_set
            )
            kind = "vtable?" if exact >= max(3, int(count * 0.8)) else "codetable"
            rva = section_va + run_start * 8
            tables.append((rva, section["name"], count, kind, exact))
            for k, value in enumerate(values):
                value = int(value)
                entries.append((rva, k, containing(value - pe.image_base), value))
    return tables, entries


def scan_rtti(pe: PEImage, strings, tables):
    descriptors: dict[int, str] = {}
    for rva, _end, _section, enc, _term, text in strings:
        if enc == "ascii" and (text.startswith(".?AV") or text.startswith(".?AU")) and rva >= 16:
            descriptors[rva - 16] = text

    rows: list[tuple[int, str, str, int]] = []
    table_name: dict[int, str] = {}
    if not descriptors:
        return rows, table_name
    regions = [
        (s, *pe.section_bytes(s))
        for s in pe.sections
        if not s["code"] and s["raw_size"]
    ]
    table_set = {t[0] for t in tables}
    for td_rva, name in sorted(descriptors.items()):
        rows.append((td_rva, "TypeDescriptor", name, 0))
        pattern = struct.pack("<Q", pe.image_base + td_rva)
        for section, raw, section_va in regions:
            position = 0
            while True:
                found = raw.find(pattern, position)
                if found < 0:
                    break
                position = found + 1
                col_off = found - 12
                if col_off < 0:
                    continue
                if struct.unpack_from("<I", raw, col_off)[0] != 1:
                    continue
                col_rva = section_va + col_off
                rows.append((col_rva, "CompleteObjectLocator", name, col_rva))
                again = raw.find(struct.pack("<Q", pe.image_base + col_rva))
                if again >= 0:
                    table_rva = section_va + again + 8
                    if table_rva in table_set:
                        table_name[table_rva] = name
                        rows.append((table_rva, "vtable", name, col_rva))
    return rows, table_name


# ---------------------------------------------------------------------------
# xrefs / calls / vcalls
# ---------------------------------------------------------------------------


def _decode_one(md: Cs, data: bytes, text_va: int, image_base: int, start: int, max_len: int = 16):
    if start < 0 or start >= len(data):
        return None
    for insn in md.disasm(data[start : start + max_len], image_base + text_va + start, count=1):
        return insn
    return None


def _rip_target(insn):
    for operand in insn.operands:
        if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
            return insn.address + insn.size + operand.mem.disp
    return None


def _rel32_candidates(data: bytes, text_va: int, targets: list[int]):
    """Yield ``(position, target_rva)`` for 4-byte displacements that land on
    one of ``targets``.  Positions are candidate displacement starts."""
    if not targets:
        return
    target_set = set(targets)
    if _np is not None:
        array = _np.array(sorted(target_set), dtype=_np.int64)
        chunk = 2_000_000
        for alignment in range(4):
            count4 = (len(data) - alignment) // 4
            for offset in range(0, count4, chunk):
                count = min(chunk, count4 - offset)
                base = alignment + offset * 4
                displacement = _np.frombuffer(data, dtype="<i4", count=count, offset=base).astype(
                    _np.int64
                )
                ends = _np.arange(offset, offset + count, dtype=_np.int64) * 4 + alignment + 4
                computed = ends + text_va + displacement
                indexes = _np.searchsorted(array, computed)
                _np.clip(indexes, 0, len(array) - 1, out=indexes)
                hit = array[indexes] == computed
                if hit.any():
                    for end, target in zip(ends[hit].tolist(), computed[hit].tolist()):
                        yield int(end) - 4, int(target)
        return
    count4 = len(data) - 3
    for position in range(0, max(0, count4)):
        displacement = int.from_bytes(data[position : position + 4], "little", signed=True)
        target = text_va + position + 4 + displacement
        if target in target_set:
            yield position, target


def scan_references(pe: PEImage, strings, imports, tables, funcs, exports):
    targets: set[int] = set()
    code_names = {s["name"] for s in pe.code_sections()}
    for rva, _end, section, _enc, _term, _text in strings:
        if section not in code_names:
            targets.add(int(rva))
    for imp in imports:
        targets.add(int(imp["iat_rva"]))
    for table in tables:
        targets.add(int(table[0]))
    for export in exports:
        targets.add(int(export["rva"]))
    ordered_targets = sorted(targets)

    starts = [f[0] for f in funcs]
    ends = [f[1] for f in funcs]
    start_set = set(starts)
    iat_rvas = {int(i["iat_rva"]) for i in imports}

    def func_of(rva: int) -> int:
        index = bisect.bisect_right(starts, rva) - 1
        if index >= 0 and rva < ends[index]:
            return starts[index]
        return 0

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    md.skipdata = False

    xrefs: dict[tuple[int, int], tuple[int, int, int, str, str]] = {}
    for section in pe.code_sections():
        raw, text_va = pe.section_bytes(section)
        if not raw:
            continue
        for position, target in _rel32_candidates(raw, text_va, ordered_targets):
            end = position + 4
            for length in range(15, 1, -1):
                start = end - length
                if start < 0:
                    continue
                insn = _decode_one(md, raw, text_va, pe.image_base, start)
                if insn is None or insn.size != length:
                    continue
                rip = _rip_target(insn)
                if rip is not None and rip - pe.image_base == target:
                    frm = start + text_va
                    key = (frm, target)
                    if key not in xrefs:
                        xrefs[key] = (
                            target,
                            frm,
                            func_of(frm),
                            "iat" if target in iat_rvas else "rip",
                            f"{insn.mnemonic} {insn.op_str}".strip(),
                        )
                    break

    thunk_set = {
        frm
        for (target, frm, _func, kind, insn) in xrefs.values()
        if kind == "iat" and insn.startswith("jmp")
    }

    calls: list[tuple[int, int, int, str]] = []
    seen_calls: set[tuple[int, int, str]] = set()
    for section in pe.code_sections():
        raw, text_va = pe.section_bytes(section)
        if not raw:
            continue
        for opcode, kind in ((0xE8, "call"), (0xE9, "jmp")):
            position = raw.find(bytes([opcode]))
            while position >= 0:
                if position + 5 <= len(raw):
                    displacement = struct.unpack_from("<i", raw, position + 1)[0]
                    target_offset = position + 5 + displacement
                    if 0 <= target_offset < len(raw):
                        target_rva = target_offset + text_va
                        if target_rva in start_set or target_rva in thunk_set:
                            insn = _decode_one(md, raw, text_va, pe.image_base, position, 8)
                            if insn is not None and insn.size == 5 and insn.mnemonic == kind:
                                frm = position + text_va
                                key = (frm, target_rva, kind)
                                if key not in seen_calls:
                                    seen_calls.add(key)
                                    calls.append((frm, func_of(frm), target_rva, kind))
                position = raw.find(bytes([opcode]), position + 1)

    vcalls: list[tuple[int, int, int, int, str]] = []
    seen_vcalls: set[tuple[int, int]] = set()
    for section in pe.code_sections():
        raw, text_va = pe.section_bytes(section)
        if not raw:
            continue
        for match in VCALL_RE.finditer(raw):
            position = match.start()
            modrm = match.group(1)[0]
            mod = modrm >> 6
            rm = modrm & 7
            if mod == 0:
                if rm in (4, 5):  # SIB or RIP-relative addressing
                    continue
                disp = 0
                length = 2
            elif mod == 1 and position + 3 <= len(raw):
                disp = struct.unpack_from("<b", raw, position + 2)[0]
                length = 3
            elif mod == 2 and position + 6 <= len(raw):
                disp = struct.unpack_from("<i", raw, position + 2)[0]
                length = 6
            else:
                continue
            if disp < 0 or disp > 0x1000 or (disp & 7):
                continue
            start = position - 1 if position > 0 and 0x40 <= raw[position - 1] <= 0x4F else position
            insn = _decode_one(md, raw, text_va, pe.image_base, start, 12)
            if insn is None or insn.mnemonic not in ("call", "jmp"):
                continue
            if not any(
                operand.type == X86_OP_MEM
                and operand.mem.base != X86_REG_RIP
                and operand.mem.disp == disp
                for operand in insn.operands
            ):
                continue
            frm = start + text_va
            key = (frm, int(disp))
            if key in seen_vcalls:
                continue
            seen_vcalls.add(key)
            vcalls.append(
                (frm, func_of(frm), int(disp), int(insn.size), f"{insn.mnemonic} {insn.op_str}".strip())
            )

    return list(xrefs.values()), calls, vcalls


# ---------------------------------------------------------------------------
# build
# ---------------------------------------------------------------------------


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _batched(rows, size: int = 10_000):
    for index in range(0, len(rows), size):
        yield rows[index : index + size]


def build_index(
    pe_path: str | Path,
    db_path: str | Path | None = None,
    *,
    hash_file: bool = True,
    preserve_annotations: bool = True,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Index ``pe_path`` into ``db_path`` and return a summary dict."""
    say = log or (lambda _message: None)
    started = time.time()
    pe_path = Path(pe_path).expanduser().resolve()
    if not pe_path.is_file():
        raise FileNotFoundError(f"PE not found: {pe_path}")
    db_path = Path(db_path).expanduser() if db_path else default_db_path(pe_path)
    db_path = db_path.resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)

    existing = Path(db_path)
    kept_annotations: list[dict[str, Any]] = []
    if preserve_annotations and existing.exists():
        try:
            import sqlite3

            old = sqlite3.connect(existing.resolve().as_uri() + "?mode=ro", uri=True)
            old.row_factory = sqlite3.Row
            kept_annotations = read_annotations(old)
            old.close()
        except Exception:
            kept_annotations = []

    say(f"[pe] {pe_path}")
    pe = PEImage(pe_path)
    say(
        f"[pe] imagebase=0x{pe.image_base:x} entry=0x{pe.entry_rva:x} "
        f"sections={len(pe.sections)}"
    )
    if pe.pdb:
        say(f"[pe] pdb={pe.pdb}")

    sha = ""
    if hash_file:
        started_hash = time.time()
        sha = _sha256(str(pe_path))
        say(f"[pe] sha256={sha[:16]}... ({time.time() - started_hash:.1f}s)")

    step = time.time()
    funcs = parse_runtime_functions(pe)
    synthetic = synthetic_functions(pe)
    if funcs:
        if len(funcs) < 8:
            funcs = merge_functions(funcs, synthetic)
    else:
        funcs = synthetic
    say(f"[funcs] {len(funcs)} ranges ({time.time() - step:.1f}s)")
    if not funcs:
        raise ValueError("no functions: the image has no .pdata, exports, or code section")

    step = time.time()
    strings = extract_strings(pe)
    say(f"[strings] {len(strings)} runs ({time.time() - step:.1f}s)")

    step = time.time()
    tables, table_entries = scan_tables(pe, funcs)
    table_like = sum(1 for t in tables if t[3] == "vtable?")
    say(
        f"[tables] {len(tables)} runs ({table_like} vtable-like), "
        f"{len(table_entries)} entries ({time.time() - step:.1f}s)"
    )

    step = time.time()
    rtti_rows, table_names = scan_rtti(pe, strings, tables)
    say(f"[rtti] {len(rtti_rows)} descriptors ({time.time() - step:.1f}s)")

    step = time.time()
    xrefs, calls, vcalls = scan_references(
        pe, strings, pe.imports, tables, funcs, pe.exports
    )
    say(
        f"[xrefs] {len(xrefs)} rip, {len(calls)} direct calls/jmps, "
        f"{len(vcalls)} vcalls ({time.time() - step:.1f}s)"
    )

    temp_path = db_path.with_name(db_path.name + ".tmp")
    if temp_path.exists():
        temp_path.unlink()
    conn = connect_rw(temp_path)
    conn.execute("DELETE FROM meta")

    meta = {
        "schema_version": SCHEMA_VERSION,
        "tool": "remap",
        "tool_version": __version__,
        "pe": str(pe_path),
        "pe_name": pe_path.name,
        "pe_size": pe_path.stat().st_size,
        "sha256": sha,
        "image_base": pe.image_base,
        "entry_rva": pe.entry_rva,
        "pdb": pe.pdb,
        "indexed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    for key, value in meta.items():
        set_meta(conn, key, value)

    conn.executemany(
        "INSERT INTO sections(name,va,vsize,raw_ptr,raw_size,chars,code) "
        "VALUES(?,?,?,?,?,?,?)",
        [
            (s["name"], s["va"], s["vsize"], s["raw_ptr"], s["raw_size"], s["chars"], s["code"])
            for s in pe.sections
        ],
    )
    conn.executemany("INSERT INTO funcs(start,end,unwind) VALUES(?,?,?)", funcs)
    conn.executemany(
        "INSERT INTO imports(dll,name,ordinal,iat_rva,iat_va) VALUES(?,?,?,?,?)",
        [
            (i["dll"], i["name"], i["ordinal"], i["iat_rva"], i["iat_va"])
            for i in pe.imports
        ],
    )
    conn.executemany(
        "INSERT INTO exports(name,rva,ordinal) VALUES(?,?,?)",
        [(e["name"], e["rva"], e["ordinal"]) for e in pe.exports],
    )
    for batch in _batched(strings):
        conn.executemany(
            "INSERT INTO strings(rva,end,section,enc,term,text) VALUES(?,?,?,?,?,?)", batch
        )
    for batch in _batched(xrefs):
        conn.executemany(
            "INSERT INTO xrefs(target,frm,func,kind,insn) VALUES(?,?,?,?,?)", batch
        )
    for batch in _batched(calls):
        conn.executemany("INSERT INTO calls(frm,func,to_,kind) VALUES(?,?,?,?)", batch)
    for batch in _batched(vcalls):
        conn.executemany(
            "INSERT INTO vcalls(frm,func,off,size,insn) VALUES(?,?,?,?,?)", batch
        )
    conn.executemany(
        "INSERT INTO vtables(rva,section,count,kind,func_entries,rtti) VALUES(?,?,?,?,?,?)",
        [
            (rva, section, count, kind, exact, table_names.get(rva, ""))
            for rva, section, count, kind, exact in tables
        ],
    )
    conn.executemany(
        "INSERT INTO vtable_entries(vtable,idx,func,raw) VALUES(?,?,?,?)",
        [(table, index, func, raw) for (table, index, func, raw) in table_entries],
    )
    seen_rtti: set[int] = set()
    for row in rtti_rows:
        if row[0] in seen_rtti:
            continue
        seen_rtti.add(row[0])
        conn.execute(
            "INSERT INTO rtti(rva,kind,name,col_rva) VALUES(?,?,?,?)", row
        )
    for annotation in kept_annotations:
        conn.execute(
            "INSERT INTO annotations(rva,name,kind,note,updated_at) VALUES(?,?,?,?,?)",
            (
                annotation["rva"],
                annotation["name"],
                annotation["kind"],
                annotation["note"],
                annotation["updated_at"],
            ),
        )

    say("[db] building indexes")
    step = time.time()
    conn.executescript(
        """
        CREATE INDEX IF NOT EXISTS idx_sections_va ON sections(va);
        CREATE INDEX IF NOT EXISTS idx_funcs_end ON funcs(end);
        CREATE INDEX IF NOT EXISTS idx_imports_rva ON imports(iat_rva);
        CREATE INDEX IF NOT EXISTS idx_imports_name ON imports(name);
        CREATE INDEX IF NOT EXISTS idx_strings_rva ON strings(rva);
        CREATE INDEX IF NOT EXISTS idx_strings_text ON strings(text);
        CREATE INDEX IF NOT EXISTS idx_xrefs_target ON xrefs(target);
        CREATE INDEX IF NOT EXISTS idx_xrefs_func ON xrefs(func);
        CREATE INDEX IF NOT EXISTS idx_calls_to ON calls(to_);
        CREATE INDEX IF NOT EXISTS idx_calls_func ON calls(func);
        CREATE INDEX IF NOT EXISTS idx_calls_frm ON calls(frm);
        CREATE INDEX IF NOT EXISTS idx_vcalls_off ON vcalls(off);
        CREATE INDEX IF NOT EXISTS idx_vcalls_func ON vcalls(func);
        CREATE INDEX IF NOT EXISTS idx_vte_func ON vtable_entries(func);
        """
    )
    conn.execute("ANALYZE")
    conn.commit()
    counts = {
        table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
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
    }
    elapsed = round(time.time() - started, 2)
    set_meta(conn, "elapsed_s", elapsed)
    conn.commit()
    conn.close()
    say(f"[db] indexes done ({time.time() - step:.1f}s)")

    try:
        pe.pe.close()  # release the mmap so the image can be replaced/deleted
    except Exception:
        pass

    os.replace(temp_path, db_path)
    say(f"[done] {db_path} ({db_path.stat().st_size / 1e6:.1f} MB) in {elapsed:.1f}s")
    for key, value in counts.items():
        say(f"  {key:16s} {value}")

    return {
        "pe": str(pe_path),
        "db": str(db_path),
        "sha256": sha,
        "image_base": pe.image_base,
        "entry_rva": pe.entry_rva,
        "pdb": pe.pdb,
        "size_bytes": db_path.stat().st_size,
        "counts": counts,
        "elapsed_s": elapsed,
        "annotations_preserved": len(kept_annotations),
    }
