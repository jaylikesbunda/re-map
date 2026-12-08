"""Build a tiny, fully self-contained x64 PE image for tests.

The image has four sections, two imports, one export, four function ranges,
a string table, one dispatch table and one indirect call site.  It is small
enough to build in milliseconds and complete enough to exercise indexing,
queries, scanning, annotation and diffing on any OS.
"""

from __future__ import annotations

import struct
from pathlib import Path

IMAGE_BASE = 0x140000000
FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000
SIZE_OF_IMAGE = 0x5000
SIZE_OF_HEADERS = 0x200

TEXT_RVA = 0x1000
RDATA_RVA = 0x2000
DATA_RVA = 0x3000
PDATA_RVA = 0x4000

TEXT_RAW = 0x200
RDATA_RAW = 0x400
DATA_RAW = 0xC00
PDATA_RAW = 0xE00


def _rel32(instruction_end: int, target: int) -> int:
    displacement = target - instruction_end
    if not -(1 << 31) <= displacement < (1 << 31):
        raise ValueError("relative displacement out of range")
    return displacement


def _put(buffer: bytearray, offset: int, data: bytes) -> None:
    buffer[offset : offset + len(data)] = data


def _put_qword(buffer: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<Q", buffer, offset, value)


def _put_dword(buffer: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<I", buffer, offset, value)


def _put_word(buffer: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<H", buffer, offset, value)


def _write_text(buffer: bytearray, base: int, offset: int, text: str) -> None:
    _put(buffer, base + offset, text.encode("latin-1") + b"\0")


def build(path: str | Path, *, version: int = 1, pdata: bool = True) -> Path:
    """Write a synthetic PE to ``path`` and return it."""
    path = Path(path)
    image = bytearray(0x1000)

    # ---- DOS + COFF + optional headers -------------------------------------
    image[0:2] = b"MZ"
    _put_dword(image, 0x3C, 0x40)
    image[0x40:0x44] = b"PE\0\0"
    coff = 0x44
    _put_word(image, coff + 0, 0x8664)      # machine: x64
    _put_word(image, coff + 2, 4)           # number of sections
    _put_dword(image, coff + 4, 0)
    _put_dword(image, coff + 8, 0)
    _put_dword(image, coff + 12, 0)
    _put_word(image, coff + 16, 0xF0)       # optional header size
    _put_word(image, coff + 18, 0x0022)     # executable | large address aware

    opt = coff + 20
    _put_word(image, opt + 0, 0x20B)        # PE32+
    image[opt + 2 : opt + 4] = b"\x0e\x00"  # linker version
    _put_dword(image, opt + 4, TEXT_RAW)    # size of code
    _put_dword(image, opt + 8, RDATA_RAW + DATA_RAW + PDATA_RAW)
    _put_dword(image, opt + 12, 0)
    _put_dword(image, opt + 16, TEXT_RVA)   # entry point
    _put_dword(image, opt + 20, TEXT_RVA)   # base of code
    _put_qword(image, opt + 24, IMAGE_BASE)
    _put_dword(image, opt + 32, SECTION_ALIGN)
    _put_dword(image, opt + 36, FILE_ALIGN)
    _put_word(image, opt + 40, 6)           # OS version
    _put_word(image, opt + 42, 0)
    _put_word(image, opt + 44, 6)           # image version
    _put_word(image, opt + 46, 0)
    _put_word(image, opt + 48, 6)           # subsystem version
    _put_word(image, opt + 50, 0)
    _put_dword(image, opt + 52, 0)
    _put_dword(image, opt + 56, SIZE_OF_IMAGE)
    _put_dword(image, opt + 60, SIZE_OF_HEADERS)
    _put_dword(image, opt + 64, 0)          # checksum
    _put_word(image, opt + 68, 3)           # console subsystem
    _put_word(image, opt + 70, 0x8160)
    _put_qword(image, opt + 72, 0x100000)
    _put_qword(image, opt + 80, 0x1000)
    _put_qword(image, opt + 88, 0x100000)
    _put_qword(image, opt + 96, 0x1000)
    _put_dword(image, opt + 104, 0)
    _put_dword(image, opt + 108, 16)

    directories = opt + 112
    _put_dword(image, directories + 0 * 8, 0x2110)   # export
    _put_dword(image, directories + 0 * 8 + 4, 40)
    _put_dword(image, directories + 1 * 8, 0x20E0)   # import
    _put_dword(image, directories + 1 * 8 + 4, 40)
    _put_dword(image, directories + 3 * 8, PDATA_RVA)  # exception
    _put_dword(image, directories + 3 * 8 + 4, 4 * 12 if pdata else 0)
    if not pdata:
        _put_dword(image, directories + 3 * 8, 0)

    section_headers = [
        (".text", TEXT_RVA, 0x200, TEXT_RAW, 0x200, 0x60000020),
        (".rdata", RDATA_RVA, 0x800, RDATA_RAW, 0x800, 0x40000040),
        (".data", DATA_RVA, 0x200, DATA_RAW, 0x200, 0xC0000040),
        (".pdata", PDATA_RVA, 0x200, PDATA_RAW, 0x200, 0x40000040),
    ]
    header = opt + 0xF0
    for index, (name, rva, vsize, raw_ptr, raw_size, chars) in enumerate(section_headers):
        base = header + index * 40
        _put(image, base, name.encode("latin-1").ljust(8, b"\0"))
        _put_dword(image, base + 8, vsize)
        _put_dword(image, base + 12, rva)
        _put_dword(image, base + 16, raw_size)
        _put_dword(image, base + 20, raw_ptr)
        _put_dword(image, base + 24, 0)
        _put_dword(image, base + 28, 0)
        _put_word(image, base + 32, 0)
        _put_word(image, base + 34, 0)
        _put_dword(image, base + 36, chars)

    hello = "hello_from_fixture" if version == 1 else "hello_from_fixture_v2"

    # ---- .text ------------------------------------------------------------
    text_base = TEXT_RAW
    _put(
        image,
        text_base + 0x00,
        bytes.fromhex("48 8d 0d")
        + struct.pack("<i", _rel32(TEXT_RVA + 0x07, RDATA_RVA + 0x000)),
    )
    _put(
        image,
        text_base + 0x07,
        bytes.fromhex("e8") + struct.pack("<i", _rel32(TEXT_RVA + 0x0C, TEXT_RVA + 0x40)),
    )
    _put(
        image,
        text_base + 0x0C,
        bytes.fromhex("48 8d 15")
        + struct.pack("<i", _rel32(TEXT_RVA + 0x13, RDATA_RVA + 0x170)),
    )
    _put(image, text_base + 0x13, bytes.fromhex("ff 52 20"))
    _put(image, text_base + 0x16, bytes.fromhex("b8 2a 00 00 00 c3"))

    _put(
        image,
        text_base + 0x40,
        bytes.fromhex("48 8b 05")
        + struct.pack("<i", _rel32(TEXT_RVA + 0x47, RDATA_RVA + 0x0A0)),
    )
    _put(image, text_base + 0x47, b"\xc3")

    _put(
        image,
        text_base + 0x50,
        bytes.fromhex("ff 15") + struct.pack("<i", _rel32(TEXT_RVA + 0x56, RDATA_RVA + 0x0A8)),
    )
    _put(image, text_base + 0x56, b"\xc3")

    _put(image, text_base + 0x70, bytes.fromhex("b8 07 00 00 00 c3"))

    # ---- .rdata -----------------------------------------------------------
    rdata = RDATA_RAW
    _write_text(image, rdata, 0x000, hello)
    wide = b"wide_marker\0".decode("latin-1").encode("utf-16le") + b"\0\0"
    _put(image, rdata + 0x020, wide)
    _write_text(image, rdata, 0x040, "example.dll")
    _put_word(image, rdata + 0x050, 0)
    _write_text(image, rdata, 0x052, "example_open")
    _put_word(image, rdata + 0x070, 0)
    _write_text(image, rdata, 0x072, "example_close")
    _write_text(image, rdata, 0x080, "fixture.dll")
    _write_text(image, rdata, 0x090, "fixture_entry")

    # IAT / ILT (file contents hold RVAs of hint/name records)
    for offset, target in ((0x0A0, 0x2050), (0x0A8, 0x2070)):
        _put_qword(image, rdata + offset, target)
        _put_qword(image, rdata + 0x0C0 + (offset - 0x0A0), target)
    _put_qword(image, rdata + 0x0B0, 0)
    _put_qword(image, rdata + 0x0D0, 0)

    # import descriptors
    _put_dword(image, rdata + 0x0E0, 0x20C0)
    _put_dword(image, rdata + 0x0E4, 0)
    _put_dword(image, rdata + 0x0E8, 0)
    _put_dword(image, rdata + 0x0EC, 0x2040)
    _put_dword(image, rdata + 0x0F0, 0x20A0)

    # export directory
    exp = rdata + 0x110
    _put_dword(image, exp + 0, 0)
    _put_dword(image, exp + 4, 0)
    _put_word(image, exp + 8, 0)
    _put_word(image, exp + 10, 0)
    _put_dword(image, exp + 12, 0x2080)
    _put_dword(image, exp + 16, 1)
    _put_dword(image, exp + 20, 1)
    _put_dword(image, exp + 24, 1)
    _put_dword(image, exp + 28, 0x2140)
    _put_dword(image, exp + 32, 0x2150)
    _put_dword(image, exp + 36, 0x2160)
    _put_dword(image, rdata + 0x140, 0x1070)
    _put_dword(image, rdata + 0x150, 0x2090)
    _put_word(image, rdata + 0x160, 0)

    # dispatch table
    for index, target in enumerate((0x1040, 0x1050, 0x1000, 0x1070)):
        _put_qword(image, rdata + 0x170 + index * 8, IMAGE_BASE + target)

    if version != 1:
        _write_text(image, rdata, 0x190, "new_version_marker")

    # ---- .data ------------------------------------------------------------
    _put_qword(image, DATA_RAW, IMAGE_BASE + 0x1070)

    # ---- .pdata -----------------------------------------------------------
    ranges = [
        (0x1000, 0x101C),
        (0x1040, 0x1048),
        (0x1050, 0x1057),
        (0x1070, 0x1076),
    ]
    for index, (start, end) in enumerate(ranges):
        if not pdata:
            break
        struct.pack_into("<III", image, PDATA_RAW + index * 12, start, end, 0)

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(image)
    return path
