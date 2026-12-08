"""SQLite storage for re-map indexes.

The index is a plain SQLite database.  ``Index`` opens it read-only and adds
convenience lookups (sections, functions, labels, annotations).  Writers use
:func:`connect_rw` and the schema helpers below.

Schema versioning
-----------------
``meta`` stores ``schema_version``.  :func:`open_readonly` refuses databases
written by a newer schema and upgrades older annotation tables in place when
the database is writable.
"""

from __future__ import annotations

import json
import sqlite3
import struct
import time
import uuid
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE sections(
    id INTEGER PRIMARY KEY, name TEXT, va INTEGER, vsize INTEGER,
    raw_ptr INTEGER, raw_size INTEGER, chars INTEGER, code INTEGER DEFAULT 0
);
CREATE TABLE funcs(start INTEGER PRIMARY KEY, end INTEGER, unwind INTEGER);
CREATE TABLE imports(
    id INTEGER PRIMARY KEY, dll TEXT, name TEXT, ordinal INTEGER,
    iat_rva INTEGER, iat_va INTEGER
);
CREATE TABLE exports(name TEXT, rva INTEGER, ordinal INTEGER);
CREATE TABLE strings(
    id INTEGER PRIMARY KEY, rva INTEGER, end INTEGER, section TEXT,
    enc TEXT, term INTEGER, text TEXT
);
CREATE TABLE xrefs(target INTEGER, frm INTEGER, func INTEGER, kind TEXT, insn TEXT);
CREATE TABLE calls(frm INTEGER, func INTEGER, to_ INTEGER, kind TEXT);
CREATE TABLE vcalls(frm INTEGER, func INTEGER, off INTEGER, size INTEGER, insn TEXT);
CREATE TABLE vtables(
    rva INTEGER PRIMARY KEY, section TEXT, count INTEGER, kind TEXT,
    func_entries INTEGER, rtti TEXT
);
CREATE TABLE vtable_entries(vtable INTEGER, idx INTEGER, func INTEGER, raw INTEGER);
CREATE TABLE rtti(rva INTEGER PRIMARY KEY, kind TEXT, name TEXT, col_rva INTEGER);
CREATE TABLE annotations(
    rva INTEGER PRIMARY KEY, name TEXT, kind TEXT, note TEXT, updated_at TEXT
);
"""

INDEXES = """
CREATE INDEX idx_sections_va ON sections(va);
CREATE INDEX idx_funcs_end ON funcs(end);
CREATE INDEX idx_imports_rva ON imports(iat_rva);
CREATE INDEX idx_imports_name ON imports(name);
CREATE INDEX idx_strings_rva ON strings(rva);
CREATE INDEX idx_strings_text ON strings(text);
CREATE INDEX idx_xrefs_target ON xrefs(target);
CREATE INDEX idx_xrefs_func ON xrefs(func);
CREATE INDEX idx_calls_to ON calls(to_);
CREATE INDEX idx_calls_func ON calls(func);
CREATE INDEX idx_calls_frm ON calls(frm);
CREATE INDEX idx_vcalls_off ON vcalls(off);
CREATE INDEX idx_vcalls_func ON vcalls(func);
CREATE INDEX idx_vte_func ON vtable_entries(func);
"""

ANNOTATION_KINDS = ("func", "global", "vtable", "import", "string", "other")

#: Sections whose names conventionally mark code.  Detection primarily uses
#: the PE characteristics; names are only a tie-breaker for unusual images.
_CODE_NAMES = {".text", ".code", "text", "code", ".init", ".plt"}


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def table_names(conn: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }


def create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.executescript(INDEXES)


def connect_rw(path: str | Path) -> sqlite3.Connection:
    """Open (or create) a writable connection with the index schema."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(
        "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;"
        "PRAGMA temp_store=MEMORY; PRAGMA cache_size=-200000;"
    )
    if not table_names(conn):
        create_schema(conn)
        set_meta(conn, "schema_version", SCHEMA_VERSION)
    else:
        ensure_schema(conn)
    return conn


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Upgrade additively so older indexes keep working."""
    version = int(get_meta(conn, "schema_version", 0) or 0)
    if version > SCHEMA_VERSION:
        raise RuntimeError(
            f"index schema {version} is newer than this tool ({SCHEMA_VERSION}); "
            "upgrade re-map or rebuild the index"
        )
    names = table_names(conn)
    if "annotations" not in names:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS annotations("
            "rva INTEGER PRIMARY KEY, name TEXT, kind TEXT, note TEXT, updated_at TEXT)"
        )
    if "sections" in names:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(sections)")}
        if "code" not in columns:
            conn.execute("ALTER TABLE sections ADD COLUMN code INTEGER DEFAULT 0")
    if version < SCHEMA_VERSION:
        set_meta(conn, "schema_version", SCHEMA_VERSION)
    conn.commit()


def get_meta(conn: sqlite3.Connection, key: str, default: Any = None) -> Any:
    if "meta" not in table_names(conn):
        return default
    row = conn.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
    return row[0] if row else default


def set_meta(conn: sqlite3.Connection, key: str, value: Any) -> None:
    conn.execute(
        "INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
        (key, str(value)),
    )


def read_meta(conn: sqlite3.Connection) -> dict[str, str]:
    if "meta" not in table_names(conn):
        return {}
    return {row[0]: row[1] for row in conn.execute("SELECT k, v FROM meta")}


def open_readonly(path: str | Path) -> sqlite3.Connection:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"index not found: {path}")
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    version = int(get_meta(conn, "schema_version", 1) or 1)
    if version > SCHEMA_VERSION:
        conn.close()
        raise RuntimeError(
            f"index schema {version} is newer than this tool ({SCHEMA_VERSION}); "
            "upgrade re-map or rebuild the index"
        )
    return conn


def default_db_path(pe_path: str | Path) -> Path:
    """``<stem>.remap.sqlite`` next to the PE."""
    pe_path = Path(pe_path)
    return pe_path.with_name(pe_path.stem + ".remap.sqlite")


def resolve_db(explicit: str | Path | None = None) -> Path:
    """Resolve the index path from an explicit value, ``REMAP_DB``, or fail."""
    import os

    if explicit:
        return Path(explicit).expanduser()
    env = os.environ.get("REMAP_DB")
    if env:
        return Path(env).expanduser()
    raise ValueError(
        "no index selected: pass --db <path>, set REMAP_DB, or run `remap index <pe>`"
    )


def write_annotations(
    conn: sqlite3.Connection,
    rows: Iterable[dict[str, Any]],
    *,
    replace: bool = False,
) -> int:
    """Insert annotations.  Invalid kinds raise ``ValueError``."""
    if replace:
        conn.execute("DELETE FROM annotations")
    written = 0
    now = utc_now()
    for row in rows:
        rva = int(row["rva"])
        name = str(row.get("name") or "").strip()
        if not name:
            raise ValueError(f"annotation at {rva:08X} has no name")
        kind = str(row.get("kind") or "func").strip().lower()
        if kind not in ANNOTATION_KINDS:
            raise ValueError(
                f"annotation at {rva:08X}: kind must be one of {', '.join(ANNOTATION_KINDS)}"
            )
        conn.execute(
            "INSERT INTO annotations(rva, name, kind, note, updated_at) "
            "VALUES(?,?,?,?,?) "
            "ON CONFLICT(rva) DO UPDATE SET name=excluded.name, kind=excluded.kind, "
            "note=excluded.note, updated_at=excluded.updated_at",
            (rva, name, kind, str(row.get("note") or ""), now),
        )
        written += 1
    conn.commit()
    return written


def read_annotations(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    if "annotations" not in table_names(conn):
        return []
    return [
        {
            "rva": int(r["rva"]),
            "name": r["name"],
            "kind": r["kind"],
            "note": r["note"] or "",
            "updated_at": r["updated_at"] or "",
        }
        for r in conn.execute("SELECT * FROM annotations ORDER BY rva")
    ]


# ---------------------------------------------------------------------------
# Slots / GUID profiles
# ---------------------------------------------------------------------------


def load_slots(path: str | Path | None) -> dict[int, list[dict[str, Any]]]:
    """Load a generic COM-like slot profile.

    Accepted shapes::

        {"interfaces": {"IName": {"slots": [{"offset": 24, "slot": 3,
                                             "name": "Create", "note": ""}]}}}
        {"slots": [{"offset": 24, "slot": 3, "name": "Create"}]}

    Offsets are byte offsets into a dispatch table; every candidate is kept
    because a call site alone never proves an interface.
    """
    if not path:
        return {}
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"slot profile not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    out: dict[int, list[dict[str, Any]]] = {}

    def add(iface: str, entry: dict[str, Any]) -> None:
        offset = int(entry.get("offset", int(entry.get("slot", 0)) * 8))
        out.setdefault(offset, []).append(
            {
                "iface": iface,
                "slot": int(entry.get("slot", offset // 8)),
                "name": str(entry.get("name", "")),
                "note": str(entry.get("note", "")),
            }
        )

    for iface, body in (raw.get("interfaces") or {}).items():
        for entry in body.get("slots", []):
            add(str(iface), entry)
    for entry in raw.get("slots", []):
        add(str(entry.get("interface", entry.get("iface", "?"))), entry)
    return out


def load_globals_profile(path: str | Path | None) -> dict[str, int]:
    """Load named global RVAs from a user profile.

    Accepted shapes::

        {"globals": {"device": "0x1234", "config": 8192}}
        {"device": "0x1234"}

    Names are used by ``--refs-global <name>`` so command lines never need to
    embed title-specific RVAs.
    """
    if not path:
        return {}
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"profile not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("profile must be a JSON object")
    body = raw.get("globals", raw)
    if not isinstance(body, dict):
        raise ValueError('profile "globals" must be an object mapping name -> RVA')
    out: dict[str, int] = {}
    for name, value in body.items():
        if isinstance(value, bool):
            continue
        try:
            out[str(name)] = int(value, 0) if isinstance(value, str) else int(value)
        except (TypeError, ValueError):
            continue
    return out


def load_guids(path: str | Path | None) -> set[bytes]:
    """Load known interface identifiers as 16-byte little-endian blobs."""
    if not path:
        return set()
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"GUID profile not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    values: list[str] = []
    if isinstance(raw, dict):
        for key in ("iids", "guids", "identifiers"):
            body = raw.get(key)
            if isinstance(body, dict):
                values.extend(str(v) for v in body.values())
            elif isinstance(body, list):
                values.extend(str(v) for v in body)
        if not values:
            values.extend(str(v) for v in raw.values() if isinstance(v, str))
    elif isinstance(raw, list):
        values.extend(str(v) for v in raw)
    out = set()
    for value in values:
        try:
            out.add(uuid.UUID(value.strip()).bytes_le)
        except (ValueError, AttributeError):
            continue
    return out


def looks_like_guid(blob: bytes) -> bool:
    """Loose structural check used when no GUID profile is supplied."""
    if len(blob) != 16:
        return False
    d1, d2, d3 = struct.unpack_from("<IHH", blob, 0)
    if not (d1 and d2 and d3):
        return False
    return not all(0x20 <= c < 0x7F for c in blob)


# ---------------------------------------------------------------------------
# Read-only index
# ---------------------------------------------------------------------------


class Index:
    """Read-only view over a re-map SQLite index."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        pe_path: str | Path | None = None,
        slots_path: str | Path | None = None,
        guids_path: str | Path | None = None,
        profile_path: str | Path | None = None,
    ):
        self.db_path = Path(db_path)
        self.conn = open_readonly(self.db_path)
        self.meta = read_meta(self.conn)
        self.image_base = int(self.meta.get("image_base", 0) or 0)
        self.entry_rva = int(self.meta.get("entry_rva", 0) or 0)
        recorded = self.meta.get("pe") or self.meta.get("exe") or ""
        self.pe_path = Path(pe_path).expanduser() if pe_path else (Path(recorded) if recorded else None)
        self.sections = [dict(r) for r in self.conn.execute("SELECT * FROM sections ORDER BY va")]
        self.slots = load_slots(slots_path)
        self.guids = load_guids(guids_path)
        self.globals = load_globals_profile(profile_path)
        self._fh = None
        self._funcs: tuple[list[int], list[int]] | None = None
        self._imports: list[dict[str, Any]] | None = None
        self._import_index: dict[int, dict[str, Any]] | None = None
        self._annotations: dict[int, dict[str, Any]] | None = None
        self._strings: list[dict[str, Any]] | None = None
        self._text: tuple[bytes, int] | None = None

    # -- lifecycle ---------------------------------------------------------
    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None
        self.conn.close()

    def __enter__(self) -> "Index":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- PE access ---------------------------------------------------------
    def require_pe(self) -> Path:
        if not self.pe_path or not self.pe_path.exists():
            shown = self.pe_path or "<unset>"
            raise FileNotFoundError(
                f"PE image not available: {shown}\n"
                "pass --pe <path> or re-index with `remap index <pe>`"
            )
        return self.pe_path

    def _handle(self):
        if self._fh is None:
            self._fh = open(self.require_pe(), "rb")
        return self._fh

    def section_of(self, rva: int):
        for s in self.sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["raw_size"]):
                return s
        return None

    def read_rva(self, rva: int, size: int) -> bytes:
        s = self.section_of(rva)
        if not s:
            return b""
        delta = rva - s["va"]
        if delta >= s["raw_size"] or delta < 0:
            return b""
        size = min(size, s["raw_size"] - delta)
        fh = self._handle()
        fh.seek(s["raw_ptr"] + delta)
        return fh.read(size)

    def section_bytes(self, name: str) -> tuple[bytes, int]:
        s = next((x for x in self.sections if x["name"] == name), None)
        if not s:
            return b"", 0
        fh = self._handle()
        fh.seek(s["raw_ptr"])
        return fh.read(min(s["vsize"], s["raw_size"])), s["va"]

    def code_section(self) -> dict[str, Any] | None:
        for s in self.sections:
            if s.get("code"):
                return s
        for s in self.sections:
            if s["name"].lower() in _CODE_NAMES:
                return s
        return None

    def text_bytes(self) -> tuple[bytes, int]:
        if self._text is None:
            section = self.code_section()
            if section is None:
                self._text = (b"", 0)
            else:
                fh = self._handle()
                fh.seek(section["raw_ptr"])
                self._text = (
                    fh.read(min(section["vsize"], section["raw_size"])),
                    int(section["va"]),
                )
        return self._text

    # -- lazy tables -------------------------------------------------------
    @property
    def funcs(self) -> tuple[list[int], list[int]]:
        if self._funcs is None:
            rows = self.conn.execute("SELECT start,end FROM funcs ORDER BY start").fetchall()
            self._funcs = ([int(r[0]) for r in rows], [int(r[1]) for r in rows])
        return self._funcs

    @property
    def imports(self) -> list[dict[str, Any]]:
        if self._imports is None:
            self._imports = [
                dict(r) for r in self.conn.execute("SELECT * FROM imports ORDER BY dll,name")
            ]
        return self._imports

    @property
    def import_by_iat(self) -> dict[int, dict[str, Any]]:
        if self._import_index is None:
            self._import_index = {int(i["iat_rva"]): i for i in self.imports}
        return self._import_index

    @property
    def annotations(self) -> dict[int, dict[str, Any]]:
        if self._annotations is None:
            self._annotations = {a["rva"]: a for a in read_annotations(self.conn)}
        return self._annotations

    @property
    def strings(self) -> list[dict[str, Any]]:
        if self._strings is None:
            self._strings = [
                dict(r) for r in self.conn.execute("SELECT * FROM strings ORDER BY rva")
            ]
        return self._strings

    # -- lookups -----------------------------------------------------------
    def func_of(self, rva: int) -> int:
        starts, ends = self.funcs
        import bisect

        i = bisect.bisect_right(starts, rva) - 1
        if i >= 0 and rva < ends[i]:
            return starts[i]
        return 0

    def func_end(self, start: int) -> int:
        starts, ends = self.funcs
        import bisect

        i = bisect.bisect_left(starts, start)
        return ends[i] if i < len(starts) and starts[i] == start else 0

    def annotation_for(self, rva: int) -> dict[str, Any] | None:
        exact = self.annotations.get(rva)
        if exact:
            return exact
        start = self.func_of(rva)
        if start and start in self.annotations:
            return self.annotations[start]
        return None

    def func_label(self, start: int) -> str:
        if not start:
            return "?"
        ann = self.annotations.get(start)
        return ann["name"] if ann and ann.get("name") else f"sub_{start:08X}"

    def data_label(self, rva: int) -> str:
        ann = self.annotations.get(rva)
        return ann["name"] if ann and ann.get("name") else f"data_{rva:08X}"

    def string_at(self, rva: int):
        row = self.conn.execute(
            "SELECT rva,end,section,enc,term,text FROM strings WHERE rva<=? "
            "ORDER BY rva DESC LIMIT 1",
            (rva,),
        ).fetchone()
        if row and rva < int(row["end"]):
            return row
        return None

    def vtable_at(self, rva: int):
        for row in self.conn.execute(
            "SELECT * FROM vtables WHERE rva<=? ORDER BY rva DESC LIMIT 1", (rva,)
        ):
            if rva < int(row["rva"]) + int(row["count"]) * 8:
                return dict(row)
        return None

    def describe(self, rva: int) -> str:
        imp = self.import_by_iat.get(rva)
        if imp:
            name = imp["name"] or f"ord#{imp['ordinal']}"
            return f"{imp['dll']}!{name}"
        f = self.func_of(rva)
        if f:
            label = self.func_label(f)
            return label if rva == f else f"{label}+0x{rva - f:x}"
        ann = self.annotations.get(rva)
        if ann:
            return ann["name"]
        s = self.string_at(rva)
        if s:
            off = rva - int(s["rva"])
            text = str(s["text"]).replace("\r", "\\r").replace("\n", "\\n")[:72]
            suffix = f"+0x{off:x}" if off else ""
            return f'"{text}"{suffix}'
        v = self.vtable_at(rva)
        if v:
            rtti = self.annotations.get(int(v["rva"]))
            extra = f" {rtti['name']}" if rtti else (f" {v['rtti']}" if v["rtti"] else "")
            return f"<{v['kind']} {v['count']} entries{extra}>"
        return f"data_{rva:08X}"

    def slot_label(self, offset: int) -> str:
        candidates = self.slots.get(offset, [])
        if not candidates:
            return "unmapped"
        return " | ".join(
            f"candidate {c['iface']}.{c['name']} (slot {c['slot']})" for c in candidates
        )

    def is_known_guid(self, rva: int) -> bool:
        blob = self.read_rva(rva, 16)
        if len(blob) != 16:
            return False
        if self.guids:
            return blob in self.guids
        return looks_like_guid(blob)

    # -- xref helpers ------------------------------------------------------
    def xrefs_to(self, rva: int):
        return self.conn.execute(
            "SELECT target,frm,func,kind,insn FROM xrefs WHERE target=? ORDER BY frm", (rva,)
        ).fetchall()

    def import_callers(self, iat_rva: int):
        """Direct ``call [rip+iat]`` sites plus calls to ``jmp [rip+iat]`` thunks."""
        direct = self.conn.execute(
            "SELECT frm,func,insn FROM xrefs WHERE target=? AND kind='iat' "
            "AND insn LIKE 'call%' ORDER BY frm",
            (iat_rva,),
        ).fetchall()
        thunks = [
            int(r[0])
            for r in self.conn.execute(
                "SELECT frm FROM xrefs WHERE target=? AND kind='iat' AND insn LIKE 'jmp%'",
                (iat_rva,),
            )
        ]
        via = []
        if thunks:
            marks = ",".join("?" * len(thunks))
            via = self.conn.execute(
                f"SELECT frm,func,kind,to_ FROM calls WHERE to_ IN ({marks})", thunks
            ).fetchall()
        return direct, via, thunks


def write_meta(conn: sqlite3.Connection, values: dict[str, Any]) -> None:
    for key, value in values.items():
        set_meta(conn, key, value)
