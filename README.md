# re-map

**Turn any x64 PE into a queryable map — for humans and AI agents.**

`re-map` indexes a Windows PE image **once** into a compact SQLite database:
functions, imports, exports, strings, cross-references, direct calls,
indirect dispatch sites, code-pointer tables, RTTI and annotations. Queries then
answer in milliseconds instead of re-scanning a multi-megabyte `.text` section.
The same structured API powers a full **CLI** and a **stdio MCP server**, so an
editor, a script, or an LLM agent can all work from identical evidence.

The image is opened as data and **never executed**.

```
remap index image.exe            # one pass, ~0.4 s for a 350 KB image
remap stats                      # counts, sections, dispatch histogram
remap strings "shader|pipeline"  # regex + referencing functions
remap scan "48 8B 05 ?? ?? ?? ??" # AOB scan mapped to functions
remap trace 0x1234 --value rcx   # PROVEN / INFERRED / UNRESOLVED provenance
remap-mcp                        # 20 read-only + annotation tools over stdio
```

---

## Why it exists

Most static-analysis queries are repetitive: *which function references this
string?*, *what calls this import?*, *which dispatch offset is hot?*, *did this
function move between builds?* Re-decoding the image for every question wastes
seconds and floods context windows with raw disassembly.

`re-map` separates **indexing** from **querying**:

- Index once. SQLite file, deterministic schema, schema-versioned.
- Query anywhere: CLI, Python library, or MCP tool call.
- Every result is a structured dictionary with bounded sizes.
- Labels persist: annotate a function once and it renders in disassembly,
  call graphs, xrefs, scans and traces forever after.

### Highlights

- **Generic x64 PE**: section roles are detected from PE characteristics, not
  hard-coded names. `.pdata` is used when present; exports and the entry point
  are used when it is sparse or absent.
- **Fast AOB scanner** with `??`/`?` wildcards, section filters, containing
  function, annotation and an instruction window.
- **Two-index diff**: imports, exports, strings, function counts/sizes, and
  matched function anchors by unique string/import references.
- **Backward value tracing** with explicit proof verdicts and limits.
- **Persistent annotations** plus JSON symbol export/import.
- **First-class MCP server** with an official-SDK path and a zero-dependency
  JSON-RPC fallback that runs on a bare Python install.
- **No execution, no decompiler requirement**, no cloud calls, no telemetry.
- Core dependencies: `pefile` and `capstone`. `numpy` is optional (speed),
  `mcp` is optional (official transport), `pyghidra` is optional (enrichment).

---

## Install

Python **3.11+**.

```bash
pip install .
# or editable, with dev tools
pip install -e ".[dev]"
# optional extras
pip install ".[mcp]"      # official MCP Python SDK transport
pip install ".[speed]"    # numpy-accelerated displacement sweeps
pip install ".[ghidra]"   # PyGhidra bridge for memory-audit origins
```

This installs two commands:

| command | purpose |
|---|---|
| `remap` | index and query from a shell |
| `remap-mcp` | stdio MCP server for agents and editors |

Without installing, you can run from the source tree:

```bash
python -m remap.cli --help          # with src/ on PYTHONPATH
python -m remap.mcp_server --help
```

---

## Quickstart

```bash
# 1. Build the index (default output: <stem>.remap.sqlite next to the PE)
remap index /path/to/image.exe

# 2. Point future commands at it (or pass --db every time)
export REMAP_DB=/path/to/image.remap.sqlite    # Windows: set REMAP_DB=...
remap stats
```

Or be explicit:

```bash
remap index /path/to/image.exe -o /tmp/image.remap.sqlite
remap --db /tmp/image.remap.sqlite strings "error|failed" --limit 20
```

All addresses in output are **RVAs** (relative to `ImageBase`). Inputs accept
decimal or `0x`-prefixed hexadecimal.

### A short session

```bash
remap stats
remap strings "config" --by-refs --limit 15
remap imports kernel32/CreateFile --sites
remap func 0x1A2B30
remap disasm 0x1A2B30 --lines 40
remap callgraph 0x1A2B30 --depth 2
remap scan "48 8B 05 ?? ?? ?? ??" --section .text
remap trace 0x1A2B57 --value rdx
remap annotate 0x1A2B30 load_config --kind func --note "reads the startup blob"
```

---

## Benchmarks (measured)

Measured on Windows 11, Python 3.12.10, one machine, warm caches, using the
library API (best of 5). The CLI adds interpreter start-up (~80–150 ms).
System binaries only.

| input | image size | functions | imports | strings | direct calls | dispatch sites | index size | index time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `notepad.exe` | 352 KB | 386 | 315 | 1,625 | 1,178 | 0 | 0.5 MB | **0.38 s** |
| `shell32.dll` | 7.9 MiB | 23,540 | 1,111 | 16,465 | 82,285 | 145 | 10.8 MB | **11.1 s** |

Query latency on the 8.3 MB image (RVA queries, no image rescan except `refs`):

| query | time |
|---|---:|
| open index | 4.8 ms |
| `stats` | 3.2 ms |
| `strings "." --limit 50` | 42 ms |
| `disasm` 200 instructions | 15 ms |
| AOB scan (8-byte masked pattern) | 14 ms |
| `refs` to one string | 281 ms |
| `trace` one value | 1.4 ms |

Your numbers will vary with image shape, storage and CPU. Indexing speed scales
roughly with code size; the displacement sweep dominates and is parallel-friendly
at the OS level (`numpy` extra recommended for multi-hundred-MB images).

---

## CLI reference

`remap [--db PATH] [--pe PATH] [--slots JSON] [--guids JSON] [--profile JSON] <command> ...`

Global flags may appear before or after the subcommand. `REMAP_DB` supplies the
default index path. `--pe` overrides the recorded image path (useful when the
binary moved after indexing).

| command | what it returns |
|---|---|
| `index <pe> [-o db] [--no-hash] [--quiet] [--json]` | build/rebuild an index; preserves existing annotations |
| `stats [--top N] [--json]` | counts, section table, top dispatch offsets |
| `sections [--json]` | section table with code/data role |
| `meta` | raw index metadata (JSON) |
| `strings <regex> [--limit] [--all] [--section] [--by-refs] [-i] [--json]` | matching strings, xrefs, referencing functions |
| `imports [dll[/func]] [--sites] [--limit] [--json]` | IAT slots, direct calls, thunk calls, callers |
| `exports [spec] [--limit] [--json]` | exports with labels |
| `func <rva> [--limit] [--json]` | range, callers, callees, strings, imports, dispatch slots, tables |
| `disasm <rva> [--end] [--lines] [--json]` | annotated disassembly |
| `callgraph <rva> [--depth] [--direction] [--max-nodes] [--json]` | bounded caller/callee tree |
| `vcalls [--offset\|--func] [--top] [--limit] [--json]` | indirect dispatch histogram/sites |
| `vtable <rva> [--limit] [--json]` | table at/containing an RVA, with entries |
| `xrefs <rva> [--limit] [--json]` | indexed xrefs |
| `refs <rva> [--limit] [--json]` | on-demand RIP-relative refs, including globals |
| `window <rva> [--before] [--after] [--json]` | instruction window around an RVA |
| `callsites <offset> [--window] [--func] [--refs-global] [--require-guid] [--summary] [--json]` | dispatch-site windows, globals, immediates, GUID hints |
| `trace <rva> [--value] [limits] [--json]` | backward provenance with proof verdict |
| `ptrs <rva>... [--limit] [--json]` | absolute qwords pointing at RVAs |
| `read <rva> [--len] [--json]` | hexdump |
| `scan "<pattern>" [--section] [--limit] [--no-window] [--json]` | masked byte scan mapped to functions |
| `annotate <rva> <name> [--kind] [--note] [--json]` | persist a label |
| `symbols export\|import [path] [--replace] [--json]` | annotation JSON round-trip (`-` = stdio) |
| `diff <db_a> <db_b> [--limit] [--json]` | two-build comparison |
| `groups --pattern <regex> [--limit] [--show-unref] [--all] [--json]` | strings grouped by registrar function |
| `memory-audit --function <rva>... [--headers <path>...] [--api-profile <json>] [--api N] [--json]` | header-driven API argument audit |

### AOB pattern syntax

```text
48 8B 05 ?? ?? ?? ??      spaced bytes, ?? = any byte
488B05????????            contiguous form
48 8b 05 ? ? ? ?          ? = any byte
```

Supported wildcards: `??`, `?`, `*` (a byte), and `4?`-style nibble tokens are
accepted as whole-byte wildcards. Patterns are raw-byte scans; they are not
instruction-aware. Each hit reports the RVA, section, containing function, any
annotation, and an instruction window around the hit.

### Annotations and symbols

Annotations live in the index:

```bash
remap annotate 0x1A2B30 load_config --kind func --note "startup path"
remap annotate 0x2C0040 g_config --kind global
remap annotate 0x2D1000 IThing_vtable --kind vtable

remap symbols export symbols.json
remap symbols import symbols.json --replace
```

Labels render automatically in `disasm`, `func`, `callgraph`, `xrefs`, `scan`,
`callsites`, `ptrs` and `trace`. Kinds: `func`, `global`, `vtable`, `import`,
`string`, `other`.

### Memory audit

`memory-audit` parses prototypes and integer constants from **your** headers,
then walks selected functions and reports API calls with best-effort argument
values. Nothing is hard-coded to a platform SDK.

```c
/* sample.h */
#define MY_FLAG_A 0x1
int example_open(void *object, unsigned long long flags);
```

```bash
remap memory-audit --function 0x401000 --headers ./include --json
```

A JSON profile can add prototypes or flag names without headers (`--api-profile`):

```json
{
  "apis": {
    "example_open": {
      "return_type": "int",
      "parameters": [
        {"name": "object", "type": "void *"},
        {"name": "flags", "type": "unsigned long long"}
      ]
    }
  },
  "flags": {"0x1": "MY_FLAG_A"},
  "operations": {"example_open": "acquire"}
}
```

Evidence limits: arguments are traced inside decoded basic blocks; calls clobber
volatile registers; the fifth argument is tracked at `[rsp+0x20]`; indirect
calls that are not import thunks are reported as unresolved.

---

## Profiles: slots and GUIDs

Indirect dispatch recording never assumes an interface. A call site proves only
a byte offset, so optional profiles annotate candidates.

**Slot profile** (`--slots`):

```json
{
  "interfaces": {
    "IExampleSurface": {
      "slots": [
        {"offset": 24, "slot": 3, "name": "Configure", "note": "descriptor + flags"}
      ]
    }
  }
}
```

See [`examples/slots.example.json`](examples/slots.example.json).

**GUID profile** (`--guids`) accepts a map or list of 16-byte identifiers:

```json
{"iids": {"IExampleSurface": "12345678-1234-5678-9abc-def012345678"}}
```

With a GUID profile, `callsites --require-guid` matches known identifiers. Without
one, it falls back to a structural 16-byte shape check (explicitly a heuristic).

**Named globals** (`--profile`) let call-site filters use readable names instead
of embedding RVAs on the command line:

```json
{"globals": {"device": "0x1234", "config": 8192}}
```

```bash
remap --profile profile.json callsites 0x28 --refs-global device
remap --profile profile.json callsites 0x28 --refs-global 0x1234
```

See [`examples/profile.example.json`](examples/profile.example.json).

---

## MCP server

`remap-mcp` speaks the Model Context Protocol over stdio. It exposes 20 tools:

| tool | purpose |
|---|---|
| `remap_index` | index a PE (write) |
| `remap_stats` | metadata, sections, counts, dispatch histogram |
| `remap_strings` | regex search + xrefs |
| `remap_imports` | imports, callers, sites |
| `remap_exports` | exports |
| `remap_func` | function report |
| `remap_disasm` | annotated disassembly |
| `remap_callgraph` | bounded call tree |
| `remap_xrefs` | indexed xrefs |
| `remap_refs` | on-demand RIP refs/globals |
| `remap_vcalls` | dispatch histogram/sites |
| `remap_vtable` | code-pointer table |
| `remap_callsites` | dispatch-site argument windows |
| `remap_trace` | value provenance |
| `remap_ptrs` | absolute pointers |
| `remap_read` | hexdump |
| `remap_scan` | masked AOB scan |
| `remap_annotate` | persist a label |
| `remap_symbols` | export/import annotations |
| `remap_diff` | two-build comparison |

Design notes:

- **Read-only by default.** Only `remap_index` and the annotation tools write.
- **Per-call `db`.** Any tool accepts `db`, overriding the server default, so one
  server can query several indexed images.
- **Bounded output.** Sensible default limits plus an 18,000-character text cap.
- **Dependency-resilient transport.** Uses the official `mcp` SDK when installed;
  otherwise runs the built-in newline-delimited JSON-RPC 2.0 implementation
  (`initialize`, `tools/list`, `tools/call`, `ping`, notifications).
  Force either path with `--sdk` or `--jsonrpc`.

Inspect the catalog without a client:

```bash
remap-mcp --list-tools
remap-mcp --db /abs/path/image.remap.sqlite --slots slots.json --guids guids.json --profile profile.json
```

On Windows, JSON paths may use forward slashes (`C:/tools/image.remap.sqlite`)
or escaped backslashes; forward slashes are less error-prone.

### Claude Code

```bash
claude mcp add remap -e REMAP_DB=/abs/path/image.remap.sqlite -- remap-mcp
```

Or project config (`.mcp.json`):

```json
{
  "mcpServers": {
    "remap": {
      "command": "remap-mcp",
      "args": [],
      "env": {"REMAP_DB": "/abs/path/image.remap.sqlite"}
    }
  }
}
```

### Cursor

`.cursor/mcp.json` in the project (or the global equivalent):

```json
{
  "mcpServers": {
    "remap": {
      "command": "remap-mcp",
      "args": [],
      "env": {"REMAP_DB": "/abs/path/image.remap.sqlite"}
    }
  }
}
```

### Antigravity

Open the MCP panel → **Manage MCP servers** → **View raw config**, and add:

```json
{
  "mcpServers": {
    "remap": {
      "command": "remap-mcp",
      "args": [],
      "env": {"REMAP_DB": "/abs/path/image.remap.sqlite"}
    }
  }
}
```

### Codex

`~/.codex/config.toml`:

```toml
[mcp_servers.remap]
command = "remap-mcp"
env = { REMAP_DB = "/abs/path/image.remap.sqlite" }
```

If the console script is not on `PATH`, use:

```json
{"command": "python", "args": ["-m", "remap.mcp_server"]}
```

### Agent workflow example

```text
1. remap_index  {"pe": "/data/target.exe"}
2. remap_strings {"pattern": "config|failed", "by_refs": true}
3. remap_func   {"rva": "0x1a2b30"}
4. remap_disasm {"rva": "0x1a2b30", "lines": 60}
5. remap_annotate {"rva": "0x1a2b30", "name": "load_config", "kind": "func"}
6. remap_scan   {"pattern": "48 8B 05 ?? ?? ?? ??"}
```

---

## Architecture

```text
src/remap/
├── db.py            # SQLite schema/versioning, read-only Index, annotations
├── index_pe.py      # generic x64 PE -> SQLite (functions, imports, xrefs, ...)
├── query.py         # structured query library shared by CLI + MCP
├── cli.py           # `remap` command tree and renderers
├── value_trace.py   # backward provenance (PROVEN / INFERRED / UNRESOLVED)
├── scan.py          # masked byte-pattern scanner + instruction windows
├── diff.py          # two-index comparison and anchor matching
├── memory_audit.py  # header-driven API argument audit
├── memory_ghidra.py # optional PyGhidra enrichment (lazy import)
└── mcp_server.py    # `remap-mcp` (SDK transport + zero-dependency fallback)
```

Index schema (abridged):

```text
meta(k, v)                         schema_version, pe, sha256, image_base, ...
sections(id, name, va, vsize, raw_ptr, raw_size, chars, code)
funcs(start, end, unwind)
imports(id, dll, name, ordinal, iat_rva, iat_va)
exports(name, rva, ordinal)
strings(id, rva, end, section, enc, term, text)
xrefs(target, frm, func, kind, insn)
calls(frm, func, to_, kind)
vcalls(frm, func, off, size, insn)
vtables(rva, section, count, kind, func_entries, rtti)
vtable_entries(vtable, idx, func, raw)
rtti(rva, kind, name, col_rva)
annotations(rva, name, kind, note, updated_at)
```

Indexing design:

- **Functions**: `.pdata` starts are authoritative. With a sparse/absent
  exception directory, exports and the entry point become synthetic anchors.
- **Strings**: ASCII and UTF-16LE runs per section; executable sections use a
  stricter identifier/message heuristic and are excluded from default queries.
- **Xrefs**: RIP-relative references to strings, IAT slots, tables and exports
  are found by a 4-byte displacement sweep and validated with capstone
  (instruction length and effective address must agree).
- **Calls**: direct `call`/`jmp rel32` edges are kept only when the target is a
  function start or an import thunk.
- **Dispatch sites**: indirect `call/jmp [reg+disp]` with an 8-byte-aligned
  offset in `[0, 0x1000]`; the byte offset is recorded, never a claimed type.
- **Tables**: runs of code pointers in data sections classified as
  `vtable?` or `codetable`.
- **Hashing**: SHA-256 of the image is stored in metadata (skip with
  `--no-hash`). Re-indexing preserves existing annotations.

---

## Evidence limits

`re-map` is a static map, not an oracle. It reports what it can prove and marks
what it cannot.

- **No execution, no emulation, no decompiler.** Only file bytes are parsed.
- **PE/x64/Win64 only.** No ELF, Mach-O, 32-bit or ARM support.
- **Direct control flow only.** Indirect jumps, computed calls and misaligned
  targets are unknown until resolved elsewhere.
- **No memory alias proof.** Global writers are *candidate direct
  RIP-relative* stores; indirect stores may also write the location.
- **Value tracing** follows Win64 argument registers, aligned incoming stack
  arguments and direct call edges. It assumes the ABI preserves nonvolatile
  registers across calls. Alternative origins are possibilities, not runtime
  ordering.
- **Dispatch offsets are not types.** `+0x18` at a call site proves only the
  offset; slot profiles are candidate annotations.
- **AOB scans are byte-exact.** A match may start mid-instruction; the reported
  window is informative, not a claim of instruction alignment.
- **Diff anchors are partial.** Matching uses functions with exactly one unique
  string or import reference. Unanchored functions are compared only in
  aggregate. Equal RVAs are not proof of semantic identity.
- **Strings are heuristics.** Runs can be truncated at 512 characters and
  executable-section runs are filtered aggressively.
- **Header-driven audits assume prototypes.** Verify declarations against the
  target ABI before trusting argument widths.

Always corroborate conclusions with a second source (debug info, a debugger, a
second build, or domain knowledge).

---

## Development

```bash
python -m pip install -e ".[dev]"
python -I -m unittest discover -s tests -v
python -m pytest -q
python -I tests/test_public_scrub.py -v
```

The test suite is fully self-contained: it builds tiny synthetic x64 PE images
at run time (`.pdata`, imports, exports, strings, a dispatch table, an indirect
call site) so it runs on Linux and Windows without system binaries. It covers:

- end-to-end indexing and every query family;
- the pure-Python fallback path when `numpy` is absent;
- graceful behavior when `.pdata` is missing;
- AOB scanning, annotations, symbol round-trips and re-index preservation;
- two-index diffing;
- the MCP handshake, tool listing, calls, truncation and error handling,
  including a real subprocess stdio session;
- a repository scrub that fails if any title-, vendor- or machine-specific
  string appears anywhere in the tree.

`numpy` is optional. Without it, indexing still works via a pure-Python sweep
(slower on very large images).

---

## License

MIT. See [LICENSE](LICENSE).

Use `re-map` only on binaries you are authorized to analyze. The tool is
read-only and does not circumvent protections; you are responsible for complying
with applicable law and license terms.
