# re-map

**Turn any x64 PE into a queryable SQLite map — for humans and AI agents.**

Index a Windows PE once, then answer questions in milliseconds: functions,
strings, imports, exports, xrefs, calls, dispatch sites, tables, RTTI. The same
structured API powers a **CLI** and a **stdio MCP server**. The image is parsed
as data and **never executed**.

```bash
remap index image.exe
remap stats
remap strings "config|failed"
remap scan "48 8B 05 ?? ?? ?? ??"
remap trace 0x1234 --value rcx
remap-mcp
```

## Install

Python 3.11+. Core deps are `pefile` and `capstone`; `numpy`, `mcp` and
`pyghidra` are optional extras.

```bash
python -m pip install .
# optional: pip install ".[mcp]"  /  ".[speed]"  /  ".[ghidra]"
# development: pip install -e ".[dev]"
```

## Give this prompt to your agent

```text
Set up and install the re-map toolkit in this repository.

1. Create and activate a virtual environment:
   python -m venv .venv
   Windows: .\.venv\Scripts\Activate.ps1
   POSIX:   source .venv/bin/activate
2. Install: python -m pip install -e ".[dev]"
3. Run the tests: python -m pytest -q
4. Verify: remap --version && remap-mcp --list-tools
5. Index the target I give you: remap index <target.exe> -o <target>.remap.sqlite
6. Show the result: remap --db <target>.remap.sqlite stats
7. Register an MCP server named "remap" using the venv's remap-mcp binary and
   env REMAP_DB=<absolute path to the .remap.sqlite file>, in the config format
   of whichever client I am using.

Do not execute the target image, do not modify it, and do not push to git.
Report the index path, function count, and any errors.
```

## Quickstart

```bash
remap index /path/to/image.exe                    # writes <stem>.remap.sqlite
export REMAP_DB=/path/to/image.remap.sqlite       # Windows: set REMAP_DB=...
remap stats
remap func 0x1A2B30
remap disasm 0x1A2B30 --lines 40
remap annotate 0x1A2B30 load_config --kind func --note "startup path"
remap symbols export symbols.json
```

All addresses are RVAs. Global flags (`--db`, `--pe`, `--slots`, `--guids`,
`--profile`) work before or after the subcommand. `--pe` overrides a moved image.

## CLI

```text
index <pe> [-o db]                 build/rebuild an index (keeps annotations)
stats | sections | meta            counts, sections, metadata
strings <regex> [--by-refs]        strings with xrefs and functions
imports [dll[/func]] [--sites]     IAT slots, callers, exact call sites
exports [spec]                     exports
func <rva>                         callers, callees, strings, imports, slots
disasm <rva> [--lines]             annotated disassembly
callgraph <rva> [--depth]          bounded caller/callee tree
vcalls [--offset|--func]           indirect dispatch histogram/sites
vtable <rva>                       code-pointer table and entries
xrefs <rva> | refs <rva>           indexed xrefs / on-demand RIP refs
window <rva>                       instruction window
callsites <offset>                 dispatch-site argument windows
trace <rva> --value <rcx|rdx|...>  backward provenance
ptrs <rva>... | read <rva>         pointers / hexdump
scan "<pattern>" [--section]       masked AOB scan mapped to functions
annotate <rva> <name>              persist a function/global/table label
symbols export|import [json]       annotation round-trip
diff <db_a> <db_b>                 two-build comparison
groups --pattern <regex>           strings grouped by registrar function
memory-audit --function <rva> --headers <path>
```

Most commands accept `--json`. AOB patterns use `??`, `?` or `*` as wildcards.
Annotations render in `disasm`, `func`, `callgraph`, `xrefs`, `scan` and `trace`.

### Evidence model

- `.pdata` is the function authority; exports and the entry point are fallbacks.
- Xrefs are validated RIP-relative references; calls are validated `rel32` edges.
- Value tracing follows direct control flow and Win64 argument registers only.
- Dispatch offsets prove an offset, not an interface. Memory aliasing is not
  proven. Diff anchors cover functions with unique string/import references.
- PE/x64 only, static only, no decompiler required.

## MCP server

`remap-mcp` exposes 20 tools over stdio: `remap_index`, `remap_stats`,
`remap_strings`, `remap_imports`, `remap_exports`, `remap_func`, `remap_disasm`,
`remap_callgraph`, `remap_xrefs`, `remap_refs`, `remap_vcalls`, `remap_vtable`,
`remap_callsites`, `remap_trace`, `remap_ptrs`, `remap_read`, `remap_scan`,
`remap_annotate`, `remap_symbols`, `remap_diff`.

Every tool accepts `db` per call, defaults to `REMAP_DB`/`--db`, and enforces
bounded output. The official `mcp` SDK is used when installed; otherwise a
built-in zero-dependency JSON-RPC 2.0 transport runs. Force either with
`--sdk` or `--jsonrpc`.

```json
{
  "mcpServers": {
    "remap": {
      "command": "remap-mcp",
      "env": {"REMAP_DB": "C:/tools/target.remap.sqlite"}
    }
  }
}
```

Claude Code:

```bash
claude mcp add remap -e REMAP_DB=C:/tools/target.remap.sqlite -- remap-mcp
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.remap]
command = "remap-mcp"
env = { REMAP_DB = "C:/tools/target.remap.sqlite" }
```

The JSON snippet above also works for Cursor (`.cursor/mcp.json`) and for the
Antigravity MCP panel's raw config. Use `python -m remap.mcp_server` as the
command if the console script is not on `PATH`.

## Performance (measured)

Windows 11, Python 3.12, warm cache, library API.

| image | size | functions | index time | index size |
|---|---:|---:|---:|---:|
| `notepad.exe` | 352 KB | 386 | 0.38 s | 0.5 MB |
| `shell32.dll` | 7.9 MiB | 23,540 | 11.1 s | 10.8 MB |

Warm queries on the 8.3 MB image: stats 3 ms, strings 42 ms, 200-instruction
disasm 15 ms, AOB scan 14 ms, value trace 1.4 ms.

## Architecture

```text
src/remap/
├── db.py            SQLite schema, read-only Index, annotations, profiles
├── index_pe.py      generic x64 PE -> SQLite
├── query.py         structured query library (CLI + MCP)
├── cli.py           remap command tree
├── value_trace.py   PROVEN / INFERRED / UNRESOLVED provenance
├── scan.py          masked byte scanner + windows
├── diff.py          index-to-index comparison
├── memory_audit.py  header-driven API argument audit
├── memory_ghidra.py optional PyGhidra enrichment
└── mcp_server.py    remap-mcp (SDK + JSON-RPC fallback)
```

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
python -I -m unittest discover -s tests -v
python -I tests/test_public_scrub.py -v
```

Tests build synthetic x64 PEs at run time and run on Linux and Windows. The
scrub test fails if a title-, vendor- or machine-specific string enters the tree.

MIT licensed. Use only on binaries you are authorized to analyze.
