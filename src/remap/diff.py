"""Index-to-index comparison for two builds of the same (or related) PE.

The comparison is deliberately narrow and evidence-friendly:

* imports and exports are compared as symbol sets;
* string runs are compared as text sets;
* functions are anchored by *unique* string and import references.  A function
  whose only anchor string moved between builds is reported as a matched,
  moved anchor instead of a coincidence of RVA.

No instruction-level matching is attempted; see the README for limits.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .db import Index, table_names


def _function_stats(ix: Index) -> dict[str, Any]:
    row = ix.conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(end-start), 0) FROM funcs"
    ).fetchone()
    count, total = int(row[0]), int(row[1])
    return {
        "count": count,
        "bytes": total,
        "mean_size": round(total / count, 2) if count else 0,
    }


def _import_set(ix: Index) -> set[str]:
    return {
        f"{row['dll']}!{row['name'] or ('#' + str(row['ordinal']))}"
        for row in ix.conn.execute("SELECT dll,name,ordinal FROM imports")
    }


def _export_set(ix: Index) -> set[str]:
    return {
        row[0]
        for row in ix.conn.execute("SELECT DISTINCT name FROM exports WHERE name IS NOT NULL")
    }


def _string_counts(ix: Index) -> dict[str, int]:
    return {
        row[0]: int(row[1])
        for row in ix.conn.execute(
            "SELECT text, COUNT(*) FROM strings WHERE text<>'' GROUP BY text"
        )
    }


def _anchor_map(ix: Index) -> dict[tuple[str, str], int]:
    """Unique string/import anchors mapped to their owning function."""
    anchors: dict[tuple[str, str], int] = {}
    for row in ix.conn.execute(
        "SELECT s.text AS t, MIN(x.func) AS f, COUNT(DISTINCT x.func) AS n "
        "FROM xrefs x JOIN strings s ON s.rva=x.target "
        "WHERE x.func<>0 AND s.text<>'' "
        "GROUP BY s.text HAVING COUNT(DISTINCT x.func)=1"
    ):
        anchors[("string", row["t"])] = int(row["f"])
    for row in ix.conn.execute(
        "SELECT i.dll AS dll, i.name AS name, i.ordinal AS ordinal, "
        "MIN(x.func) AS f, COUNT(DISTINCT x.func) AS n "
        "FROM xrefs x JOIN imports i ON i.iat_rva=x.target "
        "WHERE x.func<>0 GROUP BY i.dll, i.name, i.ordinal "
        "HAVING COUNT(DISTINCT x.func)=1"
    ):
        name = row["name"] or f"#{row['ordinal']}"
        anchors[("import", f"{row['dll']}!{name}")] = int(row["f"])
    return anchors


def _sample(values: list[Any], limit: int) -> list[Any]:
    return values[:limit]


def diff_indexes(
    db_a: str | Path,
    db_b: str | Path,
    *,
    limit: int = 40,
    slots_path: str | Path | None = None,
) -> dict[str, Any]:
    limit = max(1, min(int(limit or 40), 500))
    with Index(db_a, slots_path=slots_path) as first, Index(db_b, slots_path=slots_path) as second:
        imports_a, imports_b = _import_set(first), _import_set(second)
        exports_a, exports_b = _export_set(first), _export_set(second)
        strings_a, strings_b = _string_counts(first), _string_counts(second)
        stats_a, stats_b = _function_stats(first), _function_stats(second)
        anchors_a, anchors_b = _anchor_map(first), _anchor_map(second)

        shared_keys = sorted(set(anchors_a) & set(anchors_b), key=lambda item: (item[0], item[1]))
        anchor_samples = []
        moved = same = 0
        for kind, name in shared_keys:
            left = anchors_a[(kind, name)]
            right = anchors_b[(kind, name)]
            is_moved = left != right
            moved += int(is_moved)
            same += int(not is_moved)
            if len(anchor_samples) < limit:
                anchor_samples.append(
                    {
                        "kind": kind,
                        "anchor": name,
                        "rva_a": left,
                        "rva_b": right,
                        "label_a": first.func_label(left),
                        "label_b": second.func_label(right),
                        "moved": is_moved,
                    }
                )

        added_strings = sorted(set(strings_b) - set(strings_a))
        removed_strings = sorted(set(strings_a) - set(strings_b))
        report = {
            "db_a": str(first.db_path),
            "db_b": str(second.db_path),
            "pe_a": str(first.pe_path) if first.pe_path else None,
            "pe_b": str(second.pe_path) if second.pe_path else None,
            "same_sha256": bool(
                first.meta.get("sha256")
                and first.meta.get("sha256") == second.meta.get("sha256")
            ),
            "functions": {
                "a": stats_a,
                "b": stats_b,
                "delta_count": stats_b["count"] - stats_a["count"],
                "delta_bytes": stats_b["bytes"] - stats_a["bytes"],
            },
            "imports": {
                "a": len(imports_a),
                "b": len(imports_b),
                "added": _sample(sorted(imports_b - imports_a), limit),
                "removed": _sample(sorted(imports_a - imports_b), limit),
                "added_count": len(imports_b - imports_a),
                "removed_count": len(imports_a - imports_b),
            },
            "exports": {
                "a": len(exports_a),
                "b": len(exports_b),
                "added": _sample(sorted(exports_b - exports_a), limit),
                "removed": _sample(sorted(exports_a - exports_b), limit),
                "added_count": len(exports_b - exports_a),
                "removed_count": len(exports_a - exports_b),
            },
            "strings": {
                "a": sum(strings_a.values()),
                "b": sum(strings_b.values()),
                "distinct_a": len(strings_a),
                "distinct_b": len(strings_b),
                "added": _sample(added_strings, limit),
                "removed": _sample(removed_strings, limit),
                "added_count": len(added_strings),
                "removed_count": len(removed_strings),
            },
            "anchors": {
                "a": len(anchors_a),
                "b": len(anchors_b),
                "matched": len(shared_keys),
                "moved": moved,
                "stationary": same,
                "samples": anchor_samples,
            },
            "annotations": {
                "a": first.conn.execute("SELECT COUNT(*) FROM annotations").fetchone()[0]
                if "annotations" in table_names(first.conn)
                else 0,
                "b": second.conn.execute("SELECT COUNT(*) FROM annotations").fetchone()[0]
                if "annotations" in table_names(second.conn)
                else 0,
            },
            "limits": [
                "Anchor matching covers functions with exactly one unique string or import reference.",
                "Functions without unique anchors are compared only through aggregate counts.",
                "RVA matches are not assumed to imply semantic identity.",
            ],
        }
    return report


def render_diff(report: dict[str, Any]) -> str:
    lines = []
    lines.append(f"a: {report['db_a']}")
    lines.append(f"b: {report['db_b']}")
    if report["same_sha256"]:
        lines.append("sha256: identical in both indexes")
    lines.append("")
    funcs = report["functions"]
    lines.append(
        f"functions   a={funcs['a']['count']} b={funcs['b']['count']} "
        f"delta={funcs['delta_count']:+d}  "
        f"bytes delta={funcs['delta_bytes']:+d}"
    )
    imports = report["imports"]
    lines.append(
        f"imports     a={imports['a']} b={imports['b']} "
        f"added={imports['added_count']} removed={imports['removed_count']}"
    )
    for name in imports["added"]:
        lines.append(f"  + {name}")
    for name in imports["removed"]:
        lines.append(f"  - {name}")
    exports = report["exports"]
    lines.append(
        f"exports     a={exports['a']} b={exports['b']} "
        f"added={exports['added_count']} removed={exports['removed_count']}"
    )
    for name in exports["added"]:
        lines.append(f"  + {name}")
    for name in exports["removed"]:
        lines.append(f"  - {name}")
    strings = report["strings"]
    lines.append(
        f"strings     a={strings['a']} b={strings['b']} "
        f"added={strings['added_count']} removed={strings['removed_count']}"
    )
    for text in strings["added"]:
        lines.append(f"  + {text[:120]!r}")
    for text in strings["removed"]:
        lines.append(f"  - {text[:120]!r}")
    anchors = report["anchors"]
    lines.append(
        f"anchors     matched={anchors['matched']} moved={anchors['moved']} "
        f"stationary={anchors['stationary']}"
    )
    for sample in anchors["samples"]:
        marker = "->" if sample["moved"] else "=="
        lines.append(
            f"  {sample['kind']:<6} {sample['rva_a']:08X} {marker} "
            f"{sample['rva_b']:08X}  {sample['anchor'][:90]}"
        )
    return "\n".join(lines)
