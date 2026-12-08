"""Conservative backward value-provenance tracing.

The tracer is deliberately evidence-oriented: it reports the instructions and
control-flow boundaries used to derive a value, keeps alternative origins
separate, and records unresolved/indirect effects instead of hiding them.

Verdicts
--------
``PROVEN``      every leaf is a constant, address, or modeled input on the
                traced direct control-flow paths.
``INFERRED``    only open inputs/alternatives remain; no hard unknown.
``UNRESOLVED``  an indirect branch, unmodeled write, or cycle blocks proof.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, replace
from typing import Any

from capstone import CS_AC_WRITE, CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import (
    X86_INS_CALL,
    X86_INS_RET,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_RIP,
)

ARG_REGISTERS = ("rcx", "rdx", "r8", "r9")
VOLATILE_REGISTERS = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}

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

COPY_MNEMONICS = {
    "mov", "movabs", "movzx", "movsx", "movsxd", "movd", "movq", "vmovd", "vmovq",
    "movups", "movaps", "movdqa", "movdqu", "vmovups", "vmovaps", "vmovdqa", "vmovdqu",
    "movnti", "movntdq", "movntps", "movntpd",
}
READWRITE_MNEMONICS = {
    "add", "adc", "sub", "sbb", "and", "or", "xor", "inc", "dec", "neg", "not",
    "shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr", "bt", "bts", "btr", "btc",
    "xadd", "xchg",
}
NO_MEMORY_WRITE_MNEMONICS = {"cmp", "test", "lea", "nop"}


@dataclass(frozen=True)
class Location:
    kind: str                    # reg, stack, global, memexpr
    name: str = ""               # register family for reg
    base: str = ""               # base register family for memory
    index: str = ""
    scale: int = 1
    disp: int = 0
    width: int = 8
    rva: int = 0                 # absolute image RVA for global memory


def canon_reg(name: str | None) -> str:
    return REGISTER_NAMES.get((name or "").lower(), (name or "").lower())


def parse_value_spec(text: str) -> Location:
    """Parse rcx, ecx, [rsp+0x20], rsp+0x20, stack5, or mem:0x123456."""
    value = text.strip().lower()
    if not value:
        raise ValueError("empty value specification")
    if value.startswith("mem:") or value.startswith("global:"):
        raw = value.split(":", 1)[1]
        return Location("global", rva=int(raw, 0), width=8)
    if value == "stack5":
        return Location("stack", base="rsp", disp=0x20, width=8)
    if value in REGISTER_NAMES:
        return Location("reg", name=REGISTER_NAMES[value], width=8)

    match = re.fullmatch(
        r"\[?\s*([a-z][a-z0-9]*)\s*(?:(\+|-)\s*(0x[0-9a-f]+|\d+))?\s*\]?",
        value,
    )
    if match:
        base = canon_reg(match.group(1))
        if base in {"rsp", "rbp"}:
            magnitude = int(match.group(3) or "0", 0)
            disp = magnitude if match.group(2) != "-" else -magnitude
            return Location("stack", base=base, disp=disp, width=8)
    raise ValueError(
        f"unsupported value {text!r}; use a register, [rsp+0xNN], [rbp+0xNN], "
        "stack5, or mem:0xRVA"
    )


def loc_key(loc: Location):
    return (loc.kind, loc.name, loc.base, loc.index, loc.scale, loc.disp, loc.width, loc.rva)


def loc_to_dict(loc: Location) -> dict[str, Any]:
    out = {"kind": loc.kind, "width": loc.width}
    if loc.name:
        out["register"] = loc.name
    if loc.base:
        out["base"] = loc.base
    if loc.index:
        out["index"] = loc.index
        out["scale"] = loc.scale
    if loc.disp:
        out["disp"] = loc.disp
    if loc.rva:
        out["rva"] = loc.rva
    return out


def overlap(start1: int, width1: int, start2: int, width2: int) -> bool:
    return start1 < start2 + width2 and start2 < start1 + width1


def same_location(a: Location, b: Location) -> bool:
    if a.kind != b.kind:
        return False
    if a.kind == "global":
        return overlap(a.rva, a.width, b.rva, b.width)
    if a.kind == "stack":
        return a.base == b.base and a.index == b.index and overlap(
            a.disp, a.width, b.disp, b.width
        )
    return loc_key(a) == loc_key(b)


def memory_covers(writer: Location, wanted: Location) -> bool:
    """Whether ``writer`` replaces every byte of the wanted location."""
    if writer.kind != wanted.kind:
        return False
    if writer.kind == "global":
        return writer.rva <= wanted.rva and writer.rva + writer.width >= wanted.rva + wanted.width
    if writer.kind == "stack":
        return (
            writer.base == wanted.base
            and writer.index == wanted.index
            and writer.disp <= wanted.disp
            and writer.disp + writer.width >= wanted.disp + wanted.width
        )
    return same_location(writer, wanted)


def direct_target(ins) -> int | None:
    if len(ins.operands) == 1 and ins.operands[0].type == X86_OP_IMM:
        return int(ins.operands[0].imm)
    return None


def conditional_branch(ins) -> bool:
    return (ins.mnemonic.startswith("j") and ins.mnemonic != "jmp") or ins.mnemonic in {
        "loop",
        "loope",
        "loopne",
    }


def branch_target_in_function(ins, start: int, end: int) -> int | None:
    if ins.mnemonic == "jmp" or conditional_branch(ins):
        target = direct_target(ins)
        if target is not None and start <= target < end:
            return target
    return None


class FunctionView:
    """Linear capstone decode plus a direct-branch CFG for one function."""

    def __init__(self, tracer: "ValueTracer", start: int):
        self.tracer = tracer
        self.start = start
        self.end = tracer.remap.func_end(start)
        self.code = tracer.remap.read_rva(start, self.end - start)
        self.insns = list(tracer.md.disasm(self.code, start))
        if not self.insns:
            raise ValueError(f"no decodable instructions in function {start:08X}")
        self.by_addr = {ins.address: i for i, ins in enumerate(self.insns)}
        self.blocks = []
        self.block_by_start = {}
        self.block_of_insn = {}
        self.indirect_jumps = []
        self.misaligned_targets = []
        self._build_cfg()

    def _build_cfg(self):
        start, end = self.start, self.end
        leader_indices = {0}
        for i, ins in enumerate(self.insns):
            target = branch_target_in_function(ins, start, end)
            if target is not None:
                target_index = self.by_addr.get(target)
                if target_index is not None:
                    leader_indices.add(target_index)
                else:
                    self.misaligned_targets.append((ins.address, target))
            terminates = (
                ins.mnemonic == "jmp"
                or conditional_branch(ins)
                or ins.mnemonic in {"ret", "retf", "iret", "iretq", "ud2", "int3"}
            )
            if terminates and i + 1 < len(self.insns):
                leader_indices.add(i + 1)

        leaders = sorted(i for i in leader_indices if i < len(self.insns))
        for pos, first in enumerate(leaders):
            last = (leaders[pos + 1] - 1) if pos + 1 < len(leaders) else len(self.insns) - 1
            block = {
                "id": len(self.blocks),
                "first": first,
                "last": last,
                "start": self.insns[first].address,
                "end": self.insns[last].address + self.insns[last].size,
                "successors": [],
                "predecessors": [],
            }
            self.blocks.append(block)
            self.block_by_start[block["start"]] = block["id"]
            for i in range(first, last + 1):
                self.block_of_insn[i] = block["id"]

        for block in self.blocks:
            last_index = block["last"]
            ins = self.insns[last_index]
            successors = []
            target = branch_target_in_function(ins, self.start, self.end)
            if target is not None and target in self.block_by_start:
                successors.append(self.block_by_start[target])
            falls_through = ins.mnemonic not in {
                "jmp", "ret", "retf", "iret", "iretq", "ud2", "int3"
            }
            next_addr = ins.address + ins.size
            if falls_through and next_addr in self.block_by_start:
                fallthrough = self.block_by_start[next_addr]
                if fallthrough not in successors:
                    successors.append(fallthrough)
            block["successors"] = successors
            for successor in successors:
                self.blocks[successor]["predecessors"].append(block["id"])

    def point(self, rva: int):
        index = self.by_addr.get(rva)
        if index is None:
            raise ValueError(f"{rva:08X} is not an instruction boundary in {self.tracer.remap.func_label(self.start)}")
        return self.block_of_insn[index], index


class ValueTracer:
    def __init__(
        self,
        remap,
        *,
        max_depth=8,
        max_nodes=120,
        max_callers=8,
        max_writers=8,
        max_alternatives=6,
    ):
        self.remap = remap
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.max_callers = max_callers
        self.max_writers = max_writers
        self.max_alternatives = max_alternatives
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.md.skipdata = True
        self.views: dict[int, FunctionView] = {}
        self.memo = {}
        self.active = set()
        self.memory_active = set()
        self.node_count = 0
        self.limit_hits = 0
        self.warnings = []
        self._warned = set()
        self.ref_cache = {}
        self._disk_ref_cache = None

    def warn_once(self, key: str, text: str):
        if key not in self._warned:
            self._warned.add(key)
            self.warnings.append(text)

    def view(self, function: int) -> FunctionView:
        if function not in self.views:
            self.views[function] = FunctionView(self, function)
        return self.views[function]

    def node(self, kind: str, **fields):
        if self.node_count >= self.max_nodes and kind != "limit":
            self.limit_hits += 1
            return {"kind": "limit", "reason": "node cap"}
        self.node_count += 1
        return {"kind": kind, **fields}

    def trace(self, site: int, spec: str) -> dict[str, Any]:
        function = self.remap.func_of(site)
        if not function:
            raise ValueError(f"{site:08X} is not inside an indexed function")
        loc = parse_value_spec(spec)
        view = self.view(function)
        block, index = view.point(site)
        root = self.trace_point(function, block, index, loc, 0)
        stats = summarize(root)
        status = "partial" if stats["unresolved"] or stats["truncated"] else "complete"
        if stats["blocking"]:
            proof = "UNRESOLVED"
        elif stats["open"] or stats["alternatives"] or self.warnings:
            proof = "INFERRED"
        else:
            proof = "PROVEN"
        return {
            "site": site,
            "function": function,
            "function_label": self.remap.func_label(function),
            "value": spec,
            "canonical_value": loc_to_dict(loc),
            "direction": "backward",
            "status": status,
            "proof": proof,
            "root": root,
            "evidence_rvas": sorted(stats["evidence"]),
            "stats": {
                "nodes": self.node_count,
                "functions": len(self.views),
                "leaves": stats["leaves"],
                "joins": stats["joins"],
                "unresolved": stats["unresolved"],
            },
            "limits": [
                "Direct control flow only; indirect branches and misaligned targets are explicit unknowns.",
                "Memory aliasing is not proven. Direct RIP-relative writers are candidates; "
                "indirect stores and overlapping writes starting at another address may also "
                "write the location.",
                "Cross-location propagation follows Win64 argument registers, aligned incoming "
                "stack arguments, and direct call edges only.",
                "Nonvolatile register preservation across calls is an ABI assumption.",
                "Alternative control-flow/writer origins are possibilities, not runtime-ordered "
                "or frequency-ranked evidence.",
                *self.warnings,
            ],
        }

    # ---- core backward scan -------------------------------------------------

    def trace_point(self, function: int, block_id: int, end_index: int, loc: Location, depth: int):
        if depth > self.max_depth:
            return self.node("limit", reason="depth cap", location=loc_to_dict(loc))
        key = (function, block_id, end_index, loc_key(loc), depth)
        active_key = (function, block_id, end_index, loc_key(loc))
        if key in self.memo:
            return self.memo[key]
        if active_key in self.active:
            return self.node("cycle", reason="control-flow or data-flow cycle", location=loc_to_dict(loc))

        view = self.view(function)
        block = view.blocks[block_id]
        self.active.add(active_key)
        try:
            result = None
            for index in range(min(end_index, block["last"] + 1) - 1, block["first"] - 1, -1):
                ins = view.insns[index]
                transition = self.stack_transition(view, block_id, index, loc, depth)
                if transition is not loc:
                    if isinstance(transition, Location):
                        loc = transition
                        continue
                    result = transition
                    break
                write = self.writes_location(ins, loc)
                if write is not None:
                    result = self.definition_from_instruction(view, block_id, index, loc, write, depth)
                    break
                if ins.id == X86_INS_CALL:
                    call_result = self.call_interference(view, block_id, index, loc, depth)
                    if call_result is not None:
                        result = call_result
                        break
            if result is None:
                result = self.at_block_start(view, block_id, loc, depth)

            if result.get("kind") != "cycle":
                self.memo[key] = result
            return result
        finally:
            self.active.remove(active_key)

    def at_block_start(self, view: FunctionView, block_id: int, loc: Location, depth: int):
        block = view.blocks[block_id]
        preds = block["predecessors"]
        if not preds:
            if block["first"] == 0:
                return self.function_input(view.start, loc, depth)
            if loc.kind == "global":
                return self.memory_origin(loc, depth)
            return self.node(
                "control-flow",
                reason="no direct predecessor; likely entered through an indirect or unindexed branch",
                function=view.start,
                block=block["start"],
                location=loc_to_dict(loc),
            )
        if len(preds) == 1:
            pred = preds[0]
            return self.trace_point(view.start, pred, view.blocks[pred]["last"] + 1, loc, depth + 1)

        children = []
        for pred in preds[: self.max_alternatives]:
            child = self.trace_point(view.start, pred, view.blocks[pred]["last"] + 1, loc, depth + 1)
            children.append(
                {
                    "kind": "path",
                    "from_block": view.blocks[pred]["start"],
                    "input": child,
                }
            )
        truncated = len(preds) > self.max_alternatives
        if truncated:
            self.limit_hits += 1
        return self.node(
            "join",
            reason="multiple direct control-flow predecessors",
            function=view.start,
            block=block["start"],
            predecessor_count=len(preds),
            truncated=truncated,
            inputs=children,
        )

    # ---- instruction semantics ---------------------------------------------

    def stack_transition(self, view, block_id: int, index: int, loc: Location, depth: int):
        """Map an rsp-relative location across a stack-pointer adjustment.

        ``loc.disp`` is expressed relative to rsp after the instruction.  To
        move backwards, add the instruction's rsp delta (new-old) to that disp.
        """
        if loc.kind != "stack":
            return loc
        ins = view.insns[index]
        mnemonic = ins.mnemonic
        operands = list(ins.operands)
        if loc.base != "rsp":
            _read, written = ins.regs_access()
            if any(canon_reg(ins.reg_name(reg)) == loc.base for reg in written):
                return self.node(
                    "unknown",
                    reason=f"frame-base register {loc.base} is redefined",
                    site=ins.address,
                    function=view.start,
                    instruction=f"{mnemonic} {ins.op_str}",
                    location=loc_to_dict(loc),
                )
            return loc
        if mnemonic == "push":
            if loc.disp >= 0 and loc.disp + loc.width <= 8:
                inputs = []
                if operands:
                    inputs.append(self.operand_node(view, block_id, index, ins, operands[0], depth))
                return self.node(
                    "expression",
                    op="push",
                    site=ins.address,
                    function=view.start,
                    instruction=f"{mnemonic} {ins.op_str}",
                    location=loc_to_dict(loc),
                    conditional=False,
                    inputs=inputs or [self.node("unknown", reason="push operand unavailable")],
                )
            return replace(loc, disp=loc.disp - 8)
        if mnemonic == "pop":
            return replace(loc, disp=loc.disp + 8)
        if mnemonic in {"sub", "add"} and len(operands) == 2:
            dest, src = operands
            if (
                dest.type == X86_OP_REG
                and canon_reg(ins.reg_name(dest.reg)) == "rsp"
                and src.type == X86_OP_IMM
            ):
                delta = -int(src.imm) if mnemonic == "sub" else int(src.imm)
                return replace(loc, disp=loc.disp + delta)
        if mnemonic in {"call", "ret", "retf", "iret", "iretq"}:
            return loc
        _read, written = ins.regs_access()
        if any(canon_reg(ins.reg_name(reg)) == "rsp" for reg in written) or mnemonic in {
            "enter",
            "leave",
        }:
            return self.node(
                "unknown",
                reason="stack-pointer coordinate changes through an unmodeled rsp write",
                site=ins.address,
                function=view.start,
                instruction=f"{mnemonic} {ins.op_str}",
                location=loc_to_dict(loc),
            )
        return loc

    def mem_location(self, ins, op) -> Location:
        disp = int(op.mem.disp)
        if op.mem.base == X86_REG_RIP:
            return Location("global", rva=int(ins.address + ins.size + disp), width=int(op.size))
        base = canon_reg(ins.reg_name(op.mem.base)) if op.mem.base else ""
        index = canon_reg(ins.reg_name(op.mem.index)) if op.mem.index else ""
        if base in {"rsp", "rbp"} and not index and not op.mem.segment:
            return Location("stack", base=base, disp=disp, width=int(op.size))
        return Location(
            "memexpr",
            base=base,
            index=index,
            scale=int(op.mem.scale),
            disp=disp,
            width=int(op.size),
        )

    def memory_operand_is_written(self, ins, op, operand_index: int) -> bool:
        if op.type != X86_OP_MEM:
            return False
        if op.access & CS_AC_WRITE:
            return True
        if ins.mnemonic in NO_MEMORY_WRITE_MNEMONICS:
            return False
        return operand_index == 0 and (
            ins.mnemonic in COPY_MNEMONICS or ins.mnemonic in READWRITE_MNEMONICS
        )

    def writes_location(self, ins, loc: Location):
        if loc.kind == "reg":
            _read, written = ins.regs_access()
            if any(canon_reg(ins.reg_name(reg)) == loc.name for reg in written):
                width = 8
                for operand_index, op in enumerate(ins.operands):
                    if op.type == X86_OP_REG and canon_reg(ins.reg_name(op.reg)) == loc.name:
                        if operand_index == 0 or (op.access & CS_AC_WRITE):
                            width = int(op.size)
                            break
                conditional = ins.mnemonic.startswith("cmov")
                partial = width not in (4, 8)
                return {
                    "kind": "reg",
                    "conditional": conditional,
                    "width": width,
                    "partial": partial,
                }
            return None

        if loc.kind not in {"global", "stack"}:
            return None
        for operand_index, op in enumerate(ins.operands):
            if not self.memory_operand_is_written(ins, op, operand_index):
                continue
            actual = self.mem_location(ins, op)
            if same_location(actual, loc):
                conditional = ins.mnemonic.startswith("cmov")
                return {
                    "kind": "mem",
                    "operand": op,
                    "actual": actual,
                    "conditional": conditional,
                    "partial": not memory_covers(actual, loc),
                }
            if actual.kind == "memexpr":
                self.warn_once(
                    "indirect-alias",
                    "Indirect memory writes were encountered; alias exclusion is not proven.",
                )
        return None

    def constant_node(self, value: int, width: int = 8, site: int | None = None):
        return self.node("constant", value=value & ((1 << (width * 8)) - 1), width=width, site=site)

    def operand_node(self, view, block_id: int, index: int, ins, op, depth: int):
        if op.type == X86_OP_IMM:
            return self.constant_node(int(op.imm), int(op.size), ins.address)
        if op.type == X86_OP_REG:
            loc = Location("reg", name=canon_reg(ins.reg_name(op.reg)), width=int(op.size))
            return self.trace_point(view.start, block_id, index, loc, depth + 1)
        if op.type != X86_OP_MEM:
            return self.node("unknown", reason="unsupported operand kind", site=ins.address)

        mem = self.mem_location(ins, op)
        if mem.kind in {"global", "stack"}:
            return self.trace_point(view.start, block_id, index, mem, depth + 1)

        inputs = []
        for reg_name in (mem.base, mem.index):
            if reg_name:
                reg_loc = Location("reg", name=reg_name, width=8)
                inputs.append(self.trace_point(view.start, block_id, index, reg_loc, depth + 1))
        return self.node(
            "memory-read",
            reason="read through a non-RIP/non-frame memory expression; aliasing and contents are unresolved",
            location=loc_to_dict(mem),
            site=ins.address,
            inputs=inputs,
        )

    def lea_inputs(self, view, block_id: int, index: int, ins, op, depth: int):
        if op.type != X86_OP_MEM:
            return [self.node("unknown", reason="lea source is not memory-shaped", site=ins.address)], None
        if op.mem.base == X86_REG_RIP:
            rva = int(ins.address + ins.size + op.mem.disp)
            return [self.node("address", rva=rva, width=8, site=ins.address)], None
        mem = self.mem_location(ins, op)
        inputs = []
        for reg_name in (mem.base, mem.index):
            if reg_name:
                inputs.append(
                    self.trace_point(
                        view.start, block_id, index, Location("reg", name=reg_name, width=8), depth + 1
                    )
                )
        return inputs, loc_to_dict(mem)

    def definition_from_instruction(self, view, block_id: int, index: int, loc: Location, write, depth: int):
        ins = view.insns[index]
        mnemonic = ins.mnemonic
        operands = list(ins.operands)

        if (
            mnemonic == "xor"
            and len(operands) == 2
            and operands[0].type == operands[1].type == X86_OP_REG
            and operands[0].reg == operands[1].reg
        ):
            return self.node(
                "constant",
                value=0,
                width=int(operands[0].size),
                site=ins.address,
                function=view.start,
                instruction=f"{mnemonic} {ins.op_str}",
            )

        inputs = []
        addressing = None
        if mnemonic == "vzeroupper":
            inputs.append(self.trace_point(view.start, block_id, index, loc, depth + 1))
        elif mnemonic == "lea" and len(operands) == 2:
            inputs, addressing = self.lea_inputs(view, block_id, index, ins, operands[1], depth)
        elif len(operands) >= 2:
            inputs.append(self.operand_node(view, block_id, index, ins, operands[1], depth))
        elif len(operands) == 1 and mnemonic == "pop":
            inputs.append(
                self.node("unknown", reason="pop provenance requires stack-pointer modeling", site=ins.address)
            )
        elif mnemonic in {"inc", "dec", "neg", "not"}:
            inputs.append(self.trace_point(view.start, block_id, index, loc, depth + 1))

        readwrite = (
            mnemonic in READWRITE_MNEMONICS
            or write.get("conditional")
            or write.get("partial")
            or (len(operands) >= 2 and mnemonic not in COPY_MNEMONICS and mnemonic != "lea")
        )
        if readwrite and mnemonic != "xor":
            inputs.insert(0, self.trace_point(view.start, block_id, index, loc, depth + 1))

        if mnemonic == "xchg":
            inputs.append(self.node("unknown", reason="xchg exchanges two locations", site=ins.address))
        if not inputs:
            return self.node(
                "unknown",
                reason=f"write semantics for {mnemonic!r} are not modeled",
                site=ins.address,
                function=view.start,
                instruction=f"{mnemonic} {ins.op_str}",
                location=loc_to_dict(loc),
            )

        return self.node(
            "expression",
            op=mnemonic,
            site=ins.address,
            function=view.start,
            instruction=f"{mnemonic} {ins.op_str}",
            location=loc_to_dict(loc),
            addressing=addressing,
            conditional=bool(write.get("conditional")),
            inputs=inputs,
        )

    # ---- calls, function boundaries, and memory boundaries ------------------

    def import_for_thunk(self, rva: int):
        row = self.remap.conn.execute(
            "SELECT target FROM xrefs WHERE frm=? AND kind='iat' LIMIT 1", (rva,)
        ).fetchone()
        if row:
            return self.remap.import_by_iat.get(row[0])
        return None

    def call_interference(self, view, block_id: int, index: int, loc: Location, depth: int):
        ins = view.insns[index]
        if loc.kind == "reg":
            if loc.name == "rax":
                return self.call_result(view, block_id, index, depth)
            if loc.name in VOLATILE_REGISTERS:
                return self.node(
                    "unknown",
                    reason=f"{loc.name} is caller-saved and may be clobbered by this call",
                    site=ins.address,
                    function=view.start,
                    instruction=f"{ins.mnemonic} {ins.op_str}",
                )
            return None

        if loc.kind == "global":
            candidates = self.memory_origin(loc, depth + 1)
            return self.node(
                "memory-interference",
                reason="an intervening call may write this global; direct static writers are "
                "candidates rather than ordered provenance",
                site=ins.address,
                function=view.start,
                instruction=f"{ins.mnemonic} {ins.op_str}",
                inputs=[candidates],
            )
        if loc.kind in {"stack", "memexpr"}:
            return self.node(
                "memory-interference",
                reason="an intervening call may write this memory location",
                site=ins.address,
                function=view.start,
                instruction=f"{ins.mnemonic} {ins.op_str}",
                location=loc_to_dict(loc),
            )
        return None

    def call_result(self, view, block_id: int, index: int, depth: int):
        ins = view.insns[index]
        target = direct_target(ins)
        base = {
            "site": ins.address,
            "function": view.start,
            "instruction": f"{ins.mnemonic} {ins.op_str}",
        }
        if target is None:
            return self.node("unknown", reason="indirect call result", **base)
        if not self.remap.func_end(target):
            imp = self.import_for_thunk(target)
            detail = {"target": target, **base}
            if imp:
                detail["import"] = f"{imp['dll']}!{imp['name'] or imp['ordinal']}"
            return self.node(
                "external-result",
                reason="return value produced outside the indexed code",
                **detail,
            )

        callee_view = self.view(target)
        returns = [
            i for i, x in enumerate(callee_view.insns) if x.id == X86_INS_RET or x.mnemonic == "ret"
        ]
        if not returns:
            return self.node(
                "unknown",
                reason="direct call target has no indexed ret; tail-call or non-returning exit is not modeled",
                target=target,
                **base,
            )
        children = []
        for ret_index in returns[: self.max_alternatives]:
            ret_block = callee_view.block_of_insn[ret_index]
            child = self.trace_point(
                target, ret_block, ret_index, Location("reg", name="rax", width=8), depth + 1
            )
            children.append(
                {
                    "kind": "return-path",
                    "site": callee_view.insns[ret_index].address,
                    "input": child,
                }
            )
        truncated = len(returns) > self.max_alternatives
        if truncated:
            self.limit_hits += 1
        return self.node(
            "call-result",
            target=target,
            returns=len(returns),
            truncated=truncated,
            inputs=children,
            **base,
        )

    def parameter_origin(self, function: int, shown_loc: Location, trace_loc: Location, reason: str, depth: int):
        key = ("parameter", function, loc_key(shown_loc))
        if key in self.active:
            return self.node(
                "cycle",
                reason="recursive caller chain",
                function=function,
                location=loc_to_dict(shown_loc),
            )
        rows = self.remap.conn.execute(
            "SELECT frm,func,kind FROM calls WHERE to_=? AND func IS NOT NULL AND func<>0 "
            "ORDER BY frm LIMIT ?",
            (function, self.max_callers + 1),
        ).fetchall()
        if not rows:
            return self.node(
                "input",
                reason=f"{reason}; no indexed direct callers",
                function=function,
                location=loc_to_dict(shown_loc),
            )

        self.active.add(key)
        try:
            children = []
            for row in rows[: self.max_callers]:
                caller, site, edge_kind = int(row["func"]), int(row["frm"]), row["kind"]
                try:
                    caller_view = self.view(caller)
                    caller_block, caller_index = caller_view.point(site)
                    child = self.trace_point(caller, caller_block, caller_index, trace_loc, depth + 1)
                except (ValueError, KeyError) as exc:
                    child = self.node("unknown", reason=str(exc), site=site, function=caller)
                children.append(
                    {
                        "kind": "caller-edge",
                        "function": caller,
                        "site": site,
                        "edge": edge_kind,
                        "caller_location": loc_to_dict(trace_loc),
                        "input": child,
                    }
                )
            truncated = len(rows) > self.max_callers
            if truncated:
                self.limit_hits += 1
            return self.node(
                "parameter",
                reason=f"{reason}; traced through indexed direct callers",
                function=function,
                location=loc_to_dict(shown_loc),
                callers=len(rows),
                truncated=truncated,
                inputs=children,
            )
        finally:
            self.active.remove(key)

    def function_input(self, function: int, loc: Location, depth: int):
        if loc.kind == "global":
            return self.memory_origin(loc, depth)
        if loc.kind == "stack":
            # At callee entry, argument N >= 5 lives at rsp+0x28+8*(N-5).
            # The same address is rsp+0x20+8*(N-5) in the caller immediately
            # before its call pushes the return address.
            if loc.base == "rsp" and loc.disp >= 0x28 and (loc.disp - 0x28) % 8 == 0:
                caller_loc = replace(loc, disp=loc.disp - 8)
                arg_index = 5 + (loc.disp - 0x28) // 8
                return self.parameter_origin(
                    function,
                    loc,
                    caller_loc,
                    f"incoming Win64 stack argument #{arg_index}",
                    depth,
                )
            return self.node(
                "input",
                reason="memory location was not written on the traced local path",
                function=function,
                location=loc_to_dict(loc),
            )
        if loc.kind == "memexpr" or loc.kind != "reg" or loc.name not in ARG_REGISTERS:
            kind = "register" if loc.kind == "reg" else "memory"
            return self.node(
                "input",
                reason=f"{kind} value at function entry",
                function=function,
                location=loc_to_dict(loc),
            )
        return self.parameter_origin(
            function, loc, loc, f"incoming Win64 argument {loc.name}", depth
        )

    def ref_cache_path(self):
        db_path = getattr(self.remap, "db_path", None)
        if db_path is None:
            return None
        return db_path.with_name(db_path.stem + ".refs.json")

    def disk_refs(self):
        if self._disk_ref_cache is not None:
            return self._disk_ref_cache
        self._disk_ref_cache = {}
        path = self.ref_cache_path()
        if path is None or not path.exists():
            return self._disk_ref_cache
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw.get("sha256") != self.remap.meta.get("sha256"):
                return self._disk_ref_cache
            targets = raw.get("targets", {})
            if isinstance(targets, dict):
                self._disk_ref_cache = targets
        except (OSError, ValueError, TypeError):
            pass
        return self._disk_ref_cache

    def persist_refs(self, rva: int, rows):
        path = self.ref_cache_path()
        self._disk_ref_cache = dict(self.disk_refs())
        self._disk_ref_cache[f"{rva:08X}"] = rows
        if path is None:
            return
        if os.environ.get("REMAP_TRACE_CACHE", "").lower() not in {"1", "true", "yes"}:
            # Read-only by default: tracing never writes to the index directory
            # unless the user explicitly opts into an on-disk reference cache.
            return
        try:
            data = {
                "sha256": self.remap.meta.get("sha256", ""),
                "targets": dict(self.disk_refs()),
            }
            data["targets"][f"{rva:08X}"] = rows
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
            os.replace(tmp, path)
        except (OSError, TypeError, ValueError):
            # The cache is an optimization; tracing remains correct without it.
            pass

    def rip_references(self, rva: int):
        """On-demand RIP-relative references, including unindexed globals."""
        if rva in self.ref_cache:
            return self.ref_cache[rva]
        disk_key = f"{rva:08X}"
        disk_rows = self.disk_refs().get(disk_key)
        if isinstance(disk_rows, list):
            try:
                rows = [
                    {
                        "frm": int(row["frm"]),
                        "func": int(row.get("func") or 0),
                        "insn": str(row.get("insn", "")),
                    }
                    for row in disk_rows
                ]
                self.ref_cache[rva] = rows
                return rows
            except (KeyError, TypeError, ValueError):
                pass
        found = {}
        for row in self.remap.xrefs_to(rva):
            found[int(row["frm"])] = {
                "frm": int(row["frm"]),
                "func": int(row["func"] or 0),
                "insn": row["insn"],
            }
        try:
            from .index_pe import _rel32_candidates
        except ImportError:  # pragma: no cover
            _rel32_candidates = None

        if _rel32_candidates is None:
            self.ref_cache[rva] = sorted(found.values(), key=lambda x: x["frm"])
            return self.ref_cache[rva]

        engine = Cs(CS_ARCH_X86, CS_MODE_64)
        engine.detail = True
        for section in self.remap.sections:
            if not section.get("code") or not section["raw_size"]:
                continue
            raw, text_va = self.remap.section_bytes(section["name"])
            for position, _target in _rel32_candidates(raw, text_va, [rva]):
                end = position + 4
                for length in range(15, 1, -1):
                    start = end - length
                    if start < 0:
                        continue
                    insn = next(
                        engine.disasm(
                            raw[start : start + 16],
                            self.remap.image_base + text_va + start,
                            count=1,
                        ),
                        None,
                    )
                    if insn is None or insn.size != length:
                        continue
                    rip_target = None
                    for op in insn.operands:
                        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                            rip_target = insn.address + insn.size + op.mem.disp - self.remap.image_base
                    if rip_target == rva:
                        frm = start + text_va
                        found[frm] = {
                            "frm": frm,
                            "func": self.remap.func_of(frm),
                            "insn": f"{insn.mnemonic} {insn.op_str}".strip(),
                        }
                        break
        self.ref_cache[rva] = sorted(found.values(), key=lambda x: x["frm"])
        self.persist_refs(rva, self.ref_cache[rva])
        return self.ref_cache[rva]

    def memory_origin(self, loc: Location, depth: int):
        if loc.kind != "global":
            return self.node("input", reason="non-global memory input", location=loc_to_dict(loc))
        key = (loc.rva, loc.width)
        if key in self.memory_active:
            return self.node("cycle", reason="recursive global memory provenance", location=loc_to_dict(loc))
        rows = self.rip_references(loc.rva)
        writers = []
        self.memory_active.add(key)
        try:
            for row in rows:
                if len(writers) >= self.max_writers:
                    break
                function = int(row["func"] or 0)
                site = int(row["frm"])
                if not function or not self.remap.func_end(function):
                    continue
                try:
                    view = self.view(function)
                    block_id, index = view.point(site)
                    ins = view.insns[index]
                    write = self.writes_location(ins, loc)
                    if write is None:
                        continue
                    writers.append(
                        {
                            "kind": "global-write",
                            "function": function,
                            "site": site,
                            "input": self.definition_from_instruction(
                                view, block_id, index, loc, write, depth + 1
                            ),
                        }
                    )
                except (ValueError, KeyError):
                    continue
        finally:
            self.memory_active.remove(key)

        truncated = len(rows) > len(writers) and len(writers) >= self.max_writers
        if truncated:
            self.limit_hits += 1
        if not writers:
            return self.node(
                "memory-input",
                reason="no indexed direct RIP-relative writer; initial, indirect, or external memory state",
                location=loc_to_dict(loc),
            )
        return self.node(
            "memory",
            reason="candidate direct static writers; runtime ordering and indirect aliases are unresolved",
            location=loc_to_dict(loc),
            xref_count=len(rows),
            writers=len(writers),
            truncated=truncated,
            inputs=writers,
        )


# ---- reporting --------------------------------------------------------------


def summarize(root) -> dict[str, Any]:
    stats = {
        "evidence": set(),
        "leaves": 0,
        "joins": 0,
        "unresolved": 0,
        "blocking": 0,
        "open": 0,
        "alternatives": 0,
        "truncated": 0,
    }

    def visit(node, seen):
        ident = id(node)
        if ident in seen:
            return
        seen.add(ident)
        kind = node.get("kind")
        if node.get("site") is not None:
            stats["evidence"].add(node["site"])
        if node.get("truncated"):
            stats["truncated"] += 1
        if kind in {"join", "memory", "parameter", "call-result"}:
            stats["alternatives"] += 1
        if kind == "join":
            stats["joins"] += 1
        if kind in {"unknown", "limit", "cycle", "control-flow", "memory-read", "memory-interference"}:
            stats["unresolved"] += 1
            stats["blocking"] += 1
        elif kind in {"input", "memory-input", "external-result"}:
            stats["unresolved"] += 1
            stats["open"] += 1
        children = node.get("inputs") or []
        if not children and kind not in {"constant", "address"}:
            stats["leaves"] += 1
        for child in children:
            if isinstance(child, dict) and "input" in child:
                if child.get("site") is not None:
                    stats["evidence"].add(child["site"])
                if child.get("truncated"):
                    stats["truncated"] += 1
                visit(child["input"], seen)
            elif isinstance(child, dict):
                visit(child, seen)

    visit(root, set())
    return stats


def describe_node(remap, node) -> str:
    kind = node.get("kind", "?")
    site = node.get("site")
    at = f" @{site:08X}" if site is not None else ""
    func = node.get("function")
    in_func = f" in {remap.func_label(func)}" if func else ""
    if kind == "expression":
        cond = " conditional" if node.get("conditional") else ""
        return f"{node.get('op')}{cond}: {node.get('instruction')}{at}{in_func}"
    if kind == "constant":
        value = node.get("value", 0)
        return f"constant 0x{value:X}{at}"
    if kind == "address":
        rva = node.get("rva", 0)
        return f"address {rva:08X} ({remap.describe(rva)}){at}"
    if kind in {"input", "memory-input"}:
        return f"{kind}: {node.get('reason', '')} ({node.get('location', {})})"
    if kind == "parameter":
        location = node.get("location", {})
        label = location.get("register") or str(location)
        return (
            f"parameter {label} of {remap.func_label(func)}; "
            f"{node.get('callers', 0)} direct caller edge(s)"
        )
    if kind == "caller-edge":
        owner = remap.func_label(node.get("function", 0))
        return f"caller edge {node.get('edge')} @{node.get('site', 0):08X} in {owner}"
    if kind == "return-path":
        return f"return path @{node.get('site', 0):08X}"
    if kind == "path":
        return f"path from block {node.get('from_block', 0):08X}"
    if kind == "global-write":
        return f"direct global write @{node.get('site', 0):08X} in {remap.func_label(node.get('function', 0))}"
    if kind == "memory":
        loc = node.get("location", {})
        rva = loc.get("rva", 0)
        return (
            f"memory {rva:08X} ({remap.describe(rva)}): {node.get('writers', 0)} direct "
            f"writer candidate(s), {node.get('xref_count', 0)} xref(s)"
        )
    if kind == "call-result":
        target = node.get("target", 0)
        return (
            f"call result from {remap.func_label(target)}{at} "
            f"({node.get('returns', 0)} return path(s))"
        )
    if kind == "external-result":
        return f"external call result {node.get('import', '')}{at}: {node.get('reason', '')}"
    if kind == "join":
        suffix = " truncated" if node.get("truncated") else ""
        return f"control-flow join: {node.get('predecessor_count', 0)} alternatives{suffix}"
    return f"{kind}: {node.get('reason', '')}{at}{in_func}"


def render_trace(report: dict[str, Any], remap, *, max_lines=160) -> str:
    lines = []

    def walk(node, depth: int):
        if len(lines) >= max_lines:
            return
        lines.append("  " * depth + describe_node(remap, node))
        children = node.get("inputs") or []
        for child in children:
            if isinstance(child, dict) and "input" in child:
                walk(child, depth + 1)
                if len(lines) < max_lines:
                    walk(child["input"], depth + 2)
            elif isinstance(child, dict):
                walk(child, depth + 1)

    walk(report["root"], 0)
    if len(lines) >= max_lines:
        lines.append("... output cap")
    header = (
        f"trace {report['value']} backward at {report['site']:08X} "
        f"in {remap.func_label(report['function'])}  "
        f"status={report['status']} proof={report['proof']}"
    )
    return "\n".join([header, *lines])


def trace_value(remap, site: int, spec: str, **limits) -> dict[str, Any]:
    tracer = ValueTracer(remap, **limits)
    return tracer.trace(site, spec)
