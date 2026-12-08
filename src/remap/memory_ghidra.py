"""Optional PyGhidra enrichment for :mod:`remap.memory_audit`.

This module is imported only when ``--ghidra-home`` is used.  PyGhidra and a
Ghidra installation are optional extras; everything else works without them.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path


VALUE_OPERATIONS = {
    "CAST", "COPY", "INDIRECT", "INT_ADD", "INT_AND", "INT_LEFT", "INT_MULT", "INT_NEGATE",
    "INT_OR", "INT_RIGHT", "INT_SEXT", "INT_SRIGHT", "INT_SUB", "INT_XOR", "INT_ZEXT",
    "LOAD", "MULTIEQUAL", "PIECE", "PTRADD", "PTRSUB", "SUBPIECE",
}


def prepare_functions(program, functions, signatures, monitor, image_base):
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.program.database.function import OverlappingFunctionException
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.data import (
        FunctionDefinitionDataType,
        IntegerDataType,
        ParameterDefinitionImpl,
        PointerDataType,
        UnsignedIntegerDataType,
        UnsignedLongLongDataType,
        VoidDataType,
    )
    from ghidra.program.model.pcode import HighFunctionDBUtil
    from ghidra.program.model.symbol import SourceType

    datatype_manager = program.getDataTypeManager()
    pointer = PointerDataType(VoidDataType.dataType, datatype_manager)
    u64 = UnsignedLongLongDataType.dataType
    types = {
        "PVOID": pointer,
        "PVOID *": PointerDataType(pointer, datatype_manager),
        "SIZE_T": u64,
        "ULONG_PTR": u64,
        "ULONGLONG": u64,
        "DWORD": UnsignedIntegerDataType.dataType,
        "BOOL": IntegerDataType.dataType,
        "PULONG_PTR": PointerDataType(u64, datatype_manager),
    }
    prototypes = {}
    convention = program.getCompilerSpec().getDefaultCallingConvention().getName()
    for api, signature in signatures.items():
        prototype = FunctionDefinitionDataType(api, datatype_manager)
        prototype.setCallingConvention(convention)
        prototype.setReturnType(types.get(signature.get("return_type"), pointer))
        prototype.setArguments(
            [
                ParameterDefinitionImpl(
                    item.get("name", ""),
                    types.get(item.get("type", "PVOID"), pointer),
                    None,
                )
                for item in signature.get("parameters", [])
            ]
        )
        prototypes[api] = prototype

    fm = program.getFunctionManager()
    for row in functions:
        entry, last = image_base.add(row["entry"]), image_base.add(row["end"] - 1)
        bounds = AddressSet(entry, last)
        command = DisassembleCommand(entry, bounds, True)
        command.enableCodeAnalysis(False)
        if not command.applyTo(program, monitor):
            row["ghidra"] = {"status": "disassembly-failed", "message": str(command.getStatusMsg())}
            continue
        instructions = program.getListing().getInstructions(bounds, True)
        body = AddressSet()
        for ins in instructions:
            body.addRange(ins.getMinAddress(), ins.getMaxAddress())
        if not body.contains(entry):
            row["ghidra"] = {"status": "entry-not-decoded"}
            continue
        function = fm.getFunctionAt(entry)
        try:
            if function is None:
                function = fm.createFunction(
                    f"remap_{row['entry']:08x}", entry, body, SourceType.ANALYSIS
                )
            elif bounds.contains(function.getBody()):
                function.setBody(body)
        except OverlappingFunctionException:
            function = None
        if function is None or not bounds.contains(function.getBody()):
            row["ghidra"] = {"status": "function-body-conflict"}
            continue
        for event in row["events"]:
            site = image_base.add(event["site"])
            ins = program.getListing().getInstructionAt(site)
            if ins is None or not function.getBody().contains(site) or not ins.getFlowType().isCall():
                event["ghidra"] = {"status": "no-ghidra-call-in-bounds"}
                continue
            HighFunctionDBUtil.writeOverride(function, site, prototypes[event["api"]])
        yield row, function


def argument_origin(node, image_base, *, max_depth=6, max_nodes=48):
    """Collect a bounded definition tree with explicit unresolved nodes."""
    remaining = max_nodes
    path = set()

    def visit(value, depth):
        nonlocal remaining
        if remaining <= 0 or depth > max_depth:
            return {"kind": "limit"}
        remaining -= 1
        if value.isConstant():
            return {
                "kind": "constant",
                "value": int(value.getOffset()) & ((1 << (8 * value.getSize())) - 1),
            }
        if value in path:
            return {"kind": "cycle"}
        definition = value.getDef()
        if definition is None:
            address = value.getAddress()
            storage = address.getAddressSpace().getName()
            offset = int(address.getOffset())
            if address.isMemoryAddress() and offset >= image_base:
                return {
                    "kind": "image_storage",
                    "rva": offset - image_base,
                    "size": int(value.getSize()),
                }
            return {
                "kind": "input" if value.isInput() else "unknown",
                "space": str(storage),
                "offset": offset,
                "size": int(value.getSize()),
            }
        origin = {
            "op": str(definition.getMnemonic()),
            "site": int(definition.getSeqnum().getTarget().getOffset()) - image_base,
        }
        if origin["op"] in {"CALL", "CALLIND"}:
            return {"kind": "call-result", **origin}
        if origin["op"] not in VALUE_OPERATIONS:
            return {"kind": "unexpanded", **origin}
        path.add(value)
        indexes = range(1 if origin["op"] == "LOAD" else 0, definition.getNumInputs())
        inputs = []
        if origin["op"] == "INDIRECT":
            indexes = range(1)
        for index in indexes:
            if remaining <= 0:
                inputs.append({"kind": "limit"})
                break
            child = definition.getInput(index)
            inputs.append(visit(child, depth + 1) if child is not None else {"kind": "unknown"})
        path.remove(value)
        return {"kind": "expression", **origin, "inputs": inputs}

    return visit(node, 0)


def collect_origins(program, report, monitor):
    from ghidra.app.decompiler import DecompInterface

    image_base = program.getImageBase()
    base = int(image_base.getOffset())
    writes = defaultdict(list)
    for item in report["shared_writable_globals"]:
        for ref in item["references"]:
            if ref["access"] in {"write", "read-write"}:
                writes[ref["function"]].append(ref)
    decompiler = DecompInterface()
    decompiler.toggleCCode(False)
    if not decompiler.openProgram(program):
        decompiler.dispose()
        raise ValueError("Ghidra decompiler could not open the indexed PE")
    try:
        prepared = list(
            prepare_functions(program, report["functions"], report["signatures"], monitor, image_base)
        )
        for row, function in prepared:
            results = decompiler.decompileFunction(function, 30, monitor)
            if not results.decompileCompleted() or results.getHighFunction() is None:
                row["ghidra"] = {
                    "status": "decompile-failed",
                    "message": str(results.getErrorMessage()),
                }
                continue
            row["ghidra"] = {"status": "ok"}
            high = results.getHighFunction()
            for event in row["events"]:
                if "ghidra" in event:
                    continue
                address = image_base.add(event["site"])
                calls = [
                    op
                    for op in high.getPcodeOps(address)
                    if str(op.getMnemonic()) in {"CALL", "CALLIND"}
                ]
                if len(calls) != 1:
                    event["ghidra"] = {"status": "no-unique-pcode-call"}
                    continue
                call = calls[0]
                params = event["arguments"]
                if call.getNumInputs() != len(params) + 1:
                    event["ghidra"] = {
                        "status": "argument-count-mismatch",
                        "pcode_argument_count": int(call.getNumInputs()) - 1,
                    }
                    continue
                event["ghidra"] = {
                    "status": "ok",
                    "arguments": [
                        {"name": param["name"], "origin": argument_origin(call.getInput(i), base)}
                        for i, param in enumerate(params, start=1)
                    ],
                }
        if writes:
            collect_global_writes(decompiler, prepared, writes, monitor, image_base)
    finally:
        decompiler.dispose()


def collect_global_writes(decompiler, functions, writes, monitor, image_base):
    decompiler.setSimplificationStyle("register")
    base = int(image_base.getOffset())
    for row, function in functions:
        references = writes.get(row["entry"], ())
        if not references:
            continue
        result = decompiler.decompileFunction(function, 30, monitor)
        high = result.getHighFunction()
        for ref in references:
            if not result.decompileCompleted() or high is None:
                ref["ghidra_status"] = "decompile-failed"
                continue
            site, target = image_base.add(ref["site"]), image_base.add(ref["rva"])
            outputs = []
            for op in high.getPcodeOps(site):
                output = op.getOutput()
                if output is not None and output.getAddress() == target:
                    outputs.append(output)
                elif str(op.getMnemonic()) == "STORE":
                    outputs.append(op.getInput(2))
            if len(outputs) == 1:
                ref["ghidra_origin"] = argument_origin(outputs[0], base)
            else:
                ref["ghidra_status"] = "no-unique-pcode-write"


def enrich(remap, report, install_dir: Path, project_dir: Path):
    try:
        import pyghidra
    except ImportError as exc:
        raise ValueError("PyGhidra is required for --ghidra-home") from exc
    pyghidra.start(install_dir=install_dir.resolve())
    from ghidra.framework import Application

    source = Path(remap.pe_path).resolve()
    project_dir.mkdir(parents=True, exist_ok=True)
    digest = report.get("sha256") or "unknown"
    project = pyghidra.open_project(
        project_dir.resolve(), f"remap-audit-{digest}", create=True
    )
    try:
        monitor = pyghidra.task_monitor()
        if project.getProjectData().getFile("/" + source.name) is None:
            loader = pyghidra.program_loader().project(project).source(str(source))
            with loader.load() as loaded:
                loaded.save(monitor)
        with pyghidra.program_context(project, "/" + source.name) as program:
            if (
                str(program.getExecutableSHA256()).lower() != digest
                or int(program.getImageBase().getOffset()) != remap.image_base
            ):
                raise ValueError("cached Ghidra program does not match the indexed PE")
            transaction = program.startTransaction("remap memory audit")
            try:
                collect_origins(program, report, monitor)
            finally:
                program.endTransaction(transaction, False)
        report["ghidra"] = {
            "version": str(Application.getApplicationVersion()),
            "scope": "selected functions",
            "auto_analysis": False,
        }
        report["limits"].append("Ghidra origins are bounded, intraprocedural data-flow evidence.")
    finally:
        project.close()
