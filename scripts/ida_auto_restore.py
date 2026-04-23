"""Load raw RTOS firmware into an analysis-ready IDA database."""

import os
import sys

import ida_bytes
import ida_funcs
import ida_name
import ida_segment
import idaapi
import idc

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from ida_common import build_parser, default_output_path, ida_script_argv, load_json, load_symbols


def log(message):
    print(f"[RTOS-LOAD] {message}")


def setup_segments(base_addr, binary_size):
    """Replace target-range segments with one RWX segment covering the firmware."""
    log("Configuring segments")
    seg = ida_segment.get_first_seg()
    while seg:
        next_seg = ida_segment.get_next_seg(seg.start_ea)
        if base_addr <= seg.start_ea < base_addr + binary_size:
            log(f"Deleting overlapping segment {ida_segment.get_segm_name(seg)} @ {hex(seg.start_ea)}")
            ida_segment.del_segm(seg.start_ea, ida_segment.SEGMOD_KEEP)
        seg = next_seg

    seg_end = (base_addr + binary_size + 0xFFF) & ~0xFFF
    result = ida_segment.add_segm(0, base_addr, seg_end, "ROM", "CODE")
    if result == idaapi.BADSEL:
        raise RuntimeError("failed to create ROM segment")

    seg = ida_segment.getseg(base_addr)
    if seg is not None:
        seg.perm = (
            ida_segment.SEGPERM_READ
            | ida_segment.SEGPERM_WRITE
            | ida_segment.SEGPERM_EXEC
        )

    log(f"Segment ready: {hex(base_addr)} - {hex(seg_end)}")


def restore_functions(metadata, symbol_map, base_addr):
    funcs = metadata.get("functions", [])
    created = 0
    failed = 0
    renamed = 0
    insn_created = 0

    for index, func in enumerate(funcs, start=1):
        addr = int(func["address"], 16)
        end_addr = int(func.get("end_address", "0"), 16)
        size = func.get("size", 0)
        name = func.get("name", "")

        if addr < base_addr:
            continue

        if size > 0:
            ida_bytes.del_items(addr, ida_bytes.DELIT_SIMPLE, size)
        else:
            ida_bytes.del_items(addr, ida_bytes.DELIT_SIMPLE)

        # Critical IDA9 fix: decode bytes into an instruction before add_func.
        if idaapi.create_insn(addr) > 0:
            insn_created += 1
        else:
            ida_bytes.del_items(addr, ida_bytes.DELIT_SIMPLE, 4)
            if idaapi.create_insn(addr) > 0:
                insn_created += 1

        result = False
        if end_addr > addr:
            result = ida_funcs.add_func(addr, end_addr)
        if not result:
            result = ida_funcs.add_func(addr)

        if not result:
            failed += 1
            if failed <= 10:
                log(f"Failed to create function {name or '<unnamed>'} at {hex(addr)}")
            continue

        created += 1

        target_name = symbol_map.get(addr)
        if not target_name and name and not name.startswith("sub_"):
            target_name = name
        if target_name and ida_name.set_name(addr, target_name, ida_name.SN_NOCHECK):
            renamed += 1

        if index % 500 == 0:
            log(
                f"Progress {index}/{len(funcs)} "
                f"(created={created}, failed={failed}, renamed={renamed})"
            )

    log(
        f"Function restore complete: created={created}, failed={failed}, "
        f"renamed={renamed}, insn_created={insn_created}"
    )
    return created, failed


def mark_strings(metadata, base_addr):
    strings = metadata.get("strings", [])
    marked = 0
    for item in strings:
        addr = int(item["address"], 16)
        if addr < base_addr:
            continue

        length = item.get("length", 0)
        if length > 0:
            ida_bytes.del_items(addr, ida_bytes.DELIT_SIMPLE, length)
        else:
            ida_bytes.del_items(addr, ida_bytes.DELIT_SIMPLE)

        try:
            ida_bytes.create_strlit(addr, 0, ida_bytes.STRTYPE_C)
            marked += 1
        except Exception:
            continue

    log(f"Marked {marked} strings")
    return marked


def main():
    parser = build_parser("Load raw RTOS firmware and restore functions in IDA.")
    args = parser.parse_args(ida_script_argv())

    metadata = load_json(args.metadata)
    symbol_map = load_symbols(args.symbols, args.base, log)
    input_path = idc.get_input_file_path()
    if not input_path or not os.path.exists(input_path):
        raise RuntimeError("IDA did not provide a readable input firmware path")

    binary_size = os.path.getsize(input_path)
    output_path = args.output or default_output_path()

    log(f"Input firmware: {input_path}")
    log(f"Binary size: {binary_size} bytes")
    log(f"Metadata functions: {len(metadata.get('functions', []))}")
    log(f"Imported symbols: {len(symbol_map)}")

    setup_segments(args.base, binary_size)
    restore_functions(metadata, symbol_map, args.base)
    mark_strings(metadata, args.base)

    log("Waiting for auto-analysis")
    idaapi.auto_wait()

    log(f"Saving database to {output_path}")
    if not idaapi.save_database(output_path, 0):
        raise RuntimeError(f"failed to save database to {output_path}")

    log("Preprocessing complete")
    idc.qexit(0)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        log(f"ERROR: {exc}")
        idc.qexit(1)
