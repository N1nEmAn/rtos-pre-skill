"""Restore functions and names in an existing rebased IDA database."""

import os
import sys

import ida_bytes
import ida_funcs
import ida_name
import idaapi
import idc

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from ida_common import build_parser, default_output_path, ida_script_argv, load_json, load_symbols


def log(message):
    print(f"[RTOS-RESTORE] {message}")


def restore_functions(metadata, symbol_map, base_addr):
    funcs = metadata.get("functions", [])
    created = 0
    existing = 0
    failed = 0
    insn_created = 0

    for index, func in enumerate(funcs, start=1):
        addr = int(func["address"], 16)
        end_addr = int(func.get("end_address", "0"), 16)
        name = func.get("name", "")

        if addr < base_addr:
            continue

        existing_func = ida_funcs.get_func(addr)
        if existing_func:
            existing += 1
            target_name = symbol_map.get(addr)
            if not target_name and name and not name.startswith("sub_"):
                target_name = name
            if target_name:
                ida_name.set_name(addr, target_name, ida_name.SN_NOCHECK)
            continue

        # Critical IDA9 fix: create_insn must run before add_func on raw bytes.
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
        if target_name:
            ida_name.set_name(addr, target_name, ida_name.SN_NOCHECK)

        if index % 500 == 0:
            log(
                f"Progress {index}/{len(funcs)} "
                f"(created={created}, existing={existing}, failed={failed})"
            )

    log(
        f"Function restore complete: created={created}, existing={existing}, "
        f"failed={failed}, insn_created={insn_created}"
    )
    return created, existing, failed


def main():
    parser = build_parser("Restore function boundaries in an existing IDA database.")
    args = parser.parse_args(ida_script_argv())

    metadata = load_json(args.metadata)
    symbol_map = load_symbols(args.symbols, args.base, log)
    output_path = args.output or default_output_path()

    idaapi.auto_wait()
    log(f"Metadata functions: {len(metadata.get('functions', []))}")
    log(f"Imported symbols: {len(symbol_map)}")
    restore_functions(metadata, symbol_map, args.base)
    idaapi.auto_wait()

    log(f"Saving database to {output_path}")
    if not idaapi.save_database(output_path, 0):
        raise RuntimeError(f"failed to save database to {output_path}")

    idc.qexit(0)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        log(f"ERROR: {exc}")
        idc.qexit(1)
