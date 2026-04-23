"""Verify restored RTOS preprocessing results inside IDA."""

import os
import sys

import ida_funcs
import idautils
import idaapi
import idc

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from ida_common import build_parser, ida_script_argv, load_json, load_symbols


def log(message):
    print(f"[RTOS-VERIFY] {message}")


def main():
    parser = build_parser("Verify restored RTOS firmware preprocessing results.")
    parser.add_argument(
        "--check-symbol",
        action="append",
        default=[],
        help="Expected symbol in the format name@0xADDR. May be provided multiple times.",
    )
    args = parser.parse_args(ida_script_argv())

    idaapi.auto_wait()

    metadata = load_json(args.metadata)
    symbol_map = load_symbols(args.symbols, args.base, log)

    total_functions = sum(1 for _ in idautils.Functions())
    named_functions = []
    for ea in idautils.Functions():
        name = idc.get_func_name(ea)
        if name and not name.startswith("sub_"):
            named_functions.append((ea, name))

    log(f"Total functions in database: {total_functions}")
    log(f"Named functions: {len(named_functions)}")

    metadata_funcs = metadata.get("functions", [])
    expected_total = len(metadata_funcs)
    restored_total = 0
    for func in metadata_funcs:
        addr = int(func["address"], 16)
        if addr >= args.base and ida_funcs.get_func(addr):
            restored_total += 1

    ratio = (restored_total / expected_total * 100.0) if expected_total else 0.0
    log(f"Metadata coverage: {restored_total}/{expected_total} ({ratio:.2f}%)")

    if symbol_map:
        matched_symbols = 0
        for addr, expected_name in symbol_map.items():
            if ida_funcs.get_func(addr) and idc.get_func_name(addr) == expected_name:
                matched_symbols += 1
        log(f"Symbol coverage: {matched_symbols}/{len(symbol_map)}")

    for item in args.check_symbol:
        if "@" not in item:
            raise ValueError(f"invalid --check-symbol value: {item}")
        expected_name, addr_str = item.split("@", 1)
        addr = int(addr_str, 0)
        func = ida_funcs.get_func(addr)
        actual = idc.get_func_name(addr) if func else None
        status = "OK" if actual == expected_name else "MISMATCH"
        log(f"Check {hex(addr)} expected={expected_name} actual={actual} status={status}")

    log("First 20 named functions:")
    for ea, name in named_functions[:20]:
        print(f"  {hex(ea)}: {name}")

    idc.qexit(0)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        log(f"ERROR: {exc}")
        idc.qexit(1)
