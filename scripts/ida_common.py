"""Shared helpers for IDA batch preprocessing scripts."""

import argparse
import json
import os
import sys

import idc


def parse_hex_int(value):
    """Accept decimal or 0x-prefixed integers."""
    return int(value, 0)


def ida_script_argv():
    """
    Return arguments passed to IDA's -S script.

    IDA populates idc.ARGV as: [script_path, arg1, arg2, ...].
    sys.argv may also contain the same values depending on launch mode.
    """
    argv = []
    if hasattr(idc, "ARGV") and len(idc.ARGV) > 1:
        argv = list(idc.ARGV[1:])
    elif len(sys.argv) > 1:
        argv = list(sys.argv[1:])

    if argv and argv[0].endswith(".py"):
        argv = argv[1:]
    return argv


def build_parser(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--metadata",
        required=True,
        help="Path to rtos_metadata.json containing functions and optional strings.",
    )
    parser.add_argument(
        "--symbols",
        help="Optional path to ida_extracted_symbols.json or equivalent symbol file.",
    )
    parser.add_argument(
        "--output",
        help="Output .i64 path. Defaults to the current IDB path or <input>_restored.i64.",
    )
    parser.add_argument(
        "--base",
        type=parse_hex_int,
        default=0x80000000,
        help="Runtime load address for rebasing offsets to virtual addresses.",
    )
    return parser


def load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_symbols(symbols_path, base_addr, log):
    """Load function symbols and rebase file offsets to virtual addresses."""
    if not symbols_path:
        return {}
    if not os.path.exists(symbols_path):
        log(f"Symbols file not found: {symbols_path}")
        return {}

    data = load_json(symbols_path)
    symbol_map = {}
    for func in data.get("functions", []):
        name = func.get("name", "")
        if not name or name.startswith("nullsub_"):
            continue
        addr = int(func["address"], 16)
        if addr < base_addr:
            addr += base_addr
        symbol_map[addr] = name

    return symbol_map


def default_output_path(suffix="_restored.i64"):
    current = idc.get_idb_path()
    if current:
        base, ext = os.path.splitext(current)
        if current.endswith(suffix):
            return current
        if ext.lower() == ".i64":
            return f"{base}{suffix}"
        return f"{current}{suffix}"

    input_path = idc.get_input_file_path()
    if input_path:
        return f"{os.path.splitext(input_path)[0]}{suffix}"

    return os.path.abspath(f"rtos_preprocessed{suffix}")
