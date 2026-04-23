# RTOS Firmware Preprocessing Toolkit

Standalone IDA Pro batch tooling for turning stripped RTOS firmware images into analysis-ready `.i64` databases. The toolkit restores function boundaries from external metadata, imports recovered symbols, marks known strings, and verifies the resulting database coverage.

It is designed for raw firmware workflows where IDA auto-analysis alone is not enough, especially on rebased RTOS images such as VxWorks-style MIPS firmware.

## Features

- Standalone, self-contained scripts with no FirmJI path dependencies
- One-shot raw firmware loading and restoration via `bin/rtos-load`
- Incremental restoration for existing databases via `bin/rtos-restore`
- Batch verification and expected-symbol checks via `bin/rtos-verify`
- IDA Pro 9-safe function restoration using the critical `create_insn()` before `add_func()` fix
- Symbol import from external JSON with automatic offset-to-VA rebasing
- String marking from metadata when string locations are known

## Supported Firmware Types

The toolkit is metadata-driven. If you can provide a compatible `rtos_metadata.json`, it can be used with several stripped firmware classes.

| Firmware type | Status | Notes |
| --- | --- | --- |
| Raw MIPS big-endian RTOS images | Tested workflow | Default configuration (`mipsb`, base `0x80000000`) |
| Raw MIPS little-endian RTOS images | Supported by configuration | Set `RTOS_PROCESSOR=mipsl` |
| Bare-metal images with known load address | Supported by configuration | Provide correct base address and metadata |
| ARM / PowerPC raw images | Partially supported | Requires correct processor/base and compatible metadata |
| ELF firmware with symbols | Usually unnecessary | Prefer native IDA loading unless you still need metadata-based restoration |

## Repository Layout

```text
bin/
  rtos-load         Load raw firmware and build a restored .i64
  rtos-restore      Restore functions in an existing .i64
  rtos-verify       Verify database coverage and key symbols
scripts/
  ida_auto_restore.py
  ida_restore_v2.py
  verify_restore.py
  ida_common.py
```

## Requirements

- IDA Pro 9.x with `idat64` or `idat` available
- Python runtime bundled with IDA for IDAPython batch scripts
- A metadata file in the same shape as `rtos_metadata.json`
- Optional symbol file in the same shape as `ida_extracted_symbols.json`

## Install

1. Place the toolkit wherever you want to keep it.
2. Make the wrappers executable:

```bash
chmod +x bin/rtos-load bin/rtos-restore bin/rtos-verify
```

3. Either add `bin/` to your `PATH` or call the wrappers by absolute path.
4. If IDA is not on `PATH`, export `IDA_BIN`:

```bash
export IDA_BIN=/path/to/idat64
```

## Metadata Format

### `rtos_metadata.json`

Expected top-level keys:

- `functions`: list of objects with `address`, optional `end_address`, optional `size`, and optional `name`
- `strings`: optional list of objects with `address`, optional `length`, and optional `string`

Addresses are expected to be runtime virtual addresses.

### `ida_extracted_symbols.json`

Expected top-level key:

- `functions`: list of objects with `address` and `name`

Symbol addresses may be either runtime virtual addresses or file offsets. File offsets below the configured base address are automatically rebased.

## Usage

### 1. Load and preprocess a raw firmware binary

```bash
export IDA_BIN=/opt/ida-pro-9.0/idat64
export RTOS_BASE_ADDR=0x80000000
export RTOS_PROCESSOR=mipsb

bin/rtos-load \
  /path/to/firmware.bin \
  /path/to/rtos_metadata.json \
  /path/to/ida_extracted_symbols.json \
  /path/to/firmware_restored.i64
```

What this does:

- opens the raw binary in IDA batch mode
- rebuilds a flat firmware segment at the configured base
- restores functions from metadata
- imports non-generic symbols
- marks known strings
- waits for auto-analysis and saves the final `.i64`

### 2. Restore functions in an existing database

Use this when the binary is already loaded and rebased, but function recovery needs to be rerun.

```bash
bin/rtos-restore \
  /path/to/input.i64 \
  /path/to/rtos_metadata.json \
  /path/to/ida_extracted_symbols.json \
  /path/to/output_restored.i64
```

### 3. Verify restoration quality

```bash
bin/rtos-verify \
  /path/to/output_restored.i64 \
  /path/to/rtos_metadata.json \
  /path/to/ida_extracted_symbols.json \
  validate_credentials@0x800fe9cc \
  strcpy@0x8013e998
```

The verification script reports:

- total functions in the database
- number of named functions
- metadata coverage ratio
- optional symbol-name coverage
- explicit pass/fail checks for expected `name@address` pairs

## Critical IDA 9 Fix

IDA Pro 9 often refuses to create functions on rebased raw bytes unless the first instruction is decoded first. The toolkit bakes in the required recovery sequence:

```python
idaapi.create_insn(addr)
ida_funcs.add_func(addr, end_addr)
```

Without that `create_insn()` call, `add_func()` may fail silently and leave large portions of the firmware unstructured.

## Troubleshooting

### `add_func()` silently fails

Cause: the address still contains undecoded raw bytes.

Fix: use the included scripts as-is. They already call `idaapi.create_insn()` first and retry after `del_items()`.

### Database loads at the wrong base address

Cause: raw binaries often default to `0x0` or another incorrect image base.

Fix:

- set `RTOS_BASE_ADDR` before running wrappers
- confirm your metadata addresses match the runtime base

Example:

```bash
export RTOS_BASE_ADDR=0x80000000
```

### Symbol names are missing

Cause: symbol file addresses are file offsets, not virtual addresses, or symbols are generic `nullsub_*` entries.

Fix:

- provide `ida_extracted_symbols.json`
- ensure offsets are from the same firmware image
- avoid relying on generic auto-generated names

### `TTY-read failed` or other headless GUI errors

Cause: IDA batch execution still expects a display environment on some systems.

Fix:

```bash
xvfb-run -a bin/rtos-load ...
```

### Verification coverage is much lower than expected

Cause:

- wrong base address
- mismatched metadata for a different build
- mixed instruction encoding that requires manual review

Recommended checks:

1. Confirm the runtime base address.
2. Compare firmware build hashes with the metadata source.
3. Inspect a few failed addresses manually in IDA.
4. Re-run verification with a couple of known `name@address` checks.

## Notes

- The toolkit intentionally does not depend on FirmJI modules or repository layout.
- Generated IDA artifacts (`.i64`, `.id0`, `.id1`, logs) are ignored by git.
- For best results, keep firmware, metadata, and symbols from the same extraction pipeline and same firmware build.
