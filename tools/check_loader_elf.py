#!/usr/bin/env python3
"""Validate loader ELF SONAME and 16 KB PT_LOAD alignment."""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

PAGE_SIZE = 16 * 1024
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
DYNAMIC_ENTRY = struct.Struct("<qQ")

PT_LOAD = 1
PT_DYNAMIC = 2
DT_NULL = 0
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14


class ElfValidationError(Exception):
    pass


def read_elf(path: Path) -> tuple[bytes, list[tuple[int, int, int, int, int, int, int, int]]]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ElfValidationError(f"{path}: cannot read: {exc}") from exc

    if len(data) < ELF_HEADER.size:
        raise ElfValidationError(f"{path}: truncated ELF header")

    header = ELF_HEADER.unpack_from(data)
    ident = header[0]
    if ident[:4] != b"\x7fELF":
        raise ElfValidationError(f"{path}: invalid ELF magic")
    if ident[4] != 2:
        raise ElfValidationError(f"{path}: expected ELF64")
    if ident[5] != 1:
        raise ElfValidationError(f"{path}: expected little-endian ELF")

    phoff = header[5]
    ehsize = header[8]
    phentsize = header[9]
    phnum = header[10]

    if ehsize < ELF_HEADER.size or phentsize < PROGRAM_HEADER.size:
        raise ElfValidationError(f"{path}: unsupported ELF header/program-header size")
    if phoff > len(data) or phnum > (len(data) - phoff) // phentsize:
        raise ElfValidationError(f"{path}: program-header table is out of bounds")

    phdrs = []
    for index in range(phnum):
        offset = phoff + index * phentsize
        phdr = PROGRAM_HEADER.unpack_from(data, offset)
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_align = phdr
        if p_filesz > len(data) or p_offset > len(data) - p_filesz:
            raise ElfValidationError(f"{path}: program header {index} exceeds file bounds")
        if p_memsz < p_filesz:
            raise ElfValidationError(f"{path}: program header {index} has p_memsz < p_filesz")
        phdrs.append(phdr)

    return data, phdrs


def get_soname(data: bytes, phdrs: list[tuple[int, int, int, int, int, int, int, int]], path: Path) -> str:
    dynamic_segments = [ph for ph in phdrs if ph[0] == PT_DYNAMIC]
    load_segments = [ph for ph in phdrs if ph[0] == PT_LOAD]
    if not dynamic_segments:
        raise ElfValidationError(f"{path}: missing PT_DYNAMIC")

    strtab_vaddr = None
    strtab_size = None
    soname_offset = None

    for _type, _flags, p_offset, _vaddr, _paddr, p_filesz, _memsz, _align in dynamic_segments:
        count = p_filesz // DYNAMIC_ENTRY.size
        for index in range(count):
            tag, value = DYNAMIC_ENTRY.unpack_from(data, p_offset + index * DYNAMIC_ENTRY.size)
            if tag == DT_NULL:
                break
            if tag == DT_STRTAB:
                strtab_vaddr = value
            elif tag == DT_STRSZ:
                strtab_size = value
            elif tag == DT_SONAME:
                soname_offset = value

    if strtab_vaddr is None or strtab_size is None or soname_offset is None:
        raise ElfValidationError(f"{path}: DT_SONAME/DT_STRTAB metadata is missing")
    if soname_offset >= strtab_size:
        raise ElfValidationError(f"{path}: DT_SONAME offset is outside DT_STRTAB")

    strtab_file_offset = None
    for p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align in load_segments:
        if p_type != PT_LOAD:
            continue
        if p_vaddr <= strtab_vaddr and strtab_vaddr - p_vaddr <= p_filesz:
            relative = strtab_vaddr - p_vaddr
            if strtab_size <= p_filesz - relative:
                strtab_file_offset = p_offset + relative
                break

    if strtab_file_offset is None:
        raise ElfValidationError(f"{path}: DT_STRTAB is not file-backed by PT_LOAD")

    start = strtab_file_offset + soname_offset
    end_limit = strtab_file_offset + strtab_size
    end = data.find(b"\0", start, end_limit)
    if end == -1:
        raise ElfValidationError(f"{path}: unterminated DT_SONAME string")

    try:
        return data[start:end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ElfValidationError(f"{path}: DT_SONAME is not valid UTF-8") from exc


def validate_elf(path: Path, expected_soname: str | None) -> None:
    data, phdrs = read_elf(path)
    load_segments = [ph for ph in phdrs if ph[0] == PT_LOAD]
    if not load_segments:
        raise ElfValidationError(f"{path}: no PT_LOAD segments")

    for index, phdr in enumerate(load_segments):
        _type, _flags, p_offset, p_vaddr, _paddr, _filesz, _memsz, p_align = phdr
        if p_align < PAGE_SIZE:
            raise ElfValidationError(
                f"{path}: PT_LOAD[{index}] p_align=0x{p_align:x}, expected >= 0x{PAGE_SIZE:x}"
            )
        if p_offset % p_align != p_vaddr % p_align:
            raise ElfValidationError(
                f"{path}: PT_LOAD[{index}] p_offset/p_vaddr are not congruent for p_align=0x{p_align:x}"
            )

    if expected_soname is not None:
        actual = get_soname(data, phdrs, path)
        if actual != expected_soname:
            raise ElfValidationError(
                f"{path}: DT_SONAME={actual!r}, expected {expected_soname!r}"
            )

    print(f"PASS: {path} (PT_LOAD alignment >= 16 KB"
          + (f", SONAME={expected_soname}" if expected_soname else "")
          + ")")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check loader ELF program-header alignment and libzygisk SONAME."
    )
    parser.add_argument("build_root", type=Path, help="Flavor build directory, e.g. build/ksu")
    args = parser.parse_args()

    try:
        for build_type in ("debug", "release"):
            output_dir = (
                args.build_root / "obj" / build_type / "loader"
                / "arm64-v8a" / "stripped"
            )
            validate_elf(output_dir / "libzygisk.so", "libandroid_compat.so")
            validate_elf(output_dir / "libzygisk_ptrace.so", None)
    except ElfValidationError as exc:
        print(f"ELF compatibility check failed: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
