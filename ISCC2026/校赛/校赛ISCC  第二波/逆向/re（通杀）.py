#!/usr/bin/env python3
"""
Dual Protection sample family universal solver.

Features:
1. Solves one or more specified .exe files.
2. If no target is specified, solves every .exe next to this script.
3. Avoids hardcoded encrypted shellcode blobs from re2.py/re3.py.
4. Finds the real shellcode from the target PE and reverses the flag.
"""

from __future__ import annotations

import argparse
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


FLAG_LENGTH = 36
SHELLCODE_SIZE = 0x118
KNOWN_SHELLCODE_RVA = 0xFEE0

PRNG_SEEDS = (0xDEADBEEF, 0x0BADF00D)
PRNG_MUL = 0x19660D
PRNG_ADD = 0x3C6EF35F

XOR_KEY_F1 = 0x55
XOR_TABLE_F2 = [0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xEF]
ADD_KEY_F2 = 0x7F
XOR_BASE_F3 = 0x20

SHELLCODE_PREFIX = b"\x64\xa1\x30\x00\x00\x00\x8a\x58\x02\x80\xfb\x00"
SHELLCODE_SUFFIX = b"\x31\xc0\x84\xc9\x0f\x94\xc0\xc3"

IMAGE_SCN_MEM_WRITE = 0x80000000


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int


@dataclass
class SolveResult:
    path: Path
    flag: str
    expected: list[int]
    seed: int
    raw_offset: int
    source: str
    runtime_output: str | None = None


def rol8(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (8 - bits))) & 0xFF


def ror8(value: int, bits: int) -> int:
    return ((value >> bits) | ((value << (8 - bits)) & 0xFF)) & 0xFF


def prng_decrypt(data: bytes, seed: int) -> bytes:
    out = bytearray(data)
    state = seed & 0xFFFFFFFF
    for i in range(len(out)):
        state = (state * PRNG_MUL + PRNG_ADD) & 0xFFFFFFFF
        out[i] ^= (state >> 24) & 0xFF
    return bytes(out)


def extract_expected(shellcode: bytes, length: int = FLAG_LENGTH) -> list[int]:
    expected: list[int] = []
    i = 0
    while i + 3 < len(shellcode) and len(expected) < length:
        if shellcode[i] == 0x34 and shellcode[i + 2] == 0x08 and shellcode[i + 3] == 0xC1:
            expected.append(shellcode[i + 1])
            i += 4
        else:
            i += 1
    return expected


def looks_like_shellcode(shellcode: bytes) -> bool:
    if len(shellcode) != SHELLCODE_SIZE:
        return False
    if not shellcode.startswith(SHELLCODE_PREFIX):
        return False
    if not shellcode.endswith(SHELLCODE_SUFFIX):
        return False
    return len(extract_expected(shellcode)) == FLAG_LENGTH


def forward_transform(flag: bytes) -> list[int]:
    buf = list(flag)
    for i in range(len(buf)):
        buf[i] = (rol8(buf[i] ^ XOR_KEY_F1, 2) + i) & 0xFF
        buf[i] = ((buf[i] ^ XOR_TABLE_F2[i % 8]) + ADD_KEY_F2) & 0xFF
        buf[i] ^= (i + XOR_BASE_F3) & 0xFF
    return buf


def reverse_transform(expected: list[int]) -> bytes:
    out = []
    for i, value in enumerate(expected):
        value ^= (i + XOR_BASE_F3) & 0xFF
        value = ((value - ADD_KEY_F2) & 0xFF) ^ XOR_TABLE_F2[i % 8]
        value = ror8((value - i) & 0xFF, 2) ^ XOR_KEY_F1
        out.append(value)
    return bytes(out)


def parse_pe(data: bytes) -> tuple[int, list[Section]]:
    if data[:2] != b"MZ":
        raise ValueError("not a PE file")

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise ValueError("bad PE signature")

    coff = pe_offset + 4
    number_of_sections = struct.unpack_from("<H", data, coff + 2)[0]
    size_of_optional_header = struct.unpack_from("<H", data, coff + 16)[0]

    optional_header_offset = coff + 20
    magic = struct.unpack_from("<H", data, optional_header_offset)[0]
    if magic == 0x10B:
        image_base = struct.unpack_from("<I", data, optional_header_offset + 28)[0]
    elif magic == 0x20B:
        image_base = struct.unpack_from("<Q", data, optional_header_offset + 24)[0]
    else:
        raise ValueError(f"unsupported PE optional header magic: 0x{magic:X}")

    section_offset = optional_header_offset + size_of_optional_header
    sections: list[Section] = []
    for i in range(number_of_sections):
        off = section_offset + i * 40
        name = data[off:off + 8].rstrip(b"\0").decode("ascii", errors="ignore")
        virtual_size = struct.unpack_from("<I", data, off + 8)[0]
        virtual_address = struct.unpack_from("<I", data, off + 12)[0]
        raw_size = struct.unpack_from("<I", data, off + 16)[0]
        raw_offset = struct.unpack_from("<I", data, off + 20)[0]
        characteristics = struct.unpack_from("<I", data, off + 36)[0]
        sections.append(
            Section(
                name=name,
                virtual_size=virtual_size,
                virtual_address=virtual_address,
                raw_size=raw_size,
                raw_offset=raw_offset,
                characteristics=characteristics,
            )
        )

    return image_base, sections


def rva_to_file_offset(sections: list[Section], rva: int) -> int | None:
    for sec in sections:
        size = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= rva < sec.virtual_address + size:
            return sec.raw_offset + (rva - sec.virtual_address)
    return None


def iter_candidate_offsets(data: bytes, image_base: int, sections: list[Section]) -> list[tuple[int, str]]:
    candidates: list[tuple[int, str]] = []
    seen: set[int] = set()

    known_raw = rva_to_file_offset(sections, KNOWN_SHELLCODE_RVA)
    if known_raw is not None and known_raw + SHELLCODE_SIZE <= len(data):
        candidates.append((known_raw, "known-rva"))
        seen.add(known_raw)

    writable_sections = [sec for sec in sections if sec.characteristics & IMAGE_SCN_MEM_WRITE]
    for sec in writable_sections:
        if sec.raw_size < SHELLCODE_SIZE:
            continue
        start = sec.raw_offset
        end = sec.raw_offset + sec.raw_size - SHELLCODE_SIZE + 1
        for raw_off in range(start, end):
            if raw_off in seen:
                continue
            candidates.append((raw_off, f"scan:{sec.name or 'unnamed'}"))
            seen.add(raw_off)

    return candidates


def find_shellcode(data: bytes, image_base: int, sections: list[Section]) -> tuple[bytes, list[int], int, int, str]:
    for raw_off, source in iter_candidate_offsets(data, image_base, sections):
        blob = data[raw_off:raw_off + SHELLCODE_SIZE]
        if len(blob) != SHELLCODE_SIZE:
            continue
        for seed in PRNG_SEEDS:
            shellcode = prng_decrypt(blob, seed)
            if not looks_like_shellcode(shellcode):
                continue
            expected = extract_expected(shellcode)
            return shellcode, expected, seed, raw_off, source
    raise ValueError("unable to locate a valid encrypted shellcode block")


def format_flag(flag_bytes: bytes) -> str:
    try:
        return flag_bytes.decode("ascii")
    except UnicodeDecodeError:
        return "".join(chr(b) if 32 <= b < 127 else f"\\x{b:02x}" for b in flag_bytes)


def solve_one(path: Path, run_binary: bool = False) -> SolveResult:
    data = path.read_bytes()
    image_base, sections = parse_pe(data)
    _, expected, seed, raw_offset, source = find_shellcode(data, image_base, sections)

    flag_bytes = reverse_transform(expected)
    transformed = forward_transform(flag_bytes)
    if transformed != expected:
        raise ValueError(f"{path.name}: reverse/forward verification failed")

    flag = format_flag(flag_bytes)
    runtime_output = None
    if run_binary:
        proc = subprocess.run(
            [str(path)],
            input=flag_bytes + b"\r\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=10,
        )
        runtime_output = proc.stdout.decode("latin1", errors="ignore").strip()

    return SolveResult(
        path=path,
        flag=flag,
        expected=expected,
        seed=seed,
        raw_offset=raw_offset,
        source=source,
        runtime_output=runtime_output,
    )


def collect_targets(cli_targets: list[str]) -> list[Path]:
    if cli_targets:
        return [Path(item) for item in cli_targets]

    base_dir = Path(__file__).resolve().parent
    return sorted(base_dir.glob("*.exe"))


def print_result(result: SolveResult) -> None:
    print(f"[+] {result.path.name}")
    print(f"    flag      : {result.flag}")
    print(f"    seed      : 0x{result.seed:08X}")
    print(f"    raw_off   : 0x{result.raw_offset:X}")
    print(f"    source    : {result.source}")
    if result.runtime_output is not None:
        print(f"    runtime   : {result.runtime_output}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Universal Dual Protection solver")
    parser.add_argument("targets", nargs="*", help="target PE files; default: all .exe beside this script")
    parser.add_argument("--run", action="store_true", help="run each sample once with the recovered flag")
    args = parser.parse_args()

    targets = collect_targets(args.targets)
    if not targets:
        print("[!] no target .exe files found")
        return 1

    failures = 0
    for path in targets:
        try:
            result = solve_one(path, run_binary=args.run)
            print_result(result)
        except Exception as exc:  # noqa: BLE001 - solver should continue on other samples
            failures += 1
            print(f"[-] {path.name}: {exc}")

    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
