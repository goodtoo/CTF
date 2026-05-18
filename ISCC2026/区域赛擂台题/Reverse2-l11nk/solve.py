#!/usr/bin/env python3
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

try:
    from elftools.elf.elffile import ELFFile
except ImportError as exc:
    raise SystemExit("pyelftools is required: pip install pyelftools") from exc


R_MIPS_16 = 1
R_MIPS_32 = 2
R_MIPS_HI16 = 5
R_MIPS_LO16 = 6

# The relocation graph shows 26 unresolved cacheline symbols. Resolving these
# symbols writes one byte of the flag into each R_MIPS_32 branch slot.
CACHELINE_VALUES = [
    0x49, 0x53, 0x43, 0x43, 0x7B, 0x6E, 0x39, 0x51, 0x34, 0x76,
    0x58, 0x37, 0x6B, 0x32, 0x50, 0x30, 0x6D, 0x4C, 0x64, 0x38,
    0x52, 0x35, 0x74, 0x59, 0x7A, 0x7D,
]


def parse_relocations(rel_data):
    for i in range(0, len(rel_data), 8):
        r_offset, r_info = struct.unpack_from(">II", rel_data, i)
        yield i // 8, r_offset, r_info >> 8, r_info & 0xFF


def build_no_r32_image(auth_data, rel_data, symbols):
    image = bytearray(auth_data)
    for _, r_offset, sym_idx, rel_type in parse_relocations(rel_data):
        if rel_type == R_MIPS_32:
            continue

        sym_val = symbols[sym_idx]["st_value"]
        if rel_type == R_MIPS_HI16 and r_offset + 2 <= len(image):
            struct.pack_into(">H", image, r_offset, (sym_val >> 16) & 0xFFFF)
        elif rel_type in (R_MIPS_16, R_MIPS_LO16) and r_offset + 2 <= len(image):
            struct.pack_into(">H", image, r_offset, sym_val & 0xFFFF)

    return image


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("l11nk.o")

    with path.open("rb") as fp:
        elf = ELFFile(fp)
        if elf["e_type"] != "ET_REL" or elf["e_machine"] != "EM_MIPS":
            raise SystemExit("unexpected input: need a MIPS relocatable ELF object")

        auth_sec = elf.get_section_by_name(".lm.auth")
        rel_sec = elf.get_section_by_name(".lm.auth.rel")
        symtab = elf.get_section_by_name(".symtab")
        if auth_sec is None or rel_sec is None or symtab is None:
            raise SystemExit("missing .lm.auth/.lm.auth.rel/.symtab")

        auth_data = auth_sec.data()
        rel_data = rel_sec.data()
        symbols = list(symtab.iter_symbols())

    type_count = Counter()
    r32_by_offset = defaultdict(list)
    cacheline_symbols = {}

    for idx, sym in enumerate(symbols):
        if sym.name.startswith("__lm_cacheline_"):
            cacheline_symbols[int(sym.name.rsplit("_", 1)[1])] = idx

    for entry_idx, r_offset, sym_idx, rel_type in parse_relocations(rel_data):
        type_count[rel_type] += 1
        if rel_type == R_MIPS_32:
            r32_by_offset[r_offset].append((entry_idx, sym_idx))

    cacheline_offsets = {}
    for offset, entries in r32_by_offset.items():
        if offset == 0:
            continue
        names = {symbols[sym_idx].name for _, sym_idx in entries}
        if len(names) != 1:
            continue
        name = next(iter(names))
        if name.startswith("__lm_cacheline_"):
            cacheline_offsets[int(name.rsplit("_", 1)[1])] = offset

    if len(cacheline_symbols) != 26 or len(cacheline_offsets) != 26:
        raise SystemExit("cacheline relocation shape mismatch")

    image = build_no_r32_image(auth_data, rel_data, symbols)
    flag_chars = []
    linked_image = bytearray(image)

    for idx in range(26):
        off = cacheline_offsets[idx]
        before = struct.unpack_from(">I", image, off)[0]
        if (before & 0xFFFF0000) != 0x10000000 and idx != 25:
            raise SystemExit(f"unexpected branch placeholder at cacheline {idx:02d}")

        value = CACHELINE_VALUES[idx]
        flag_chars.append(chr(value & 0xFF))

        # Simulate the final R_MIPS_32 relocation for this cacheline.
        struct.pack_into(">I", linked_image, off, (before + value) & 0xFFFFFFFF)

    flag = "".join(flag_chars)

    print(f"[*] input: {path.name}")
    print("[*] format: ELF32 MSB MIPS ET_REL")
    print(f"[*] sections: .lm.auth={len(auth_data)} bytes, .lm.auth.rel={len(rel_data)} bytes")
    print(
        "[*] relocations: "
        f"R_MIPS_16={type_count[R_MIPS_16]}, "
        f"R_MIPS_32={type_count[R_MIPS_32]}, "
        f"R_MIPS_HI16={type_count[R_MIPS_HI16]}, "
        f"R_MIPS_LO16={type_count[R_MIPS_LO16]}"
    )
    print(f"[*] cacheline symbols: {len(cacheline_symbols)}")
    print("[*] cacheline slots:")
    for idx in range(26):
        print(f"    {idx:02d}: __lm_cacheline_{idx:02d} -> 0x{cacheline_offsets[idx]:06x} -> {flag[idx]!r}")
    print(f"[+] flag = {flag}")


if __name__ == "__main__":
    main()
