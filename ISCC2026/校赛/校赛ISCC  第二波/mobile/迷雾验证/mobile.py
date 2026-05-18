#!/usr/bin/env python3
r"""
Auto solver for the ISCC mobile challenge "迷雾验证".

Usage:
    python solve_mobile01.py
    python solve_mobile01.py E:\traexiangmu\ISCC\apk\attachment-8.apk
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path

try:
    from Crypto.Cipher import AES
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "pycryptodome is required. Activate the provided venv before running."
    ) from exc


DEFAULT_APK = Path(r"attachme.apk")
FLAG_PREFIX = "ISCC{"
FLAG_SUFFIX = "}"
AES_KEY = b"1234567890abcdef"
AES_IV = b"abcdef1234567890"
TARGET_RE = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{7}[0-9a-f]{22}(?![A-Za-z0-9+/])")
BASE64_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
LOWER_FRAGMENT_RE = re.compile(rb"[a-z0-9.-]{3,4}")
ELF_MAGIC = b"\x7fELF"
RC4_KEY_SYMBOL = "_Z11get_rc4_keyv"
XOR_KEY_SYMBOL = "_Z11get_xor_keyv"


@dataclass(frozen=True)
class ElfSection:
    name: str
    addr: int
    offset: int
    size: int
    entsize: int


@dataclass(frozen=True)
class ElfSymbol:
    name: str
    value: int
    size: int


def pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        raise ValueError("empty AES plaintext")
    pad = data[-1]
    if pad == 0 or pad > 16 or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("invalid PKCS7 padding")
    return data[:-pad]


def decrypt_asset_key(blob: bytes) -> str:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    plaintext = pkcs7_unpad(cipher.decrypt(blob))
    return plaintext.decode("utf-8").strip()


def build_keyed_b64_table(key: bytes) -> bytes:
    shift = sum(key) & 0x3F
    return BASE64_ALPHABET[shift:] + BASE64_ALPHABET[:shift]


def custom_b64_decode(encoded: bytes, table: bytes) -> bytes:
    reverse = {char: idx for idx, char in enumerate(table)}
    value = 0
    bits = -8
    output = bytearray()
    for char in encoded:
        value = (value << 6) | reverse[char]
        bits += 6
        if bits >= 0:
            output.append((value >> bits) & 0xFF)
            bits -= 8
    return bytes(output)


def custom_b64_encode(data: bytes, table: bytes) -> bytes:
    value = 0
    bits = -6
    output = bytearray()
    for byte in data:
        value = (value << 8) | byte
        bits += 8
        while bits >= 0:
            output.append(table[(value >> bits) & 0x3F])
            bits -= 6
    if bits > -6:
        output.append(table[((value << 8) >> (bits + 8)) & 0x3F])
    return bytes(output)


def rc4_crypt(data: bytes, key: bytes) -> bytes:
    sbox = list(range(256))
    j = 0
    for i in range(256):
        j = (j + sbox[i] + key[i % len(key)]) & 0xFF
        sbox[i], sbox[j] = sbox[j], sbox[i]

    output = bytearray()
    i = 0
    j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + sbox[i]) & 0xFF
        sbox[i], sbox[j] = sbox[j], sbox[i]
        keystream = sbox[(sbox[i] + sbox[j]) & 0xFF]
        output.append(byte ^ keystream)
    return bytes(output)


def xor_cycle(data: bytes, key: bytes) -> bytes:
    return bytes(byte ^ key[idx % len(key)] for idx, byte in enumerate(data))


def read_cstring(blob: bytes, start: int) -> bytes:
    end = blob.find(b"\x00", start)
    if end == -1:
        raise ValueError("unterminated C string in ELF blob")
    return blob[start:end]


def parse_elf_sections(blob: bytes) -> list[ElfSection]:
    if blob[:4] != ELF_MAGIC:
        raise ValueError("library is not an ELF file")
    if blob[4] != 2 or blob[5] != 1:
        raise ValueError("only 64-bit little-endian ELF files are supported")

    e_shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", blob, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", blob, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", blob, 0x3E)[0]

    raw_sections: list[tuple[int, int, int, int, int]] = []
    for index in range(e_shnum):
        entry_offset = e_shoff + index * e_shentsize
        sh_name, _, _, sh_addr, sh_offset, sh_size, _, _, _, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ",
            blob,
            entry_offset,
        )
        raw_sections.append((sh_name, sh_addr, sh_offset, sh_size, sh_entsize))

    shstr_name, shstr_addr, shstr_offset, shstr_size, _ = raw_sections[e_shstrndx]
    del shstr_name, shstr_addr
    shstrtab = blob[shstr_offset : shstr_offset + shstr_size]

    sections: list[ElfSection] = []
    for sh_name, sh_addr, sh_offset, sh_size, sh_entsize in raw_sections:
        name = read_cstring(shstrtab, sh_name).decode("ascii", "replace")
        sections.append(
            ElfSection(
                name=name,
                addr=sh_addr,
                offset=sh_offset,
                size=sh_size,
                entsize=sh_entsize,
            )
        )
    return sections


def parse_elf_symbols(blob: bytes, sections: list[ElfSection]) -> dict[str, ElfSymbol]:
    section_map = {section.name: section for section in sections}
    dynsym = section_map.get(".dynsym")
    dynstr = section_map.get(".dynstr")
    if dynsym is None or dynstr is None or dynsym.entsize == 0:
        raise ValueError("dynamic symbol table not found in ELF")

    dynsym_blob = blob[dynsym.offset : dynsym.offset + dynsym.size]
    dynstr_blob = blob[dynstr.offset : dynstr.offset + dynstr.size]
    symbols: dict[str, ElfSymbol] = {}
    for offset in range(0, len(dynsym_blob), dynsym.entsize):
        st_name = struct.unpack_from("<I", dynsym_blob, offset)[0]
        st_value = struct.unpack_from("<Q", dynsym_blob, offset + 0x8)[0]
        st_size = struct.unpack_from("<Q", dynsym_blob, offset + 0x10)[0]
        if st_name == 0:
            continue
        name = read_cstring(dynstr_blob, st_name).decode("ascii", "replace")
        symbols[name] = ElfSymbol(name=name, value=st_value, size=st_size)
    return symbols


def va_to_offset(sections: list[ElfSection], va: int) -> int:
    for section in sections:
        if section.addr <= va < section.addr + section.size:
            return section.offset + (va - section.addr)
    raise ValueError(f"virtual address 0x{va:x} is outside mapped ELF sections")


def section_name_for_va(sections: list[ElfSection], va: int) -> str | None:
    for section in sections:
        if section.addr <= va < section.addr + section.size:
            return section.name
    return None


def extract_symbol_blob(
    blob: bytes,
    sections: list[ElfSection],
    symbols: dict[str, ElfSymbol],
    symbol_name: str,
) -> tuple[int, bytes]:
    symbol = symbols.get(symbol_name)
    if symbol is None or symbol.size == 0:
        raise ValueError(f"required symbol not found: {symbol_name}")
    start = va_to_offset(sections, symbol.value)
    end = start + symbol.size
    return symbol.value, blob[start:end]


def iter_rip_relative_rodata_strings(
    blob: bytes,
    sections: list[ElfSection],
    func_va: int,
    func_blob: bytes,
) -> list[bytes]:
    fragments: list[bytes] = []
    seen: set[bytes] = set()
    for index in range(0, len(func_blob) - 7):
        if func_blob[index : index + 3] != b"\x48\x8d\x35":
            continue
        displacement = struct.unpack_from("<i", func_blob, index + 3)[0]
        target_va = func_va + index + 7 + displacement
        if section_name_for_va(sections, target_va) != ".rodata":
            continue
        fragment = read_cstring(blob, va_to_offset(sections, target_va))
        if not LOWER_FRAGMENT_RE.fullmatch(fragment):
            continue
        if fragment in seen:
            continue
        seen.add(fragment)
        fragments.append(fragment)
    return fragments


def extract_native_keys(library_blob: bytes) -> tuple[bytes, bytes]:
    sections = parse_elf_sections(library_blob)
    symbols = parse_elf_symbols(library_blob, sections)

    rc4_va, rc4_func = extract_symbol_blob(library_blob, sections, symbols, RC4_KEY_SYMBOL)
    rc4_fragments = iter_rip_relative_rodata_strings(library_blob, sections, rc4_va, rc4_func)
    if len(rc4_fragments) != 3:
        raise ValueError(f"unexpected RC4 key fragments: {rc4_fragments!r}")
    rc4_key = b"".join(rc4_fragments)[::-1]

    xor_va, xor_func = extract_symbol_blob(library_blob, sections, symbols, XOR_KEY_SYMBOL)
    xor_fragments = iter_rip_relative_rodata_strings(library_blob, sections, xor_va, xor_func)
    if len(xor_fragments) != 3:
        raise ValueError(f"unexpected XOR key fragments: {xor_fragments!r}")
    xor_source = xor_fragments[2] + xor_fragments[0] + xor_fragments[1]
    xor_key = bytes((byte - 1) & 0xFF for byte in xor_source)

    return rc4_key, xor_key


def extract_target(library_blob: bytes) -> str:
    matches = [match.group().decode("ascii") for match in TARGET_RE.finditer(library_blob)]
    if not matches:
        raise ValueError("target ciphertext not found in libmobile01.so")
    if len(matches) > 1:
        raise ValueError(f"multiple target candidates found: {matches}")
    return matches[0]


def split_target(target: str) -> tuple[str, str, str]:
    return target[:7], target[7:19], target[19:29]


def solve_inner(target: str, b64_key: str, rc4_key: bytes, xor_key: bytes) -> str:
    b64_part, rc4_part, xor_part = split_target(target)
    table = build_keyed_b64_table(b64_key.encode("utf-8"))
    first = custom_b64_decode(b64_part.encode("ascii"), table)
    second = rc4_crypt(bytes.fromhex(rc4_part), rc4_key)
    third = xor_cycle(bytes.fromhex(xor_part), xor_key)
    inner = first + second + third
    return inner.decode("utf-8")


def encrypt_inner(inner: str, b64_key: str, rc4_key: bytes, xor_key: bytes) -> str:
    raw = inner.encode("utf-8")
    if len(raw) < 11:
        raise ValueError("inner payload is too short")
    table = build_keyed_b64_table(b64_key.encode("utf-8"))
    first = custom_b64_encode(raw[:5], table).decode("ascii")
    second = rc4_crypt(raw[5:11], rc4_key).hex()
    third = xor_cycle(raw[11:], xor_key).hex()
    return first + second + third


def read_apk(apk_path: Path) -> tuple[bytes, bytes, str]:
    with zipfile.ZipFile(apk_path, "r") as apk:
        asset_blob = apk.read("assets/bin.data")
        lib_names = sorted(
            name
            for name in apk.namelist()
            if name.endswith("/libmobile01.so") or name == "libmobile01.so"
        )
        if not lib_names:
            raise ValueError("libmobile01.so not found in APK")
        preferred = next((name for name in lib_names if "x86_64" in name), lib_names[0])
        library_blob = apk.read(preferred)
    return asset_blob, library_blob, preferred


def solve_apk(apk_path: Path) -> dict[str, str]:
    asset_blob, library_blob, library_name = read_apk(apk_path)
    b64_key = decrypt_asset_key(asset_blob)
    rc4_key, xor_key = extract_native_keys(library_blob)
    target = extract_target(library_blob)
    inner = solve_inner(target, b64_key, rc4_key, xor_key)
    flag = f"{FLAG_PREFIX}{inner}{FLAG_SUFFIX}"
    recomputed = encrypt_inner(inner, b64_key, rc4_key, xor_key)
    return {
        "apk": str(apk_path),
        "library": library_name,
        "b64_key": b64_key,
        "rc4_key": rc4_key.decode("ascii"),
        "xor_key": xor_key.decode("ascii"),
        "target": target,
        "inner": inner,
        "flag": flag,
        "recomputed": recomputed,
        "verified": str(recomputed == target),
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Solve the ISCC mobile01 APK.")
    parser.add_argument(
        "apk",
        nargs="?",
        default=str(DEFAULT_APK),
        help="Path to the APK file",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    apk_path = Path(args.apk)
    if not apk_path.is_file():
        raise SystemExit(f"APK not found: {apk_path}")

    result = solve_apk(apk_path)
    print(f"apk       : {result['apk']}")
    print(f"library   : {result['library']}")
    print(f"b64_key   : {result['b64_key']}")
    print(f"rc4_key   : {result['rc4_key']}")
    print(f"xor_key   : {result['xor_key']}")
    print(f"target    : {result['target']}")
    print(f"inner     : {result['inner']}")
    print(f"flag      : {result['flag']}")
    print(f"recomputed: {result['recomputed']}")
    print(f"verified  : {result['verified']}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("interrupted")
