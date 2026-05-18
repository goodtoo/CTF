#!/usr/bin/env python3
"""Generic solver for the "Where's bunny" reverse challenge (dynamic flag).

The binary embeds a unique 48-character upper-case hex ciphertext, so each
build produces a different ISCC{...} flag.  This script auto-extracts the
two pieces of per-build state directly from the PE (the target hex and the
10-element NUMS array initialised on the stack) and replays the verifier in
reverse to recover the plaintext.

Pipeline (built into the binary):
    1. Simulate 10 holes / 1000 iterations -> 4 surviving indices.
    2. Pick NUMS[idx] for each survivor as decimal-string keys k0..k3.
    3. RC4(k0)            on the inner ASCII text inside ISCC{...}
    4. byte-wise XOR(k1)
    5. byte-wise ADD(k2)
    6. PKCS#7 pad to 8-byte blocks
    7. XTEA encrypt with the first 16 bytes of sha256(k3)
    8. upper-case hex -> compared to the embedded target.

Usage::

    python solve_bunny.py [path_to_binary]

If no path is given, the script defaults to ``Where's bunny.exe`` next to
itself.
"""
from __future__ import annotations

import re
import struct
import sys
from hashlib import sha256
from pathlib import Path
from typing import Dict, List

DEFAULT_BINARY_NAMES = ("Where's bunny.exe", "Wheres bunny.exe", "bunny.exe")


# ---------------------------------------------------------------------------
# Static extraction helpers
# ---------------------------------------------------------------------------

def extract_target_hex(blob: bytes) -> str:
    """Locate the 48-character upper-case hex ciphertext inside the binary.

    The string is stored as a Rust ``&str`` literal preceded by its 4-byte
    little-endian length (``0x30 0x00 0x00 0x00`` == 48).  We try that exact
    layout first, then fall back to any standalone 48-hex run flanked by NUL
    bytes.
    """
    pat = re.compile(rb"\x30\x00\x00\x00([0-9A-F]{48})\x00")
    m = pat.search(blob)
    if m:
        return m.group(1).decode()

    pat2 = re.compile(rb"\x00([0-9A-F]{48})\x00")
    m = pat2.search(blob)
    if m:
        return m.group(1).decode()

    raise RuntimeError("Could not find a 48-character target hex string in the binary")


def _collect_stack_moves(blob: bytes) -> Dict[int, int]:
    """Collect ``mov [esp+disp], imm32`` pairs as ``{disp: imm}``.

    Handles both encodings the compiler emits:

    * ``C7 84 24 <disp32> <imm32>``  (disp32 form)
    * ``C7 44 24 <disp8>  <imm32>``  (disp8  form)
    """
    moves: Dict[int, int] = {}

    for m in re.finditer(rb"\xC7\x84\x24(....)(....)", blob, re.DOTALL):
        off = struct.unpack("<I", m.group(1))[0]
        val = struct.unpack("<I", m.group(2))[0]
        moves.setdefault(off, val)

    for m in re.finditer(rb"\xC7\x44\x24(.)(....)", blob, re.DOTALL):
        off = m.group(1)[0]
        val = struct.unpack("<I", m.group(2))[0]
        moves.setdefault(off, val)

    return moves


def extract_nums(blob: bytes) -> List[int]:
    """Recover the 10-element NUMS array initialised on the stack.

    The compiler emits ten consecutive ``mov dword ptr [esp+off], imm32``
    instructions whose ``off`` values form an arithmetic progression with a
    4-byte stride.  We simply look for the first such run of length 10 whose
    values look plausible (small positive integers).
    """
    moves = _collect_stack_moves(blob)
    if not moves:
        raise RuntimeError("No stack-init mov instructions found")

    sorted_offs = sorted(moves)
    for start in sorted_offs:
        run = [moves[start]]
        cur = start
        ok = True
        for _ in range(9):
            cur += 4
            if cur not in moves:
                ok = False
                break
            run.append(moves[cur])
        if not ok or len(run) != 10:
            continue
        if all(0 < v < 100000 for v in run):
            return run

    raise RuntimeError("Could not locate the 10-DWORD NUMS array")


# ---------------------------------------------------------------------------
# Hole-simulation (translated literally from the binary)
# ---------------------------------------------------------------------------

def find_survivors(num_holes: int = 10, max_iter: int = 1000) -> List[int]:
    holes = [1] * num_holes
    ecx = 0
    esi = 1
    while True:
        idx = ecx % num_holes
        ecx = idx + esi + 1
        esi += 1
        holes[idx] = 0
        if not (esi < max_iter):
            break
    return [i for i, alive in enumerate(holes) if alive]


# ---------------------------------------------------------------------------
# Crypto primitives
# ---------------------------------------------------------------------------

def _u32le(b: bytes) -> int:
    return int.from_bytes(b, "little")


def _p32le(v: int) -> bytes:
    return (v & 0xFFFFFFFF).to_bytes(4, "little")


def xtea_decrypt_block(block: bytes, key_words: List[int]) -> bytes:
    v0 = _u32le(block[:4])
    v1 = _u32le(block[4:8])
    delta = 0x9E3779B9
    total = (delta * 32) & 0xFFFFFFFF
    for _ in range(32):
        v1 = (v1 - (((v0 << 4) + key_words[2]) ^ (v0 + total) ^ ((v0 >> 5) + key_words[3]))) & 0xFFFFFFFF
        v0 = (v0 - (((v1 << 4) + key_words[0]) ^ (v1 + total) ^ ((v1 >> 5) + key_words[1]))) & 0xFFFFFFFF
        total = (total - delta) & 0xFFFFFFFF
    return _p32le(v0) + _p32le(v1)


def xtea_encrypt_block(block: bytes, key_words: List[int]) -> bytes:
    """Inverse of :func:`xtea_decrypt_block`.

    Despite the name the binary actually implements a plain TEA round
    function (``((v<<4)+k) ^ (v+sum) ^ ((v>>5)+k)``).  We mirror that here
    so the round-trip check stays meaningful.
    """
    v0 = _u32le(block[:4])
    v1 = _u32le(block[4:8])
    delta = 0x9E3779B9
    total = 0
    for _ in range(32):
        total = (total + delta) & 0xFFFFFFFF
        v0 = (v0 + (((v1 << 4) + key_words[0]) ^ (v1 + total) ^ ((v1 >> 5) + key_words[1]))) & 0xFFFFFFFF
        v1 = (v1 + (((v0 << 4) + key_words[2]) ^ (v0 + total) ^ ((v0 >> 5) + key_words[3]))) & 0xFFFFFFFF
    return _p32le(v0) + _p32le(v1)


def rc4(data: bytes, key: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        k = s[(s[i] + s[j]) & 0xFF]
        out.append(byte ^ k)
    return bytes(out)


# ---------------------------------------------------------------------------
# End-to-end solve / verify
# ---------------------------------------------------------------------------

def derive_keys(blob: bytes):
    target_hex = extract_target_hex(blob)
    nums = extract_nums(blob)
    survivors = find_survivors()
    keys = [str(nums[i]) for i in survivors]
    return target_hex, nums, survivors, keys


def encrypt_inner(inner: str, keys: List[str]) -> str:
    """Forward direction: encrypt ``inner`` with the four keys -> hex string."""
    if len(keys) < 4:
        raise RuntimeError(f"need >=4 keys, got {keys}")

    stage1 = rc4(inner.encode("latin1"), keys[0].encode())
    xor_key = keys[1].encode()
    stage2 = bytes(b ^ xor_key[i % len(xor_key)] for i, b in enumerate(stage1))
    add_key = keys[2].encode()
    stage3 = bytes((b + add_key[i % len(add_key)]) & 0xFF for i, b in enumerate(stage2))

    pad_len = 8 - (len(stage3) % 8)
    if pad_len == 0:
        pad_len = 8
    padded = stage3 + bytes([pad_len]) * pad_len

    xtea_key = bytes.fromhex(sha256(keys[3].encode()).hexdigest())[:16]
    key_words = [_u32le(xtea_key[i:i + 4]) for i in range(0, 16, 4)]
    ct = b"".join(
        xtea_encrypt_block(padded[i:i + 8], key_words)
        for i in range(0, len(padded), 8)
    )
    return ct.hex().upper()


def decrypt_target(target_hex: str, keys: List[str]) -> str:
    if len(keys) < 4:
        raise RuntimeError(f"need >=4 keys, got {keys}")
    if len(target_hex) % 16 != 0:
        raise RuntimeError(f"target hex length {len(target_hex)} is not a multiple of 16")

    cipher = bytes.fromhex(target_hex)
    xtea_key = bytes.fromhex(sha256(keys[3].encode()).hexdigest())[:16]
    key_words = [_u32le(xtea_key[i:i + 4]) for i in range(0, 16, 4)]

    pt = b"".join(
        xtea_decrypt_block(cipher[i:i + 8], key_words)
        for i in range(0, len(cipher), 8)
    )

    pad = pt[-1]
    if not 1 <= pad <= 8 or pt[-pad:] != bytes([pad]) * pad:
        raise RuntimeError(f"bad PKCS#7 padding (pad={pad}, tail={pt[-8:].hex()})")
    stage3 = pt[:-pad]

    add_key = keys[2].encode()
    stage2 = bytes((b - add_key[i % len(add_key)]) & 0xFF for i, b in enumerate(stage3))
    xor_key = keys[1].encode()
    stage1 = bytes(b ^ xor_key[i % len(xor_key)] for i, b in enumerate(stage2))

    return rc4(stage1, keys[0].encode()).decode("latin1")


def solve(binary_path: Path, verbose: bool = True) -> str:
    blob = binary_path.read_bytes()
    target_hex, nums, survivors, keys = derive_keys(blob)

    if verbose:
        print(f"[+] binary         : {binary_path}")
        print(f"[+] target hex     : {target_hex}")
        print(f"[+] NUMS           : {nums}")
        print(f"[+] survivors      : {survivors}")
        print(f"[+] cipher keys    : {keys}")

    inner = decrypt_target(target_hex, keys)
    flag = f"ISCC{{{inner}}}"

    # Sanity-check by re-encrypting the recovered plaintext.
    round_trip = encrypt_inner(inner, keys)
    if round_trip != target_hex:
        raise RuntimeError(
            f"round-trip mismatch:\n  got  {round_trip}\n  want {target_hex}"
        )
    if verbose:
        print(f"[+] round-trip OK  : {round_trip}")
    return flag


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _resolve_default_binary() -> Path:
    here = Path(__file__).resolve().parent
    for candidate in DEFAULT_BINARY_NAMES:
        p = here / candidate
        if p.exists():
            return p
    return here / DEFAULT_BINARY_NAMES[0]


def main(argv: List[str]) -> int:
    target = Path(argv[1]) if len(argv) > 1 else _resolve_default_binary()
    if not target.exists():
        print(f"[-] binary not found: {target}", file=sys.stderr)
        return 1
    flag = solve(target)
    print(f"[+] flag           : {flag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
