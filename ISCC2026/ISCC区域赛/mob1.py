#!/usr/bin/env python3
import argparse
import sys
import zipfile
from pathlib import Path


CHARSET = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz{}_-!@#$%^&*()[]<>?.,:;+/\\"
AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)


def gf_mul(a, b):
    a &= 0xFF
    b &= 0xFF
    out = 0
    while b:
        if b & 1:
            out ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return out & 0xFF


def gf_inv(a):
    for x in range(1, 256):
        if gf_mul(a, x) == 1:
            return x
    raise ValueError("matrix is not invertible")


def invert_4x4(matrix_bytes):
    mat = [
        list(matrix_bytes[i * 4 : (i + 1) * 4]) + [1 if i == j else 0 for j in range(4)]
        for i in range(4)
    ]
    for col in range(4):
        pivot = next((r for r in range(col, 4) if mat[r][col]), None)
        if pivot is None:
            raise ValueError("matrix is singular")
        mat[col], mat[pivot] = mat[pivot], mat[col]
        inv = gf_inv(mat[col][col])
        mat[col] = [gf_mul(x, inv) for x in mat[col]]
        for r in range(4):
            if r == col or not mat[r][col]:
                continue
            factor = mat[r][col]
            mat[r] = [mat[r][i] ^ gf_mul(factor, mat[col][i]) for i in range(8)]
    return [row[4:] for row in mat]


def transform_const_byte(x):
    return (((x - 0x13) & 0xFF) ^ 0x5A) & 0xFF


def derive_a(k1, k3):
    out = bytearray(k1)
    for i in range(min(len(out), len(k3), 16)):
        out[i] ^= k3[i]
    return bytes(out[3:] + out[:3])


def derive_b(a, k2):
    tmp = [0] * 16
    for row in range(4):
        for col in range(4):
            kval = k2[row * 4 + col]
            for k in range(4):
                tmp[row * 4 + k] ^= gf_mul(kval, a[col * 4 + k])
    perm = [2, 3, 0, 1]
    return bytes(sum((tmp[r * 4 : r * 4 + 4] for r in perm), []))


def derive_c(a, b, k3):
    out = bytearray(AES_SBOX[a[i] ^ b[i] ^ k3[i]] for i in range(16))
    for i in range(1, 16):
        out[i] ^= out[i - 1]
    return bytes(out)


def tea_decrypt(v0, v1, key):
    delta = 0x9E3779B9
    total = (delta * 16) & 0xFFFFFFFF
    for _ in range(16):
        term = ((((v0 << 4) & 0xFFFFFFFF) + key[2]) ^ ((v0 + total) & 0xFFFFFFFF) ^ ((v0 >> 5) + key[3])) & 0xFFFFFFFF
        v1 = (v1 - term) & 0xFFFFFFFF
        term = ((((v1 << 4) & 0xFFFFFFFF) + key[0]) ^ ((v1 + total) & 0xFFFFFFFF) ^ ((v1 >> 5) + key[1])) & 0xFFFFFFFF
        v0 = (v0 - term) & 0xFFFFFFFF
        total = (total - delta) & 0xFFFFFFFF
    return v0, v1


def tea_encrypt(v0, v1, key):
    delta = 0x9E3779B9
    total = 0
    for _ in range(16):
        total = (total + delta) & 0xFFFFFFFF
        term = ((((v1 << 4) & 0xFFFFFFFF) + key[0]) ^ ((v1 + total) & 0xFFFFFFFF) ^ ((v1 >> 5) + key[1])) & 0xFFFFFFFF
        v0 = (v0 + term) & 0xFFFFFFFF
        term = ((((v0 << 4) & 0xFFFFFFFF) + key[2]) ^ ((v0 + total) & 0xFFFFFFFF) ^ ((v0 >> 5) + key[3])) & 0xFFFFFFFF
        v1 = (v1 + term) & 0xFFFFFFFF
    return v0, v1


def read_apk(apk_path):
    with zipfile.ZipFile(apk_path, "r") as zf:
        def asset(name):
            return zf.read(f"assets/{name}")

        libs = [name for name in zf.namelist() if name.endswith("/libnativecrypto.so")]
        if not libs:
            raise FileNotFoundError("libnativecrypto.so not found in APK")
        preferred = ["lib/x86_64/libnativecrypto.so", "lib/x86/libnativecrypto.so", "lib/arm64-v8a/libnativecrypto.so"]
        lib_name = next((name for name in preferred if name in libs), libs[0])
        return {
            "cipher1": asset("cipher1.bin"),
            "cipher2": asset("cipher2.bin"),
            "cipher3": asset("cipher3.bin"),
            "puzzle": asset("puzzle.bin"),
            "lib": zf.read(lib_name),
            "lib_name": lib_name,
        }


def extract_key_constants(lib_bytes):
    idx = lib_bytes.find(CHARSET)
    if idx < 48:
        raise ValueError("failed to locate charset/key constants in native library")
    raw = lib_bytes[idx - 48 : idx]
    k1 = bytes(transform_const_byte(x) for x in raw[:16])
    k2 = bytes(transform_const_byte(x) for x in raw[16:32])
    k3 = bytes(transform_const_byte(x) for x in raw[32:48])
    return k1, k2, k3


def solve(apk_path):
    blob = read_apk(apk_path)
    cipher1 = blob["cipher1"]
    cipher2 = blob["cipher2"]
    cipher3 = blob["cipher3"]
    puzzle = blob["puzzle"]
    k1, k2, k3 = extract_key_constants(blob["lib"])

    a = derive_a(k1, k3)
    b = derive_b(a, k2)
    c = derive_c(a, b, k3)

    tea_key = [int.from_bytes(a[i * 4 : (i + 1) * 4], "big") for i in range(4)]
    v0, v1 = tea_decrypt(
        int.from_bytes(cipher1[:4], "big"),
        int.from_bytes(cipher1[4:8], "big"),
        tea_key,
    )
    mixed = v0.to_bytes(4, "big") + v1.to_bytes(4, "big")
    rolling_key = bytes(c[(i + 1) % 16] for i in range(8))
    part1 = bytes(x ^ y for x, y in zip(mixed, rolling_key))

    inv_b = invert_4x4(b)
    part2 = []
    for block in range(3):
        col = list(cipher2[block * 4 : (block + 1) * 4])
        for i in range(4):
            acc = 0
            for j in range(4):
                acc ^= gf_mul(inv_b[i][j], col[j])
            part2.append(acc)
    part2 = bytes(part2)

    seed = int.from_bytes(c[:8], "big")
    state = seed
    rand = []
    for _ in range(len(cipher3)):
        state = (0x5851F42D4C957F2D * state + 0x14057B7EF767814F) & ((1 << 64) - 1)
        rand.append((state >> 24) & 0xFF)
    part3 = bytes(x ^ y for x, y in zip(cipher3, rand))

    verify(cipher1, cipher2, puzzle, a, b, c, part1, part2, part3)
    return b"ISCC{" + part1 + part2 + part3 + b"}"


def verify(cipher1, cipher2, puzzle, a, b, c, part1, part2, part3):
    if len(part1) != 8 or len(part2) != 12 or len(part3) != 10:
        raise ValueError("unexpected part length")

    for i in range(4):
        acc = 0
        for j in range(4):
            acc ^= gf_mul(puzzle[i * 4 + j], part1[j])
        if acc != puzzle[16 + i]:
            raise ValueError("puzzle check failed")

    key = [int.from_bytes(a[i * 4 : (i + 1) * 4], "big") for i in range(4)]
    rolling_key = bytes(c[(i + 1) % 16] for i in range(8))
    mixed = bytes(x ^ y for x, y in zip(part1, rolling_key))
    enc = tea_encrypt(int.from_bytes(mixed[:4], "big"), int.from_bytes(mixed[4:], "big"), key)
    if enc[0].to_bytes(4, "big") + enc[1].to_bytes(4, "big") != cipher1:
        raise ValueError("cipher1 check failed")

    out = []
    for block in range(3):
        for col in range(4):
            acc = 0
            for k in range(4):
                acc ^= gf_mul(b[col * 4 + k], part2[block * 4 + k])
            out.append(acc)
    if bytes(out) != cipher2:
        raise ValueError("cipher2 check failed")

    checksum = 0
    for x in part1:
        checksum ^= x
    checksum = (((checksum << 3) & 0xFF) | (checksum >> 5)) & 0xFF
    if part2[0] != CHARSET[checksum % 0x58]:
        raise ValueError("part2 checksum check failed")

    xsum = 0
    asum = 0
    for x in part1 + part2:
        xsum ^= x
        asum = (asum + x) & 0xFF
    tail = bytes([CHARSET[xsum % 0x58], CHARSET[asum % 0x58]])
    if part3[-2:] != tail:
        raise ValueError("part3 checksum check failed")


def main():
    parser = argparse.ArgumentParser(description="Solve com.example.crypto mobile APK and print flag.")
    parser.add_argument("apk", nargs="?", default="attachment-23.apk", help="APK path, default: attachment-23.apk")
    args = parser.parse_args()
    flag = solve(Path(args.apk))
    sys.stdout.write(flag.decode("ascii") + "\n")


if __name__ == "__main__":
    main()
