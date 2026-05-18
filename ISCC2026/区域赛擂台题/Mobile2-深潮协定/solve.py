#!/usr/bin/env python3

SHIFTS_HEX = "0b04110916060d"
MASK_HEX = "1337c0de42a5197f"
ALPHABET = "Qh2s7Ca9VxN4fKpB8J1mL+zoF0ewAyOu3DrRYSgPItU6McdkXl/WTnGEZ5ivbHjq"
TARGET = "T8GHtJzYDRX7siXzWKLJCGlrpi1sVwnvMhZCPj3jwDWYU4Y="


def custom_b64_decode(data: str, alphabet: str) -> bytes:
    table = {ch: i for i, ch in enumerate(alphabet)}
    value = 0
    bits = -8
    out = bytearray()

    for ch in data:
        if ch == "=":
            break
        value = (value << 6) | table[ch]
        bits += 6
        if bits >= 0:
            out.append((value >> bits) & 0xFF)
            bits -= 8

    return bytes(out)


def lfsr_stream(size: int) -> bytes:
    state = 0x5D
    stream = bytearray()

    for i in range(size):
        bit = (state ^ (state >> 2) ^ (state >> 3) ^ (state >> 5)) & 1
        state = ((state >> 1) | (bit << 7)) & 0xFF
        stream.append((state + i * 7) & 0xFF)

    return bytes(stream)


def reverse_java_transform(data: bytes, shifts: bytes, mask: bytes) -> bytes:
    prev = 0
    out = bytearray()

    for i, cur in enumerate(data):
        shifted = ((cur - prev - i * 3) & 0xFF) ^ mask[i % len(mask)]
        original = ((shifted - 32 - shifts[i % len(shifts)]) % 95) + 32
        out.append(original)
        prev = cur

    return bytes(out)


def main() -> None:
    shifts = bytes.fromhex(SHIFTS_HEX)
    mask = bytes.fromhex(MASK_HEX)

    decoded_target = custom_b64_decode(TARGET, ALPHABET)
    native_reversed = bytes(
        x ^ y for x, y in zip(decoded_target, lfsr_stream(len(decoded_target)))
    )
    inner = reverse_java_transform(native_reversed, shifts, mask)
    flag = f"ISCC{{{inner.decode('ascii')}}}"

    print(f"decoded target : {decoded_target.hex()}")
    print(f"native reversed: {native_reversed.hex()}")
    print(f"inner flag     : {inner.decode('ascii')}")
    print(f"flag           : {flag}")


if __name__ == "__main__":
    main()
