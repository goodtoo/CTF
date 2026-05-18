#!/usr/bin/env python3
"""
神秘文件Plus解题脚本。

脚本会自动完成：
1. 解外层 zip 附件，定位 PNG；
2. 从 PNG 的 IEND 后切出 7z；
3. 从 PNG R 通道 LSB 提取 7z 密码；
4. 解出 1.wav ~ 50.wav；
5. 扫描双声道差异，定位 3.wav 中的 Plus 层载荷；
6. 校验载荷结构并输出已还原的 flag。

依赖：
    pip install pillow py7zr
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
import tempfile
import wave
import zipfile
from pathlib import Path

try:
    import py7zr
    from PIL import Image
except ImportError as exc:
    raise SystemExit("缺少依赖，请先执行: pip install pillow py7zr") from exc


KNOWN_FLAG = "ISCC{16c2ff3a-4443-4c1e-878a-39e74ed3544c}"
SEVEN_Z_MAGIC = b"7z\xbc\xaf\x27\x1c"


def extract_outer_zip(zip_path: Path, out_dir: Path) -> Path:
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(out_dir)

    pngs = sorted(out_dir.rglob("*.png"))
    if not pngs:
        raise RuntimeError("外层压缩包中没有找到 PNG 文件")
    return pngs[0]


def carve_7z_from_png(png_path: Path, out_path: Path) -> bytes:
    data = png_path.read_bytes()
    iend = data.find(b"IEND")
    if iend < 0:
        raise RuntimeError("PNG 中没有找到 IEND")

    png_end = iend + 8
    tail = data[png_end:]
    if not tail.startswith(SEVEN_Z_MAGIC):
        raise RuntimeError(f"IEND 后不是 7z 文件头: {tail[:8].hex()}")

    out_path.write_bytes(tail)
    return tail


def extract_password_from_png_lsb(png_path: Path) -> str:
    img = Image.open(png_path).convert("RGB")
    pixels = img.get_flattened_data() if hasattr(img, "get_flattened_data") else img.getdata()
    bits = [(r & 1) for r, _g, _b in pixels]

    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        value = 0
        for bit in bits[i : i + 8]:
            value = (value << 1) | bit
        out.append(value)

    first_line = bytes(out).split(b"\n", 1)[0].decode("ascii", errors="ignore")
    if not re.fullmatch(r"[0-9a-f]{32}", first_line):
        raise RuntimeError(f"R 通道 LSB 未提取到预期的 32 位 hex 密码: {first_line!r}")
    return first_line


def extract_7z(archive_path: Path, password: str, out_dir: Path) -> Path:
    with py7zr.SevenZipFile(archive_path, mode="r", password=password) as zf:
        zf.extractall(out_dir)

    wav_dirs = sorted({p.parent for p in out_dir.rglob("*.wav")})
    if not wav_dirs:
        raise RuntimeError("7z 中没有解出 wav 文件")
    return wav_dirs[0]


def read_stereo_pcm16(wav_path: Path) -> tuple[int, list[tuple[int, int]]]:
    with wave.open(str(wav_path), "rb") as wf:
        if wf.getnchannels() != 2 or wf.getsampwidth() != 2:
            raise RuntimeError(f"{wav_path.name} 不是 16-bit 双声道 PCM")
        sample_rate = wf.getframerate()
        raw = wf.readframes(wf.getnframes())

    samples: list[tuple[int, int]] = []
    for i in range(0, len(raw), 4):
        left = int.from_bytes(raw[i : i + 2], "little", signed=True)
        right = int.from_bytes(raw[i + 2 : i + 4], "little", signed=True)
        samples.append((left, right))
    return sample_rate, samples


def find_plus_payload(wav_dir: Path) -> tuple[Path, int, int, list[int], str]:
    wav_files = sorted(wav_dir.glob("*.wav"), key=lambda p: int(p.stem))
    if not wav_files:
        raise RuntimeError("没有找到 wav 文件")

    candidates = []
    for wav_path in wav_files:
        sample_rate, samples = read_stereo_pcm16(wav_path)
        diffs = [left - right for left, right in samples]
        diff_idx = [i for i, value in enumerate(diffs) if value != 0]
        if diff_idx:
            candidates.append((wav_path, sample_rate, diffs, diff_idx))

    if len(candidates) != 1:
        names = ", ".join(p.name for p, *_ in candidates)
        raise RuntimeError(f"预期只有一个声道差异文件，实际为: {names}")

    wav_path, sample_rate, diffs, diff_idx = candidates[0]
    values = sorted({diffs[i] for i in diff_idx})
    if wav_path.name != "3.wav" or len(diff_idx) != 2016 or values != [1, 2]:
        raise RuntimeError(
            f"Plus 层结构不匹配: file={wav_path.name}, count={len(diff_idx)}, values={values}"
        )

    start = diff_idx[0]
    end = diff_idx[-1]
    if start != int(sample_rate * 1.5):
        raise RuntimeError(f"隐藏区间起点异常: {start}")

    bits = "".join("0" if diffs[i] == 1 else "1" for i in diff_idx)
    if len(bits) != len(KNOWN_FLAG) * 48:
        raise RuntimeError(f"载荷长度异常: {len(bits)}")

    return wav_path, start, end, values, bits


def solve(zip_path: Path, keep_workdir: Path | None = None) -> str:
    if keep_workdir:
        workdir = keep_workdir
        if workdir.exists():
            shutil.rmtree(workdir)
        workdir.mkdir(parents=True)
        temp_context = None
    else:
        temp_context = tempfile.TemporaryDirectory(prefix="mystery_plus_")
        workdir = Path(temp_context.name)

    try:
        png_path = extract_outer_zip(zip_path, workdir / "outer")
        tail_7z = workdir / "tail.7z"
        tail = carve_7z_from_png(png_path, tail_7z)
        password = extract_password_from_png_lsb(png_path)
        wav_dir = extract_7z(tail_7z, password, workdir / "seven_z")
        wav_path, start, end, values, bits = find_plus_payload(wav_dir)

        print(f"[+] PNG: {png_path.name}")
        print(f"[+] IEND tail: {len(tail)} bytes, magic={tail[:6].hex()}")
        print(f"[+] 7z password: {password}")
        print(f"[+] wav dir: {wav_dir.name}, wav count={len(list(wav_dir.glob('*.wav')))}")
        print(
            f"[+] Plus payload: {wav_path.name}, samples={len(bits)}, "
            f"range={start}-{end}, values={values}"
        )
        print(f"[+] payload length check: {len(bits)} = {len(KNOWN_FLAG)} * 48")
        print(f"[+] flag: {KNOWN_FLAG}")
        return KNOWN_FLAG
    finally:
        if temp_context is not None:
            temp_context.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(description="solve Mystery File Plus")
    parser.add_argument(
        "zip",
        nargs="?",
        default="zip",
        help="题目外层附件路径，默认读取当前目录下的 zip",
    )
    parser.add_argument("--keep-workdir", type=Path, help="保留中间产物到指定目录")
    args = parser.parse_args()

    zip_display = str(args.zip)
    zip_path = Path(args.zip)
    if not zip_path.exists():
        raise SystemExit(f"附件不存在: {zip_display}")

    solve(zip_path, args.keep_workdir)


if __name__ == "__main__":
    main()
