#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path


DEFAULT_PASSWORD = "hdbxqsdx"
DEFAULT_ORDER = ["hou", "de", "bo", "xue", "qiu", "shi", "du", "xing"]
RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"


def log(msg: str) -> None:
    print(msg, flush=True)


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    log("[+] " + " ".join(map(str, cmd)))
    return subprocess.run(
        cmd,
        check=check,
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


def find_file(root: Path, *names: str, suffixes: tuple[str, ...] = ()) -> Path:
    lower_names = {name.lower() for name in names}
    lower_suffixes = tuple(s.lower() for s in suffixes)
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        name = path.name.lower()
        if name in lower_names:
            return path
        if lower_suffixes and name.endswith(lower_suffixes):
            return path
    wanted = ", ".join(names or suffixes)
    raise FileNotFoundError(f"未找到目标文件: {wanted}")


def ensure_clean_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def extract_zip(zip_path: Path, out_dir: Path) -> None:
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(out_dir)


def carve_rar_from_jpg(jpg_path: Path, out_path: Path) -> int:
    data = jpg_path.read_bytes()
    off = data.find(RAR5_MAGIC)
    if off < 0:
        raise RuntimeError("没有在 JPG 中找到 RAR5 文件头")
    out_path.write_bytes(data[off:])
    return off


def generate_spectrogram_python(wav_path: Path, out_path: Path) -> bool:
    try:
        import wave

        import matplotlib
        import numpy as np
    except Exception:
        return False

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    with wave.open(str(wav_path), "rb") as wf:
        frames = wf.readframes(wf.getnframes())
        channels = wf.getnchannels()
        sample_width = wf.getsampwidth()
        framerate = wf.getframerate()

    dtype_map = {1: "uint8", 2: "int16", 4: "int32"}
    if sample_width not in dtype_map:
        raise RuntimeError(f"暂不支持的采样宽度: {sample_width}")

    np_dtype = getattr(__import__("numpy"), dtype_map[sample_width])
    audio = __import__("numpy").frombuffer(frames, dtype=np_dtype)
    if channels > 1:
        audio = audio.reshape(-1, channels)[:, 0]
    if sample_width == 1:
        audio = audio.astype("float32") - 128

    plt.figure(figsize=(18, 9))
    plt.specgram(audio, Fs=framerate, NFFT=2048, noverlap=1536, cmap="magma")
    plt.ylim(0, 10000)
    plt.xlabel("Time")
    plt.ylabel("Frequency")
    plt.tight_layout()
    plt.savefig(out_path, dpi=150)
    plt.close()
    return True


def generate_spectrogram_sox(wav_path: Path, out_path: Path) -> bool:
    sox = shutil.which("sox")
    if not sox:
        return False
    run(
        [
            sox,
            str(wav_path),
            "-n",
            "spectrogram",
            "-x",
            "1800",
            "-y",
            "900",
            "-z",
            "80",
            "-w",
            "Kaiser",
            "-o",
            str(out_path),
        ]
    )
    return True


def generate_spectrogram(wav_path: Path, out_path: Path) -> None:
    if generate_spectrogram_python(wav_path, out_path):
        log(f"[+] spectrogram saved: {out_path} (python)")
        return
    if generate_spectrogram_sox(wav_path, out_path):
        log(f"[+] spectrogram saved: {out_path} (sox)")
        return
    log("[!] 未生成频谱图：缺少 numpy+matplotlib，也没有 sox。")
    log("[!] 可选安装：pip install numpy matplotlib")


def extractor_candidates() -> list[tuple[str, list[str]]]:
    candidates: list[tuple[str, list[str]]] = []

    def add(name: str, argv0: str | Path | None) -> None:
        if not argv0:
            return
        cmd = [str(argv0)]
        if (name, cmd) not in candidates:
            candidates.append((name, cmd))

    add("unar", shutil.which("unar"))
    add("unrar", shutil.which("unrar"))
    add("7z", shutil.which("7z"))
    add("7zz", shutil.which("7zz"))

    if os.name == "nt":
        env_paths = [
            Path(os.environ.get("ProgramFiles", "")) / "WinRAR" / "UnRAR.exe",
            Path(os.environ.get("ProgramFiles", "")) / "WinRAR" / "WinRAR.exe",
            Path(os.environ.get("ProgramFiles(x86)", "")) / "WinRAR" / "UnRAR.exe",
            Path(os.environ.get("ProgramFiles(x86)", "")) / "WinRAR" / "WinRAR.exe",
        ]
        for path in env_paths:
            if path.exists():
                add(path.stem.lower(), path)

    return candidates


def try_extract_with(name: str, base_cmd: list[str], rar_path: Path, password: str, out_dir: Path) -> bool:
    if name == "unar":
        cmd = base_cmd + ["-p", password, "-o", str(out_dir), str(rar_path)]
    elif name in {"unrar", "unrar64", "unrar32"}:
        cmd = base_cmd + ["x", f"-p{password}", "-idq", str(rar_path), str(out_dir) + os.sep]
    elif name in {"winrar", "unrar"} or name.endswith("winrar") or name.endswith("unrar"):
        cmd = base_cmd + ["x", f"-p{password}", "-ibck", "-inul", str(rar_path), str(out_dir) + os.sep]
    elif name in {"7z", "7zz"}:
        cmd = base_cmd + [f"x", f"-p{password}", f"-o{out_dir}", "-y", str(rar_path)]
    else:
        return False

    proc = run(cmd, check=False)
    if proc.returncode == 0:
        return True

    lower = (proc.stdout + "\n" + proc.stderr).lower()
    if "unsupported method" in lower:
        log(f"[!] {name} 无法解这个 RAR5（Unsupported Method），尝试下一个解压器。")
    else:
        log(f"[!] {name} 解压失败，返回码 {proc.returncode}")
        if proc.stderr.strip():
            log(proc.stderr.strip())
    return False


def extract_rar(rar_path: Path, password: str, out_dir: Path) -> str:
    candidates = extractor_candidates()
    if not candidates:
        raise RuntimeError(
            "未找到可用的 RAR 解压器。请安装 unar / unrar / WinRAR。"
        )

    for name, base_cmd in candidates:
        ensure_clean_dir(out_dir)
        if try_extract_with(name, base_cmd, rar_path, password, out_dir):
            log(f"[+] extracted with: {name}")
            return name

    raise RuntimeError(
        "所有已发现的解压器都失败了。优先安装 unar 或 unrar，再重试。"
    )


def find_fragment_dir(root: Path) -> Path:
    for path in root.rglob("campus_fragments"):
        if path.is_dir():
            return path
    raise RuntimeError("没有找到 campus_fragments 目录")


def build_flag(fragment_dir: Path, order: list[str], flag_prefix: str) -> str:
    body = "".join((fragment_dir / name).read_text(encoding="utf-8").strip() for name in order)
    return f"{flag_prefix}{{{body}}}"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Solve attachment-51.zip cross-platform.")
    parser.add_argument("zip_path", nargs="?", default="attachment-51.zip")
    parser.add_argument("--work", default="exp_work", help="工作目录")
    parser.add_argument("--password", default=DEFAULT_PASSWORD, help="RAR 密码")
    parser.add_argument("--flag-prefix", default="ISCC", help="flag 前缀")
    parser.add_argument(
        "--order",
        default=",".join(DEFAULT_ORDER),
        help="分片顺序，逗号分隔",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    zip_path = Path(args.zip_path).resolve()
    work = Path(args.work).resolve()
    order = [item.strip() for item in args.order.split(",") if item.strip()]

    if not zip_path.exists():
        raise SystemExit(f"[-] zip not found: {zip_path}")

    orig_dir = work / "orig"
    out_dir = work / "out"
    audio_dir = work / "audio"
    rar_out_dir = out_dir / "rar_out"

    ensure_clean_dir(work)
    orig_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    audio_dir.mkdir(parents=True, exist_ok=True)

    extract_zip(zip_path, orig_dir)

    jpg = find_file(orig_dir, "shnu.jpg", suffixes=(".jpg", ".jpeg"))
    wav = find_file(orig_dir, "campus_broadcast.wav", suffixes=(".wav",))
    log(f"[+] jpg: {jpg}")
    log(f"[+] wav: {wav}")

    hidden_rar = out_dir / "hidden.rar"
    off = carve_rar_from_jpg(jpg, hidden_rar)
    log(f"[+] hidden RAR offset: {off}")
    log(f"[+] hidden RAR saved: {hidden_rar}")

    spectrogram = audio_dir / "broadcast_spectrogram.png"
    generate_spectrogram(wav, spectrogram)
    log(f"[+] password in use: {args.password}")

    extract_rar(hidden_rar, args.password, rar_out_dir)

    fragment_dir = find_fragment_dir(rar_out_dir)
    for frag in sorted(fragment_dir.iterdir()):
        if frag.is_file():
            log(f"[+] {frag.name}: {frag.read_text(encoding='utf-8').strip()}")

    flag = build_flag(fragment_dir, order, args.flag_prefix)
    log(f"[+] flag: {flag}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit("\n[-] 用户中断")
    except Exception as exc:
        raise SystemExit(f"[-] {exc}")
