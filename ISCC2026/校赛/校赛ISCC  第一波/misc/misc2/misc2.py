#!/usr/bin/env python3
from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import numpy as np
import scipy.io.wavfile as wav

MORSE = {
    '.-':'A','-...':'B','-.-.':'C','-..':'D','.':'E','..-.':'F','--.':'G',
    '....':'H','..':'I','.---':'J','-.-':'K','.-..':'L','--':'M','-.':'N',
    '---':'O','.--.':'P','--.-':'Q','.-.':'R','...':'S','-':'T','..-':'U',
    '...-':'V','.--':'W','-..-':'X','-.--':'Y','--..':'Z',
    '-----':'0','.----':'1','..---':'2','...--':'3','....-':'4','.....':'5',
    '-....':'6','--...':'7','---..':'8','----.':'9',
    '.-.-.-':'.','--..--':',','..--..':'?','-.-.--':'!',
    '-....-':'-','-..-.':'/','-.--.':'(','-.--.-':')',
    '.-...':'&',
    '.----.':"'",'---...':':','-.-.-.':';','.-.-.':'+','-...-':'=',
    '..--.-':'_','.-..-.':'"','...-..-':'$','.--.-.':'@',
}


def clear_zip_fake_encrypt(src: Path, dst: Path) -> None:
    data = bytearray(src.read_bytes())
    i = 0
    while True:
        j = data.find(b'PK\x03\x04', i)
        if j < 0:
            break
        data[j + 6] &= 0xFE
        i = j + 4
    i = 0
    while True:
        j = data.find(b'PK\x01\x02', i)
        if j < 0:
            break
        data[j + 8] &= 0xFE
        i = j + 4
    dst.write_bytes(data)


def extract_audio(zip_path: Path, outdir: Path) -> Path:
    outdir.mkdir(parents=True, exist_ok=True)
    fixed_zip = outdir / 'fixed.zip'
    mp4 = outdir / 'task.mp4'
    audio = outdir / 'audio.wav'

    clear_zip_fake_encrypt(zip_path, fixed_zip)
    with zipfile.ZipFile(fixed_zip) as zf:
        zf.extract('task.mp4', outdir)

    if shutil.which('ffmpeg'):
        subprocess.run(
            ['ffmpeg', '-y', '-v', 'error', '-i', str(mp4), '-vn', '-acodec', 'pcm_s16le', str(audio)],
            check=True,
        )
    else:
        raise RuntimeError('ffmpeg not found')
    return audio


def echo_decode(audio: Path, ws: int = 2205, d0: int = 100, d1: int = 130):
    sr, x = wav.read(audio)
    sig = (x[:, 0].astype(np.float64) + x[:, 1].astype(np.float64)) / 2.0
    bits = []
    for off in range(0, len(sig) - ws + 1, ws):
        seg = sig[off:off + ws]
        seg = seg - seg.mean()
        cep = np.fft.irfft(np.log(np.abs(np.fft.rfft(seg)) ** 2 + 1e-10))
        p0 = float(np.max(cep[max(1, d0 - 2):d0 + 3]))
        p1 = float(np.max(cep[max(1, d1 - 2):d1 + 3]))
        bits.append(0 if p0 > p1 else 1)

    raw = bytes(int(''.join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits) - 7, 8))
    end = 0
    while end < len(raw) and raw[end] in b'.- /':
        end += 1
    morse = raw[:end].decode('ascii')
    decoded = ''.join(MORSE[tok] for tok in morse.split())
    return morse, decoded


def atbash_letters_only(s: str) -> str:
    out = []
    for c in s:
        if 'A' <= c <= 'Z':
            out.append(chr(ord('Z') - (ord(c) - ord('A'))))
        elif 'a' <= c <= 'z':
            out.append(chr(ord('z') - (ord(c) - ord('a'))))
        else:
            out.append(c)
    return ''.join(out)


def main() -> None:
    zip_path = Path(sys.argv[1])
    audio = extract_audio(zip_path, Path('solve_from_attachment4'))
    morse, decoded = echo_decode(audio)
    body = atbash_letters_only(decoded)
    print('morse:', morse)
    print('morse decoded:', decoded)
    print(f'Flag: ISCC{{{body}}}')


if __name__ == '__main__':
    main()