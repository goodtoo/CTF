---
title: "双校区来信"
ctf: "ISCC"
date: 2026-05-01
category: misc
flag_format: "ISCC{...}"
author: 
---

# 双校区来信

## 题目描述

上海赛区筹备组收到一份校园宣传资料，志愿者却说真正的报名口令并不在海报正面。

附件只有两份文件，但有人留下了一句话：

> 别只看图，广播更重要；找到顺序，口令自然会出现。

要求恢复最终 flag，默认格式为 `ISCC{XXXX}`。

## 解题核心思路

附件中只有一张海报图片和一段广播音频。图片正面没有 flag，但 JPG 文件尾部追加了一个 RAR5 加密包；音频的频谱图中藏有字母 `hdbxqsdx`，对应上海师范大学校训“厚德博学，求是笃行”的拼音首字母。用 `hdbxqsdx` 作为 RAR 密码解包后，再按校训顺序拼接分片，得到最终 flag。

## 环境与工具

本题在 Kali Linux 环境下完成，核心工具如下：

- `file`：识别文件类型
- `strings` / `xxd`：查看可见字符串和文件尾部结构
- `exiftool`：查看图片和音频元数据
- `sox`：生成音频频谱图
- `rar2john` / `john`：验证 RAR5 密码
- `unrar`：解压 RAR5 加密包

如果缺少工具，可以在 Kali 中安装：

```bash
sudo apt update
sudo apt install -y exiftool sox john unrar p7zip-full
```

## Step 1：解压附件并做基础识别

附件是 `attachment-51.zip`，先查看内部文件。

```bash
# 查看 zip 内文件，不直接假设文件类型
unzip -l attachment-51.zip

# 解压到 work/orig，避免污染原目录
rm -rf work
mkdir -p work/orig work/out work/audio
unzip -o attachment-51.zip -d work/orig

# 识别真实文件类型
find work/orig -type f -exec file {} +
```

输出显示附件中有两份文件：

```text
campus_broadcast.wav: RIFF WAVE audio, Microsoft PCM, 16 bit, mono 44100 Hz
shnu.jpg: JPEG image data, 4800x2600
```

这与题目提示“附件只有两份文件”一致。

## Step 2：排查海报图片隐藏内容

题目说“真正的报名口令并不在海报正面”，所以不能只看图片显示内容，需要检查图片文件尾部和可见字符串。

```bash
# 复制出方便操作的固定文件名，避免 zip 内乱码路径影响命令
img=$(find work/orig -type f -name 'shnu.jpg' -print -quit)
cp "$img" work/out/shnu.jpg

# 查看图片元数据
exiftool work/out/shnu.jpg

# 搜索 RAR 文件头位置
grep -aob 'Rar!' work/out/shnu.jpg

# 查看 RAR 文件头前后的十六进制数据
xxd -s 8276800 -l 256 work/out/shnu.jpg
```

关键输出如下：

```text
8276878:Rar!
007e4b70: ... 5468 6546 6f6c 6c6f 7769 6e67 4973 4152 6172 4669 6c65 0a52 6172 ...
                       TheFollowingIsARarFile.Rar!
```

可以看到图片尾部有提示字符串 `TheFollowingIsARarFile`，后面紧跟 RAR5 文件头 `Rar!`。

提取隐藏 RAR：

```bash
# 从 RAR 文件头偏移 8276878 开始切出隐藏压缩包
dd if=work/out/shnu.jpg of=work/out/hidden.rar bs=1 skip=8276878 status=none

# 确认文件类型
file work/out/hidden.rar
```

结果：

```text
work/out/hidden.rar: RAR archive data, v5
```

直接列目录会提示需要密码：

```bash
unrar l work/out/hidden.rar
```

说明下一步要根据广播音频找 RAR 密码。

## Step 3：分析广播音频频谱

题目提示“广播更重要”，所以对 `campus_broadcast.wav` 做频谱图分析。

```bash
aud=$(find work/orig -type f -name 'campus_broadcast.wav' -print -quit)
cp "$aud" work/out/campus_broadcast.wav

# 查看音频基础信息
soxi work/out/campus_broadcast.wav

# 生成频谱图，-x/-y 放大画布，便于看隐藏字母
sox work/out/campus_broadcast.wav -n spectrogram \
  -x 1800 -y 900 -z 80 -w Kaiser \
  -o work/audio/broadcast_spectrogram.png
```

打开 `work/audio/broadcast_spectrogram.png` 后，能明显看到 8 个字母：

```text
h d b x q s d x
```

结合海报是上海师范大学，`hdbxqsdx` 对应校训：

```text
厚德 博学 求是 笃行
hou de bo xue qiu shi du xing
 h   d  b   x   q   s   d   x
```

因此 RAR 密码为：

```text
hdbxqsdx
```

## Step 4：验证并解压 RAR

可以用 `john` 验证密码。

```bash
# 提取 RAR5 哈希
rar2john work/out/hidden.rar > work/out/hidden.hash

# 用频谱读出的密码验证
printf 'hdbxqsdx\n' > work/out/pass.txt
john --wordlist=work/out/pass.txt --format=RAR5 work/out/hidden.hash
john --show --format=RAR5 work/out/hidden.hash
```

关键输出：

```text
hidden.rar:hdbxqsdx
1 password hash cracked, 0 left
```

注意：本题 RAR 是 RAR5，加密方法较新，旧版 `7z` 可能能识别密码但无法正确解压，出现 `Unsupported Method`。这里使用 `unrar` 解压。

```bash
rm -rf work/out/rar_out
mkdir -p work/out/rar_out

# 用密码 hdbxqsdx 解压
unrar x -p'hdbxqsdx' -idq work/out/hidden.rar work/out/rar_out/

# 查看解出的文件
find work/out/rar_out -type f -printf '%p\t%s bytes\n' -exec file {} +
```

解出的文件是 8 个分片：

```text
campus_fragments/hou
campus_fragments/de
campus_fragments/bo
campus_fragments/xue
campus_fragments/qiu
campus_fragments/shi
campus_fragments/du
campus_fragments/xing
```

查看每个分片内容：

```bash
for f in work/out/rar_out/campus_fragments/*; do
  printf '%s: ' "$(basename "$f")"
  cat "$f"
  printf '\n'
done
```

得到：

```text
hou:  wE3r
de:   T5yU
bo:   7iO9
xue:  pL0k
qiu:  J2hG
shi:  4fD
du:   6sA
xing: 8qQ
```

## Step 5：按校训顺序拼接 flag

题目提示“找到顺序，口令自然会出现”。这里的顺序就是上海师范大学校训：

```text
厚德 博学 求是 笃行
hou de bo xue qiu shi du xing
```

按该顺序拼接分片：

```bash
python3 - <<'PY'
from pathlib import Path

base = Path('work/out/rar_out/campus_fragments')
order = ['hou', 'de', 'bo', 'xue', 'qiu', 'shi', 'du', 'xing']

body = ''.join((base / name).read_text().strip() for name in order)
print(body)
print(f'ISCC{{{body}}}')
PY
```

输出：

```text
wE3rT5yU7iO9pL0kJ2hG4fD6sA8qQ
ISCC{wE3rT5yU7iO9pL0kJ2hG4fD6sA8qQ}
```

该拼接串不符合 Base64/Base32/Hex 等常见二次编码特征，且题目默认 flag 格式为 `ISCC{XXXX}`，因此最终 flag 为：

```text
ISCC{wE3rT5yU7iO9pL0kJ2hG4fD6sA8qQ}
```

## 完整 EXP

下面脚本从原始附件 `attachment-51.zip` 开始，自动完成解压、切出 RAR、生成频谱图、用频谱读出的密码解压 RAR，并按校训顺序拼接输出 flag。

需要注意：频谱字母 `hdbxqsdx` 是人眼从 `broadcast_spectrogram.png` 读出的关键线索，脚本中将其作为已恢复的密码使用。

```python
#!/usr/bin/env python3
from pathlib import Path
import shutil
import subprocess
import zipfile


ZIP_PATH = Path("attachment-51.zip")
WORK = Path("exp_work")
PASSWORD = "hdbxqsdx"
MOTTO_ORDER = ["hou", "de", "bo", "xue", "qiu", "shi", "du", "xing"]


def run(cmd, check=True):
    print("[+] " + " ".join(map(str, cmd)))
    return subprocess.run(cmd, check=check, text=True, capture_output=True)


def find_by_suffix(root, suffix):
    for path in root.rglob("*"):
        if path.is_file() and str(path).endswith(suffix):
            return path
    raise FileNotFoundError(suffix)


def main():
    if not ZIP_PATH.exists():
        raise SystemExit("[-] attachment-51.zip not found")

    if WORK.exists():
        shutil.rmtree(WORK)
    (WORK / "orig").mkdir(parents=True)
    (WORK / "out").mkdir()
    (WORK / "audio").mkdir()

    # 1. 解压原始附件。zip 内目录名可能乱码或包含反斜杠，所以后续按后缀搜索。
    with zipfile.ZipFile(ZIP_PATH) as zf:
        zf.extractall(WORK / "orig")

    jpg = find_by_suffix(WORK / "orig", "shnu.jpg")
    wav = find_by_suffix(WORK / "orig", "campus_broadcast.wav")
    print(f"[+] jpg: {jpg}")
    print(f"[+] wav: {wav}")

    # 2. 从 JPG 尾部寻找 RAR5 文件头并切出隐藏压缩包。
    data = jpg.read_bytes()
    rar_magic = b"Rar!\x1a\x07\x01\x00"
    off = data.find(rar_magic)
    if off < 0:
        raise SystemExit("[-] RAR5 header not found in jpg")
    hidden_rar = WORK / "out" / "hidden.rar"
    hidden_rar.write_bytes(data[off:])
    print(f"[+] hidden RAR offset: {off}")
    print(f"[+] hidden RAR saved: {hidden_rar}")

    # 3. 生成频谱图。打开后可读出 hdbxqsdx。
    spectrogram = WORK / "audio" / "broadcast_spectrogram.png"
    run([
        "sox", str(wav), "-n", "spectrogram",
        "-x", "1800", "-y", "900", "-z", "80", "-w", "Kaiser",
        "-o", str(spectrogram),
    ])
    print(f"[+] spectrogram saved: {spectrogram}")
    print(f"[+] password from spectrogram: {PASSWORD}")

    # 4. 使用 unrar 解压。旧版 7z 对 RAR5 方法可能提示 Unsupported Method。
    rar_out = WORK / "out" / "rar_out"
    rar_out.mkdir()
    run(["unrar", "x", f"-p{PASSWORD}", "-idq", str(hidden_rar), str(rar_out) + "/"])

    # 5. 按“厚德博学求是笃行”的拼音顺序拼接分片。
    frag_dir = rar_out / "campus_fragments"
    body = "".join((frag_dir / name).read_text().strip() for name in MOTTO_ORDER)
    flag = f"ISCC{{{body}}}"
    print("[+] flag:", flag)


if __name__ == "__main__":
    main()
```

运行方式：

```bash
python3 exp.py
```

预期输出：

```text
[+] password from spectrogram: hdbxqsdx
[+] flag: ISCC{xxxx}
```

## 避坑点

1. 不要只看海报正面。图片尾部追加了 RAR5 文件，`strings` 能看到 `TheFollowingIsARarFile`。
2. `binwalk` 有时会受本地环境影响不可用，直接用 `grep -aob 'Rar!'` 定位文件头更稳定。
3. 频谱图必须放大生成，否则字母不够清楚。推荐 `sox -x 1800 -y 900`。
4. `7z` 对该 RAR5 包可能显示 `Unsupported Method`，解压应使用 `unrar`。
5. RAR 解出的是乱序分片，不能按文件名排序，必须按校训“厚德博学求是笃行”的顺序拼接。
