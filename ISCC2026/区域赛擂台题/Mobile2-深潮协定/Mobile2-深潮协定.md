# 深潮协定

## 初步审计

题目给的是一个 Android APK。先看压缩包结构，除了常规的 `classes.dex` 和资源文件外，还有一个 native 库：

```text
assets/telemetry.bin
lib/arm64-v8a/libdeepseal.so
lib/armeabi-v7a/libdeepseal.so
lib/x86/libdeepseal.so
lib/x86_64/libdeepseal.so
```

这基本说明校验链路不会只停留在 Java 层。结合题目描述“海底的协议不会说话，但每一层都在留下签名”，我优先按“Java 层一层变换 + native 层一层变换”的方向去找入口。

整体校验链路如下：

![APK 校验链路](https://img.meituan.net/poiugc/015a4a1a02a5d53a1b51e6d28638b4fa74255.png)

## 定位 Java 层入口

用 Jadx 打开后，主要逻辑集中在 `cn.iscc.deepseal` 包下：

```text
cn.iscc.deepseal.FlagValidator
cn.iscc.deepseal.CryptoEngine
cn.iscc.deepseal.NativeBridge
cn.iscc.deepseal.Telemetry
```

![Jadx 中的关键 Java 类](https://img.meituan.net/poiugc/46bc89d2133c5d6c711666e982400a2d97565.png)

入口是 `FlagValidator.check()`：

```java
public static boolean check(Context context, String str) {
    if (str.startsWith("ISCC{") && str.endsWith("}")) {
        return NativeBridge.verify(
            context,
            CryptoEngine.transform(context, str.substring(5, str.length() - 1))
        );
    }
    return false;
}
```

这里可以确定两点：

- flag 外层格式是 `ISCC{...}`；
- 真正参与算法的是花括号内部字符串。

接着看 `CryptoEngine.transform()`。它先读取 `telemetry.bin`，取出 `shifts` 和 `mask`，然后对输入逐字节处理：

```java
int v = bytes[i] & 0xff;
if (v >= 32 && v <= 126) {
    v = (((v - 32) + (shifts[i % shifts.length] & 0xff)) % 95) + 32;
}
acc = ((v ^ (mask[i % mask.length] & 0xff)) + acc + (i * 3)) & 255;
out[i] = (byte) acc;
```

这个变换看起来复杂，但每一步都是可逆的。因为最终 `acc` 被写入输出，所以反推第 `i` 位时，只要知道上一位输出 `prev`，就能还原当前字符经过位移后的值：

```python
shifted = ((cur - prev - i * 3) & 0xff) ^ mask[i % len(mask)]
original = ((shifted - 32 - shifts[i % len(shifts)]) % 95) + 32
```

## 读取 telemetry.bin

`Telemetry.load()` 会读取 `assets/telemetry.bin`，文件一共四行：

![telemetry.bin 参数](https://img.meituan.net/poiugc/a50c177f41adf9d94ae281ef3aedeb9e56640.png)

内容如下：

```text
0b04110916060d
1337c0de42a5197f
Qh2s7Ca9VxN4fKpB8J1mL+zoF0ewAyOu3DrRYSgPItU6McdkXl/WTnGEZ5ivbHjq
T8GHtJzYDRX7siXzWKLJCGlrpi1sVwnvMhZCPj3jwDWYU4Y=
```

前两行正好对应 Java 层的 `shifts` 和 `mask`：

```text
shifts = 0b04110916060d
mask   = 1337c0de42a5197f
```

后两行暂时还没有被 Java 层使用，所以自然转向 native 层。第三行长度为 64，并且包含 `+`、`/`，非常像自定义 base64 字母表；第四行以 `=` 结尾，则像对应的密文 target。

## 分析 native 层

`NativeBridge` 只声明了一个 native 方法：

```java
public static native boolean verify(Context context, byte[] bArr);
```

在 `libdeepseal.so` 里能看到几个很直接的符号：

```text
Java_cn_iscc_deepseal_NativeBridge_verify
_Z17custom_b64_decode...
_Z21apply_native_lfsr_mixPhi
```

`custom_b64_decode` 的逻辑和名字一致：用 `telemetry.bin` 第三行作为 alphabet，对第四行 target 做 base64 解码。

真正需要反的部分是 `apply_native_lfsr_mix`。关键反汇编如下：

![native LFSR 逻辑](https://img.meituan.net/poiugc/7a22589929243b095af4b5cdcf799a2080917.png)

整理成伪代码是：

```python
state = 0x5d
for i in range(n):
    bit = (state ^ (state >> 2) ^ (state >> 3) ^ (state >> 5)) & 1
    state = ((state >> 1) | (bit << 7)) & 0xff
    buf[i] ^= (state + i * 7) & 0xff
```

这里是 XOR 流，正向和反向是同一个操作。也就是说，native 层比较的实际条件可以写成：

```text
lfsr_mix(CryptoEngine.transform(input)) == custom_b64_decode(target)
```

所以反过来做：

1. 先用自定义 base64 解码 `target`；
2. 对解码结果再做一次同样的 LFSR XOR，得到 Java 层 `transform()` 的输出；
3. 最后反推 `CryptoEngine.transform()`，得到花括号内部内容。

## 构造最终解法

自定义 base64 解码逻辑按 native 里的状态机写即可：

```python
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
            out.append((value >> bits) & 0xff)
            bits -= 8

    return bytes(out)
```

LFSR 流按反汇编还原：

```python
def lfsr_stream(size: int) -> bytes:
    state = 0x5d
    stream = bytearray()

    for i in range(size):
        bit = (state ^ (state >> 2) ^ (state >> 3) ^ (state >> 5)) & 1
        state = ((state >> 1) | (bit << 7)) & 0xff
        stream.append((state + i * 7) & 0xff)

    return bytes(stream)
```

最后反推 Java 层：

```python
def reverse_java_transform(data: bytes, shifts: bytes, mask: bytes) -> bytes:
    prev = 0
    out = bytearray()

    for i, cur in enumerate(data):
        shifted = ((cur - prev - i * 3) & 0xff) ^ mask[i % len(mask)]
        original = ((shifted - 32 - shifts[i % len(shifts)]) % 95) + 32
        out.append(original)
        prev = cur

    return bytes(out)
```

## 脚本整理

最后我把整个过程整理成 `solve.py`：

```python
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
```

运行后得到：

![脚本输出](https://img.meituan.net/poiugc/059881258cab5e00a7ce4d706bd8454234000.png)

```text
decoded target : d10dbda515a4863c040fac16ccd511176c623ba48321bd7bb01e059fe83e6e1ce4a8b9
native reversed: 7fd3c46fe3b42650d10201166152e923b94b6c55c1cf7acc83eaddd164912a8e58fd1c
inner flag     : abyssal_vows_bind_the_last_protocol
flag           : ISCC{abyssal_vows_bind_the_last_protocol}
```

## Flag

```text
ISCC{abyssal_vows_bind_the_last_protocol}
```

## 小结

这题的关键是不要只停在 Java 层。`CryptoEngine.transform()` 虽然已经有一层位移、异或和累加，但 Java 层没有出现 target；真正的 target 藏在 `telemetry.bin` 后两行，并由 native 层读取。native 里的 `custom_b64_decode` 和 `apply_native_lfsr_mix` 都是可逆变换，所以按 `target -> native 反向 -> Java 反向` 的顺序即可还原出 flag。
