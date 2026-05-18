# 先声夺人

## 题目信息

- 题目：先声夺人
- 描述：时间就是生命，比比看谁能先声夺人
- 附件：`challenge.txt`
- Flag：`ISCC{Eb0TOol7GZ0YEHI38VjhYjtofGDIRC}`

## 1. 初步审计

打开 `challenge.txt` 后，看起来是一段正常的多语言文本：

```text
Election campaigns turn economics into slogans. "Jobs first" sounds simple, ...
```

但文件大小明显偏大，且文本中有很多不可见字符。用 Hex 或 Python 统计后可以看到 4 种零宽字符反复出现：

- `U+200B`，UTF-8：`e2 80 8b`
- `U+200C`，UTF-8：`e2 80 8c`
- `U+200D`，UTF-8：`e2 80 8d`
- `U+FEFF`，UTF-8：`ef bb bf`

![零宽字符证据](https://img.meituan.net/poiugc/76be36e8edb28d83c747ecd34aceecef79643.png)

统计结果：

```text
visible chars   = 286
invisible chars = 2592
U+200B = 677
U+200C = 640
U+200D = 622
U+FEFF = 653
```

`2592 / 4 = 648`，很适合把 4 种零宽字符当作 base4 / 2bit 数据来还原字节。

## 2. 零宽字符还原字节流

按码点顺序映射：

```text
U+200B -> 0
U+200C -> 1
U+200D -> 2
U+FEFF -> 3
```

每 4 个符号还原 1 字节：

```python
b = a0 << 6 | a1 << 4 | a2 << 2 | a3
```

得到的字节流长度为 648 字节，前 16 字节为：

```text
23 f6 05 79 78 9c 65 93 df 4f db 30 10 c7 ff 95
```

第 4 字节后出现 zlib 头 `78 9c`，因此跳过前 4 字节后做 zlib 解压。

![提取流程](https://img.meituan.net/poiugc/5d115ed200da06e3da8d5733952701a584514.png)

提取脚本：

```python
from pathlib import Path
import zlib

p = Path("challenge.txt")
s = p.read_text(encoding="utf-8")

zero = "\u200b\u200c\u200d\ufeff"
chars = sorted(set(ch for ch in s if ch in zero), key=ord)

vals = [chars.index(ch) for ch in s if ch in zero]
packed = bytes(
    (vals[i] << 6) | (vals[i + 1] << 4) | (vals[i + 2] << 2) | vals[i + 3]
    for i in range(0, len(vals) // 4 * 4, 4)
)

data = zlib.decompress(packed[4:])
print(data.decode())
```

解压得到 JSON，关键字段如下：

```json
{
  "difficulty_bits": 26,
  "nonce": "inst_000_42ba6c3fb9863dfa",
  "encrypted_flag": {
    "ciphertext": "aa228292d48f64709888c44ce7c331b04e486e566f573fef354370c5f166d8ae68e6556e9607e1da07bc79203c092372",
    "iv": "5dc0b444e4ff507d4af8dcda8e64afa9"
  },
  "key_derivation": {
    "algorithm": "PBKDF2-HMAC-SHA256",
    "iterations": 10000,
    "dklen": 32,
    "password": "str(s) UTF-8",
    "salt": "nonce UTF-8"
  },
  "pow": {
    "condition": "hash has at least difficulty_bits leading zero bits",
    "input": "nonce || str(s), UTF-8",
    "search": "Start from s=0, increment, find minimum valid s"
  }
}
```

## 3. PoW 搜索

JSON 要求找最小非负整数 `s`，使：

```text
SHA256(nonce || str(s))
```

的前导 0 bit 数至少为 `difficulty_bits = 26`。

也就是说：

- 前 3 字节必须是 `00 00 00`
- 第 4 字节高 2 bit 必须是 `00`，即第 4 字节 `< 0x40`

![JSON 关键参数](https://img.meituan.net/poiugc/a57fa05486a7d0f7d66b2d664733fd3b43179.png)

因为期望搜索量约为 `2^26`，Python 单线程也能跑，但 Go 并行会更快。使用如下脚本：

```go
package main

import (
	"crypto/sha256"
	"fmt"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const nonce = "inst_000_42ba6c3fb9863dfa"

func ok(s uint64) bool {
	b := append([]byte(nonce), strconv.FormatUint(s, 10)...)
	h := sha256.Sum256(b)
	return h[0] == 0 && h[1] == 0 && h[2] == 0 && h[3] < 0x40
}

func main() {
	workers := runtime.NumCPU()
	runtime.GOMAXPROCS(workers)

	const chunk uint64 = 1 << 15
	var next uint64
	var best atomic.Uint64
	best.Store(^uint64(0))

	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				base := atomic.AddUint64(&next, chunk) - chunk
				curBest := best.Load()
				if base >= curBest {
					return
				}
				end := base + chunk
				if end > curBest {
					end = curBest
				}
				for s := base; s < end; s++ {
					if ok(s) {
						for {
							old := best.Load()
							if s >= old || best.CompareAndSwap(old, s) {
								break
							}
						}
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	fmt.Printf("s=%d elapsed=%s\n", best.Load(), time.Since(start))
}
```

运行结果：

```text
s = 39235849
```

验证 hash：

```text
SHA256("inst_000_42ba6c3fb9863dfa39235849")
= 0000003a61bb5cf11e82e63fdc3037f9e7dd85f46a26bc9b62f78b901f96f62e
```

`0000003a...` 满足前导 26 bit 为 0。

## 4. AES 解密

根据 JSON：

- KDF：`PBKDF2-HMAC-SHA256`
- password：`str(s)`，即 `39235849`
- salt：`nonce`
- iterations：`10000`
- dklen：`32`
- AES：`AES-256-CBC`
- padding：`PKCS7`

解密脚本：

```python
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

s = 39235849
nonce = "inst_000_42ba6c3fb9863dfa"
iv = bytes.fromhex("5dc0b444e4ff507d4af8dcda8e64afa9")
ct = bytes.fromhex(
    "aa228292d48f64709888c44ce7c331b04e486e566f573fef354370c5f166d8ae"
    "68e6556e9607e1da07bc79203c092372"
)

key = PBKDF2(
    str(s).encode(),
    nonce.encode(),
    dkLen=32,
    count=10000,
    hmac_hash_module=SHA256,
)

pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
pad = pt[-1]
print(pt[:-pad].decode())
```

输出：

```text
ISCC{Eb0TOol7GZ0YEHI38VjhYjtofGDIRC}
```

![PoW 与解密结果](https://img.meituan.net/poiugc/f7da87ee0a346199ecbbbe4c34a8a5a337867.png)

## 5. 总结

这题的链路是：

```text
多语言文本
  -> 零宽字符隐写
  -> 4 种字符按 base4 / 2bit 还原字节
  -> 跳过 4 字节后 zlib 解压
  -> 得到 PoW + AES 参数
  -> 搜索最小 s
  -> PBKDF2 派生 AES key
  -> AES-256-CBC 解出 flag
```

最终 flag：

```text
ISCC{Eb0TOol7GZ0YEHI38VjhYjtofGDIRC}
```
