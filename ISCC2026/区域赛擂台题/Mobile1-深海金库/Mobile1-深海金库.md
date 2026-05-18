# 深海金库

## 初步审计

题目给的是一个 Android APK：`app-release-01.apk`。先看压缩包结构，可以看到除了常规的 `classes.dex`、资源文件以外，还带了一个 native 库：

```text
lib/arm64-v8a/libsecure_verify.so
lib/armeabi-v7a/libsecure_verify.so
lib/x86/libsecure_verify.so
lib/x86_64/libsecure_verify.so
```

这说明 flag 校验大概率不是纯 Java 层完成，而是 Java 先做一部分处理，再把结果交给 native 层。

题目描述里提到“秘密深藏于耐心之中，而开启的旋律会随深度起伏”，这里的“旋律随深度起伏”一开始看起来像提示某种递推流或周期变换。后面分析 native 时确实能对应到 Fibonacci 流异或。

## 定位 Java 层入口

用 Jadx 打开 APK 后，包名为：

```text
com.example.mobile02
```

![Java 入口与隐藏触发](https://img.meituan.net/poiugc/9dcb6b21240bf23ed9dbe88519c8ceaf94825.png)

上图把入口链路整理出来了：普通点击只更新内部计数，达到 3 次后才会通过反射把长按监听器绑定到按钮上。

入口界面逻辑在 `MainActivity` 中。`onCreate()` 里加载布局、找到按钮和输入框，然后给按钮绑定点击事件：

```java
protected void onCreate(Bundle bundle) {
    final SecurityCoreProcessor securityCoreProcessor = new SecurityCoreProcessor(this);
    super.onCreate(bundle);
    setContentView(R.layout.activity_main);
    final Button button = (Button) findViewById(R.id.btn_verify);
    final EditText editText = (EditText) findViewById(R.id.et_flag);
    button.setOnClickListener(...);
    SystemEnvironmentManager.prepareContext(button, securityCoreProcessor);
}
```

按钮点击后并不直接校验 flag，而是先更新一个计数器：

```java
SystemEnvironmentManager.updateState();
SystemEnvironmentManager.prepareContext(button, securityCoreProcessor);
Toast.makeText(this, "Initializing Secure Handshake...", 0).show();
```

继续看 `SystemEnvironmentManager.prepareContext()`：

```java
public static void prepareContext(View view, View.OnLongClickListener onLongClickListener) {
    if (Debug.isDebuggerConnected() || CLICK_TRIGGER.get() < 3) {
        return;
    }
    CoreProtocolDelegate.dispatchConfiguration(view, onLongClickListener);
}
```

这里需要点击次数达到 3 次后，才会通过反射把按钮的长按监听器设置上：

```java
View.class
    .getMethod("setOnLongClickListener", View.OnLongClickListener.class)
    .invoke(view, obj);
```

所以真实校验入口不是普通点击，而是“三次点击后长按按钮”触发的 `SecurityCoreProcessor.onLongClick()`。

## 追到校验函数

`SecurityCoreProcessor.onLongClick()` 里先检查输入格式：

```java
String string = editText.getText().toString();
if (FlagValidator.isFormatValid(string)) {
    if (FlagValidator.doFinalCheck(this.activity, string)) {
        Toast.makeText(this.activity, "Deep Sea Vault Opened.", 1).show();
    } else {
        Toast.makeText(this.activity, "Security Protocol Active.", 0).show();
    }
} else {
    Toast.makeText(this.activity, "Invalid Format.", 0).show();
}
```

格式检查函数很简单：

```java
public static boolean isFormatValid(String str) {
    return str != null && str.startsWith("ISCC{") && str.endsWith("}");
}
```

真正的校验在 `doFinalCheck()`：

```java
public static boolean doFinalCheck(MainActivity mainActivity, String str) {
    return mainActivity.nativeVerify(
        CryptoEngine.performTransformation(str.substring(5, str.length() - 1))
    );
}
```

也就是说：

1. flag 必须是 `ISCC{...}` 格式；
2. 只取花括号内部内容；
3. 先经过 `CryptoEngine.performTransformation()`；
4. 再传入 native 方法 `nativeVerify(byte[])`。

`MainActivity` 里加载的 native 库是：

```java
static {
    System.loadLibrary("secure_verify");
}
```

因此下一步需要分析 `libsecure_verify.so`。

## Java 层第一段变换

`CryptoEngine.performTransformation()` 的逻辑如下：

![Java 层变换逻辑](https://img.meituan.net/poiugc/0f3307e1c99b9ae5f2bd5ae9a33df5d886303.png)

```java
public static byte[] performTransformation(String str) {
    byte[] bytes = str.getBytes(StandardCharsets.US_ASCII);
    int i = 0;
    for (int i2 = 0; i2 < bytes.length; i2++) {
        int i3 = bytes[i2] & 255;
        if (i3 >= 32 && i3 <= 126) {
            i3 = ((i3 - 25) % 95) + 32;
        }
        i = (i3 + (i2 % 2 == 0 ? 8 : -8) + (i % 4)) & 255;
        bytes[i2] = (byte) i;
    }
    return bytes;
}
```

这里有两个点需要注意：

- Jadx 里反编译出来的 `((i3 - 25) % 95) + 32` 对 Java 来说等价于对可打印字符做循环位移。由于输入是可打印 ASCII，实际效果可以按 `+7 mod 95` 理解。
- 当前字节的输出还依赖前一个输出字节的低 2 bit：`i % 4`。

因此逆向时不能逐字节独立还原，要按顺序用前一个变换结果参与计算。

## 进入 native 校验

在 `libsecure_verify.so` 中可以看到导出符号：

![Native 校验链路](https://img.meituan.net/poiugc/ddab769b465d139eebac8b3de6a707fe81146.png)

```text
_Z13verify_bridgeP7_JNIEnvP8_jobjectP11_jbyteArray
_ZN2SV1vEPKhi
_Z18process_fib_streamPhi
_Z10encode_b64RKNSt6__ndk16vectorIhNS_9allocatorIhEEEE
JNI_OnLoad
```

`JNI_OnLoad` 中把 Java 的 `nativeVerify` 注册到 `verify_bridge`，而 `verify_bridge` 的主要工作是从 Java byte array 取出数据，然后调用 `SV::v()`：

```text
GetByteArrayElements(...)
GetArrayLength(...)
SV::v(input, length)
ReleaseByteArrayElements(...)
```

继续看 `SV::v()`，流程很清楚：

1. 拷贝 Java 层传入的字节；
2. 调用 `process_fib_stream()`；
3. 调用 `encode_b64()`；
4. 和一个固定目标串比较。

固定目标串由两部分拼出来：

```text
cUdltutGeWWI
Um+7OE4ce3wi
```

拼接后得到：

```text
cUdltutGeWWIUm+7OE4ce3wi
```

## Fibonacci 流异或

`process_fib_stream()` 的逻辑是对每个字节异或 Fibonacci 序列：

```text
1, 1, 2, 3, 5, 8, 13, 21, ...
```

也就是：

```python
a, b = 1, 1
for i in range(len(data)):
    data[i] ^= a & 0xff
    a, b = b, (a + b) & 0xff
```

这个函数正好对应题目描述里的“旋律会随深度起伏”。

## 自定义 Base64 表

一开始如果直接用标准 Base64 去解 `cUdltutGeWWIUm+7OE4ce3wi`，逆出来的结果对不上 Java 变换。回头看 `encode_b64()`，发现它没有使用标准 Base64 表，而是从初始化代码里构造了一张 64 字节的表：

```text
zKJUExRaVtM3Ydv5TQIsWD1frnHC78Lckl6euPh9AGoj0SgN4Zp+OwXi2F/ybmBq
```

所以正确方向是先把目标串从自定义表映射回标准 Base64 字符集，再进行 Base64 解码。

标准表为：

```text
ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/
```

映射后：

```text
cUdltutGeWWIUm+7OE4ce3wi
```

会变成：

```text
fDNhJkJpjUUSD9zc0EwfjL13
```

Base64 解码得到 18 字节：

```text
7c33612642698d45120fdcdcd04c1f8cbd77
```

这 18 字节再异或 Fibonacci 流，得到 Java 层变换后的目标字节：

```text
7d326325476180503038854c39357d57806f
```

## 逆回 flag 内部字符串

现在要逆 `CryptoEngine.performTransformation()`。正向公式可以写成：

```text
shifted = printable_shift(input)
out[i] = shifted + alt + (previous_out % 4)
```

其中：

```text
alt = 8   if i 是偶数
alt = -8  if i 是奇数
```

逆向时按顺序处理每个目标字节：

```text
shifted = out[i] - alt - (previous_out % 4)
input = shifted 逆循环位移
```

注意这里的循环位移要按 Java 代码的真实效果反推。对可打印字符而言，正向等价于：

```text
shifted = ((input - 25) mod 95) + 32
```

逆向就是：

```text
input = ((shifted - 32 - 7) mod 95) + 32
```

逐字节逆完后，花括号内部内容为：

```text
n2R#7_pQ!9vL*5mWnp
```

所以完整 flag 是：

```text
ISCC{n2R#7_pQ!9vL*5mWnp}
```

## 脚本整理

```python
#!/usr/bin/env python3
import base64


CUSTOM_B64 = "zKJUExRaVtM3Ydv5TQIsWD1frnHC78Lckl6euPh9AGoj0SgN4Zp+OwXi2F/ybmBq"
STD_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
TARGET = "cUdltutGeWWIUm+7OE4ce3wi"


def decode_custom_b64(s: str) -> bytes:
    mapped = s.translate(str.maketrans(CUSTOM_B64, STD_B64))
    return base64.b64decode(mapped)


def undo_fib_stream(data: bytes) -> bytes:
    out = bytearray()
    a, b = 1, 1
    for x in data:
        out.append(x ^ (a & 0xff))
        a, b = b, (a + b) & 0xff
    return bytes(out)


def undo_java_transform(data: bytes) -> str:
    out = bytearray()
    prev = 0
    for i, y in enumerate(data):
        alt = 8 if i % 2 == 0 else -8
        shifted = (y - alt - (prev % 4)) & 0xff

        # 输入是可打印 ASCII，逆 Java 层的循环位移。
        ch = ((shifted - 32 - 7) % 95) + 32
        out.append(ch)
        prev = y
    return out.decode("ascii")


def main():
    native_decoded = decode_custom_b64(TARGET)
    java_target = undo_fib_stream(native_decoded)
    inner = undo_java_transform(java_target)
    print(f"ISCC{{{inner}}}")


if __name__ == "__main__":
    main()
```

运行后得到：

![脚本运行结果](https://img.meituan.net/poiugc/ce45b9cba52dc62927327846d1570d5243949.png)

```text
ISCC{n2R#7_pQ!9vL*5mWnp}
```

## Flag

```text
ISCC{n2R#7_pQ!9vL*5mWnp}
```

## 小结

这题的入口有一个小隐藏点：普通点击只会更新状态和弹错误提示，真正的校验要三次点击后长按按钮触发。算法上则是 Java 层可打印字符变换、native 层 Fibonacci 流异或、自定义 Base64 三层组合。只要注意 Base64 表不是标准表，剩下的变换都可以直接按顺序逆回去。
