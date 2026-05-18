# 像素迷宫

## 题目信息

- 题目名：像素迷宫
- 文件：`PixelMaze.exe`
- 描述：`是像素不是0和1`
- 最终 flag：

```text
ISCC{SSENEEESENNEESWSESSSWNNWWWNWSSSWWSSEENESEENEESWSEEES}
```

## 1. 基础分析

程序是一个 Windows x64 PE，使用 MinGW/GCC 编译，并且保留了不少符号。字符串里能直接看到交互提示：

```text
===PixelMaze===
Enter flag:
Incorrect!
Correct!
ISCC{
```

符号表里与题目强相关的函数如下：

```text
_Z12decryptPixeli
_Z17getDecryptedPixelii
_Z11isValidMoveiic
_Z12validatePathRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE
_Z11extractPathRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE
main
```

函数含义基本可以从符号名直接判断：

- `decryptPixel(int)`：解密像素值。
- `getDecryptedPixel(int y, int x)`：取迷宫中 `(y, x)` 位置的像素并解密。
- `isValidMove(int y, int x, char dir)`：判断当前位置是否允许向某个方向走。
- `extractPath(string const&)`：从 flag 中提取路径。
- `validatePath(string const&)`：验证路径是否能从起点走到终点。

整体逻辑如下：

![逆向逻辑图](https://img.meituan.net/poiugc/20f4e64e2effd5b9fdb5044d71d1c5da83520.png)

## 2. 输入格式分析

`extractPath` 中先判断输入是否以 `ISCC{` 开头，并且最后一个字符是否是 `}`。

之后它截取中间内容作为路径：

```text
ISCC{<path>}
```

路径字符只能是：

```text
N E S W
```

如果出现其他字符，提取出的 path 会变成空串，后续校验必然失败。

## 3. 像素解密逻辑

`decryptPixel` 非常短：

```asm
mov eax, ecx
xor eax, 7Fh
ret
```

所以每个像素值的解密方式就是：

```c
decoded = encrypted ^ 0x7f;
```

`getDecryptedPixel(y, x)` 中存放了一个 10x10 的像素迷宫。题目描述说“是像素不是0和1”，关键就是不要把像素只当成 0/1 障碍图，而是要把解密后的像素低位当作方向 bitmask。

`isValidMove` 对方向的判断如下：

```c
switch (dir) {
case 'E':
    return pixel & 1;
case 'W':
    return (pixel >> 1) & 1;
case 'S':
    return (pixel >> 2) & 1;
case 'N':
    return (pixel >> 3) & 1;
default:
    return false;
}
```

也就是：

| bit | 方向 |
| --- | --- |
| bit0 | E |
| bit1 | W |
| bit2 | S |
| bit3 | N |

解出的 10x10 bitmask 表如下：

![解密后的 bitmask](https://img.meituan.net/poiugc/6f35d7b0567d0c3eb8969ce8a70e739b39653.png)

## 4. 路径校验逻辑

`validatePath` 从坐标 `(0, 0)` 出发，逐字符读取 path：

```c
y = 0;
x = 0;

for each ch in path:
    if (!isValidMove(y, x, ch))
        return false;

    if (ch == 'N') y--;
    if (ch == 'S') y++;
    if (ch == 'E') x++;
    if (ch == 'W') x--;

    if (y > 9 || x > 9)
        return false;

    if (y == 9 && x == 9)
        return current_char_is_last_char;
```

因此要求：

- 起点：`(0, 0)`
- 终点：`(9, 9)`
- 只能按照当前格子的 bitmask 指示移动。
- 到达 `(9,9)` 时必须正好是 path 的最后一步。

## 5. 解迷宫

将 10x10 的加密像素表取出后，全部 `^ 0x7f`，再按 bitmask 做 BFS。

使用的解题脚本如下：

```python
from collections import deque

masks = [
    [0x04,0x01,0xb1,0xc3,0x52,0xd1,0xd1,0xf4,0x21,0xb4],
    [0x64,0x51,0xb1,0x01,0xf4,0xb8,0x24,0x82,0xb4,0xf6],
    [0xa1,0x78,0x84,0xf2,0xf1,0x28,0xe1,0x84,0xdc,0xc9],
    [0xe5,0xf4,0x24,0xc8,0xa2,0x02,0x92,0x14,0xf8,0x68],
    [0xa9,0xfa,0x74,0x35,0xa4,0x86,0xe8,0x84,0x49,0x33],
    [0x84,0xd2,0x62,0xf8,0x9c,0xda,0x98,0xa2,0x71,0xd2],
    [0x74,0x76,0x81,0xe4,0xb8,0xb1,0x01,0x94,0x25,0xc2],
    [0xc1,0xc1,0x48,0x51,0x01,0xc8,0xf4,0x62,0x19,0xe2],
    [0x11,0x35,0x43,0x25,0x02,0xd6,0x41,0x91,0x51,0x94],
    [0x09,0x91,0x32,0x73,0x18,0x36,0xd2,0x03,0x42,0x7f],
]

moves = [
    ("E", 0, 1, 1),
    ("W", 0, -1, 2),
    ("S", 1, 0, 4),
    ("N", -1, 0, 8),
]

q = deque([((0, 0), "")])
seen = {(0, 0)}

while q:
    (y, x), path = q.popleft()
    if (y, x) == (9, 9):
        print("ISCC{" + path + "}")
        break

    mask = masks[y][x]
    for ch, dy, dx, bit in moves:
        ny, nx = y + dy, x + dx
        if 0 <= ny < 10 and 0 <= nx < 10 and (mask & bit):
            if (ny, nx) not in seen:
                seen.add((ny, nx))
                q.append(((ny, nx), path + ch))
```

BFS 得到路径：

```text
SSENEEESENNEESWSESSSWNNWWWNWSSSWWSSEENESEENEESWSEEES
```

路径图如下：

![迷宫路径](https://img.meituan.net/poiugc/5d6c1a02d5f00c33e72765abb8952cc325282.png)

## 6. 验证

将路径套回 flag 格式：

```text
ISCC{SSENEEESENNEESWSESSSWNNWWWNWSSSWWSSEENESEENEESWSEEES}
```

运行程序验证：

```text
===PixelMaze===
Enter flag:
> Correct!
Press any key to continue...
```

所以最终答案为：

```text
ISCC{SSENEEESENNEESWSESSSWNNWWWNWSSSWWSSEENESEENEESWSEEES}
```
