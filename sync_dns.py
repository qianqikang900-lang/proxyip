#!/usr/bin/env python3
"""各地区 proxyip 同步到 ganggg.xyz：
<cc>.proxyip = 全部, <cc>-5.proxyip = 前5, <cc>-10.proxyip = 前10。
只更新有变化的记录；单个子域名失败不影响其他。"""
import json, sys, time, urllib.error, urllib.request
from pathlib import Path

base = Path(__file__).parent
env = {}
for line in (base / "cloudflare.env").read_text().splitlines():
    if "=" in line and not line.startswith("#"):
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
token = env.get("CF_API_TOKEN", "")
if not token:
    sys.exit("cloudflare.env 里没有 CF_API_TOKEN")
H = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
API = "https://api.cloudflare.com/client/v4"

def call(method, path, body=None):
    last = None
    for attempt in range(5):
        try:
            req = urllib.request.Request(API + path, method=method, headers=H,
                data=json.dumps(body).encode() if body else None)
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"HTTP {e.code} {e.read().decode()[:300]}")
        except Exception as e:
            last = e
            time.sleep(2 * (attempt + 1))
    raise last

zones = call("GET", "/zones?name=ganggg.xyz")["result"]
if not zones:
    sys.exit("找不到 ganggg.xyz zone，检查 token 权限")
zid = zones[0]["id"]

def sync(label, ips):
    name = f"{label}.proxyip.ganggg.xyz"
    old = call("GET", f"/zones/{zid}/dns_records?type=A&name={name}&per_page=100")["result"]
    old_map = {r["content"]: r["id"] for r in old}
    if set(old_map) == set(ips):
        print("dns unchanged", name, len(ips))
        return
    for ip, rid in old_map.items():
        if ip not in ips:
            call("DELETE", f"/zones/{zid}/dns_records/{rid}")
    for ip in ips:
        if ip not in old_map:
            call("POST", f"/zones/{zid}/dns_records",
                 {"type": "A", "name": f"{label}.proxyip", "content": ip, "ttl": 300, "proxied": False})
    print("dns synced", name, len(ips))

fails = []
for f in sorted((base / "data/valid/countries").glob("*.txt")):
    if f.stem not in ("JP", "US"):
        continue
    cc = f.stem.lower()
    ips = list(dict.fromkeys(l.split(":")[0].split("#")[0] for l in f.read_text().splitlines()))
    for label, sub in [(cc, ips), (f"{cc}-5", ips[:5]), (f"{cc}-10", ips[:10])]:
        try:
            sync(label, sub)
        except Exception as e:
            fails.append(label)
            print("dns FAILED", label, e)
print("done, fails:", fails or "none")
