#!/usr/bin/env python3
"""各地区 proxyip 同步到 ganggg.xyz：
<cc>.proxyip = 全部, <cc>-5.proxyip = 前5, <cc>-10.proxyip = 前10。"""
import json, sys, urllib.request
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
    req = urllib.request.Request(API + path, method=method, headers=H,
        data=json.dumps(body).encode() if body else None)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)

zones = call("GET", "/zones?name=ganggg.xyz")["result"]
if not zones:
    sys.exit("找不到 ganggg.xyz zone，检查 token 权限")
zid = zones[0]["id"]

def sync(label, ips):
    name = f"{label}.proxyip.ganggg.xyz"
    old = call("GET", f"/zones/{zid}/dns_records?type=A&name={name}&per_page=100")["result"]
    for rec in old:
        call("DELETE", f"/zones/{zid}/dns_records/{rec['id']}")
    for ip in ips:
        call("POST", f"/zones/{zid}/dns_records",
             {"type": "A", "name": f"{label}.proxyip", "content": ip, "ttl": 300, "proxied": False})
    print("dns synced", name, len(ips))

for f in sorted((base / "data/valid/countries").glob("*.txt")):
    cc = f.stem.lower()
    ips = [l.split(":")[0].split("#")[0] for l in f.read_text().splitlines()]
    sync(cc, ips)
    sync(f"{cc}-5", ips[:5])
    sync(f"{cc}-10", ips[:10])
