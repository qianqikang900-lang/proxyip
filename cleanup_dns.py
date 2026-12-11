#!/usr/bin/env python3
"""删掉 ganggg.xyz 下所有 *.proxyip 的 A 记录。"""
import json, urllib.request
from pathlib import Path
base = Path(__file__).parent
env = {}
for line in (base / "cloudflare.env").read_text().splitlines():
    if "=" in line and not line.startswith("#"):
        k, v = line.split("=", 1); env[k.strip()] = v.strip()
H = {"Authorization": f"Bearer {env['CF_API_TOKEN']}", "Content-Type": "application/json"}
API = "https://api.cloudflare.com/client/v4"
def call(method, path):
    req = urllib.request.Request(API + path, method=method, headers=H)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)
zid = call("GET", "/zones?name=ganggg.xyz")["result"][0]["id"]
page = 1; deleted = 0
while True:
    recs = call("GET", f"/zones/{zid}/dns_records?type=A&per_page=100&page={page}")["result"]
    if not recs: break
    for r in recs:
        if ".proxyip." in r["name"]:
            call("DELETE", f"/zones/{zid}/dns_records/{r['id']}"); deleted += 1
    if len(recs) < 100: break
    page += 1
print("deleted", deleted)
