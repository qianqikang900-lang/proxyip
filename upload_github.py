#!/usr/bin/env python3
"""上传结果到 cf-ips：proxyip.txt=验过带机房，proxyip-tcp.txt=仅TCP存活。"""
import base64, json, sys, urllib.request
from pathlib import Path

base = Path(__file__).parent
env = {}
for line in (base / "github.env").read_text().splitlines():
    if "=" in line and not line.startswith("#"):
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
token = env.get("GITHUB_TOKEN", "")
if not token:
    sys.exit("github.env 里没有 GITHUB_TOKEN")
headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
           "User-Agent": "proxyip-uploader"}
lines = (base / "data/valid/all.txt").read_text().splitlines()
verified = [l for l in lines if "#--" not in l]
tcp_only = [l for l in lines if "#--" in l]

def upload(name, rows):
    content = ("\n".join(rows) + ("\n" if rows else "")).encode()
    api = f"https://api.github.com/repos/qianqikang900-lang/proxyip/contents/{name}"
    sha = None
    try:
        with urllib.request.urlopen(urllib.request.Request(api, headers=headers), timeout=30) as r:
            sha = json.load(r).get("sha")
    except Exception:
        pass
    payload = {"message": f"update {name}", "branch": "main",
               "content": base64.b64encode(content).decode()}
    if sha:
        payload["sha"] = sha
    req = urllib.request.Request(api, data=json.dumps(payload).encode(),
                                 headers=headers, method="PUT")
    with urllib.request.urlopen(req, timeout=30) as r:
        print("uploaded", name, r.status, len(rows), "rows")

upload("proxyip.txt", verified)
upload("proxyip-tcp.txt", tcp_only)
for f in sorted((base / "data/valid/countries").glob("*.txt")):
    upload(f"proxyip-{f.stem}.txt", f.read_text().splitlines())
