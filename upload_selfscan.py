#!/usr/bin/env python3
# 把 latest.txt 整理成 proxyip-selfscan*.txt 并上传到 proxyip 仓库
# 令牌读同目录 github.env（GITHUB_TOKEN=...），需 proxyip 仓库 Contents 读写
import base64, json, os, re, urllib.request
BASE=os.path.dirname(os.path.abspath(__file__))
tok=""
for line in open(os.path.join(BASE,"github.env")):
    if "github_pat_" in line: tok=re.search(r"github_pat_[A-Za-z0-9_]+",line).group(0)
rows=[]
import sys
src=sys.stdin if not sys.stdin.isatty() else open(os.path.join(BASE,"latest.txt"))
for line in src:
    m=re.match(r"(\d+\.\d+\.\d+\.\d+:\d+#(?:JP|US)-tcp\d+ms)",line.strip())
    if m: rows.append(m.group(1))
def upload(name,lines):
    url=f"https://api.github.com/repos/qianqikang900-lang/proxyip/contents/{name}"
    sha=None
    req=urllib.request.Request(url,headers={"Authorization":f"Bearer {tok}","User-Agent":"selfscan-upload"})
    try: sha=json.load(urllib.request.urlopen(req,timeout=20)).get("sha")
    except Exception: pass
    body={"message":f"update {name} ({len(lines)})","content":base64.b64encode(("\n".join(lines)+"\n").encode()).decode()}
    if sha: body["sha"]=sha
    req=urllib.request.Request(url,data=json.dumps(body).encode(),method="PUT",
        headers={"Authorization":f"Bearer {tok}","User-Agent":"selfscan-upload","Content-Type":"application/json"})
    print(name,urllib.request.urlopen(req,timeout=20).status,len(lines))
upload("proxyip-selfscan.txt",rows)
upload("proxyip-selfscan-JP.txt",[r for r in rows if "#JP" in r])
upload("proxyip-selfscan-US.txt",[r for r in rows if "#US" in r])
