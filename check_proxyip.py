#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
自建 ProxyIP 数据集 —— 候选验证脚本（纯 Python 标准库，无第三方依赖）

流程：
  1. 从 sources.txt 列出的公开清单拉候选（去重）
  2. 阶段一：asyncio TCP 连接探活，过滤死条目
  3. 阶段二：以 HTTP 代理方式请求 Cloudflare trace，验出口国 / 出口 IP
  4. 输出到 data/valid/：all.txt / all.json / countries/<CC>.txt

证据等级（level）：
  - http：拿到 trace 正文，出口国可信（从自家线路实测）
  - tcp ：只通了 TCP（或代理请求没拿到 trace），出口国未知
"""

import argparse
import asyncio
import ipaddress
import json
import ssl
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

# ---------------- 可调参数（默认值，命令行参数可覆盖） ----------------
DEFAULT_CONCURRENCY = 100     # 探测并发
DEFAULT_TIMEOUT = 3.0         # 单条连接超时（秒）
FETCH_TIMEOUT = 30            # 拉取候选清单的超时（秒）
DEFAULT_PORT = 443            # 候选只写 IP、没写端口时用这个
TRACE_HOST = "www.cloudflare.com"
TRACE_PATH = "/cdn-cgi/trace"
MAX_RESPONSE = 64 * 1024      # 阶段二响应最多读多少字节
USER_AGENT = "proxyip-checker/1.0"
BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SOURCES = BASE_DIR / "sources.txt"
DEFAULT_OUTDIR = BASE_DIR / "data" / "valid"


# ---------------- 候选拉取与解析 ----------------

def fetch_text(url):
    """拉一个文本 URL（候选清单），失败抛异常。"""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
        return resp.read().decode("utf-8", errors="replace")


def parse_candidates(text):
    """
    解析一个清单文本，返回 [(ip, port), ...]（保持原顺序、已去重）。
    兼容三种行格式：
      1.2.3.4:8443#🇺🇸US←HK-电信-120ms-…   （Xiaobei 风格，# 后是备注，忽略）
      1.2.3.4:8443                          （纯 ip:port）
      1.2.3.4                               （纯 IP，端口用 DEFAULT_PORT）
    空行、# 开头的注释行、非法 IP、非 IPv4 一律跳过。
    """
    seen = set()
    result = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        addr = line.split("#", 1)[0].strip()
        if not addr:
            continue
        if ":" in addr:
            ip_str, _, port_str = addr.rpartition(":")
            try:
                port = int(port_str)
            except ValueError:
                continue
            if not (0 < port < 65536):
                continue
        else:
            ip_str, port = addr, DEFAULT_PORT
        try:
            ip = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            continue
        if ip.version != 4:  # v1 只处理 IPv4
            continue
        key = (str(ip), port)
        if key in seen:
            continue
        seen.add(key)
        result.append(key)
    return result


def load_sources(sources_path):
    """读 sources.txt（每行一个 URL，# 开头为注释），返回 URL 列表。"""
    urls = []
    for raw in Path(sources_path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        urls.append(line.split()[0])  # 允许 URL 后跟空格写行内注释
    return urls


def load_candidates(sources_path):
    """依次拉每个源并合并候选（跨源去重）。单个源失败只警告，不中断。"""
    merged = []
    seen = set()
    for url in load_sources(sources_path):
        if url.startswith("dns:"):
            domain = url[4:]
            try:
                req = urllib.request.Request(
                    f"https://cloudflare-dns.com/dns-query?name={domain}&type=A",
                    headers={"accept": "application/dns-json",
                             "User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
                    answers = json.load(resp).get("Answer", [])
                text = "\n".join(a["data"] for a in answers if a.get("type") == 1)
            except Exception as e:
                print(f"警告：解析域名失败 {domain}（{e}）", file=sys.stderr)
                continue
        else:
            try:
                text = fetch_text(url.rsplit('@',1)[0] if '@' in url and '://' in url.rsplit('@',1)[0] else url)
            except Exception as e:
                print(f"警告：拉取源失败 {url}（{e}）", file=sys.stderr)
                continue
        if '@' in url and not url.startswith('dns:'):
            tags = url.rsplit('@',1)[1].split(',')
            text = '\n'.join(l for l in text.splitlines() if any(l.rstrip().endswith('#'+t) or ('#'+t) in l for t in tags))
        entries = parse_candidates(text)
        print(f"源 {url}：解析出 {len(entries)} 条")
        for key in entries:
            if key not in seen:
                seen.add(key)
                merged.append(key)
    return merged


# ---------------- 探测 ----------------

async def tcp_probe(ip, port, timeout):
    """阶段一：TCP 连接探活。成功返回延迟（毫秒），失败返回 None。"""
    start = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout)
    except Exception:
        return None
    latency = (time.perf_counter() - start) * 1000
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass
    return latency


async def http_verify(ip, port, timeout):
    """
    阶段二：TLS+SNI 连接候选（ProxyIP 为 TLS 反代），请求 Cloudflare trace。
    成功返回 (出口国, 出口IP, 延迟毫秒)，失败返回 None。
    """
    start = time.perf_counter()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx,
                                    server_hostname=TRACE_HOST), timeout)
        request = (
            f"GET {TRACE_PATH} HTTP/1.1\r\n"
            f"Host: {TRACE_HOST}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            f"Connection: close\r\n\r\n"
        )
        writer.write(request.encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(MAX_RESPONSE), timeout * 2)
        writer.close()
    except Exception:
        return None
    text = data.decode("utf-8", errors="replace")
    head, _, body = text.partition("\r\n\r\n")
    status_line = head.split("\r\n", 1)[0] if head else ""
    if " 200 " not in status_line:
        return None
    fields = {}
    for line in body.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            fields[k.strip()] = v.strip()
    cc = fields.get("loc")
    exit_ip = fields.get("ip")
    if not cc or not exit_ip:
        return None
    latency = (time.perf_counter() - start) * 1000
    return cc.upper(), exit_ip, latency


async def probe_all(candidates, concurrency, timeout, limit):
    """对候选逐条跑阶段一 + 阶段二，返回按延迟升序的存活记录列表。"""
    if limit > 0:
        candidates = candidates[:limit]
    sem = asyncio.Semaphore(concurrency)

    async def probe_one(entry):
        ip, port = entry
        async with sem:
            lat1 = await tcp_probe(ip, port, timeout)
            if lat1 is None:
                return None
            rec = {"ip": ip, "port": port, "cc": None, "exit_ip": None,
                   "latency_ms": round(lat1), "tcp_ms": round(lat1),
                   "tls_ms": None, "level": "tcp"}
            verified = await http_verify(ip, port, timeout)
            if verified:
                cc, exit_ip, lat2 = verified
                rec.update(cc=cc, exit_ip=exit_ip, tls_ms=round(lat2),
                           level="http")
            return rec

    results = await asyncio.gather(*(probe_one(c) for c in candidates))
    alive = [r for r in results if r is not None]
    alive.sort(key=lambda r: r["latency_ms"])
    return alive


# ---------------- 输出 ----------------

def format_line(rec):
    """all.txt / countries 行格式：ip:port#CC-延迟ms（CC 未知写 --）"""
    cc = rec["cc"] or "--"
    if rec.get("tls_ms"):
        return f'{rec["ip"]}:{rec["port"]}#{cc}-tcp{rec["tcp_ms"]}ms-tls{rec["tls_ms"]}ms'
    return f'{rec["ip"]}:{rec["port"]}#{cc}-{rec["latency_ms"]}ms'


def write_outputs(records, outdir, checked_at):
    """写 all.txt / all.json / countries/<CC>.txt；写前清掉旧的生成文件。"""
    outdir = Path(outdir)
    countries_dir = outdir / "countries"
    countries_dir.mkdir(parents=True, exist_ok=True)
    # 清理上一轮生成物（.gitkeep 等占位文件不动）
    for pattern_dir in (outdir, countries_dir):
        for old in list(pattern_dir.glob("*.txt")) + list(pattern_dir.glob("*.json")):
            old.unlink()

    lines = [format_line(r) for r in records]
    (outdir / "all.txt").write_text(
        "\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    payload = [{
        "ip": r["ip"],
        "port": r["port"],
        "cc": r["cc"],            # 未知为 null
        "exit_ip": r["exit_ip"],  # 只有 http 级有，未知为 null
        "latency_ms": r["latency_ms"],
        "level": r["level"],      # tcp / http
        "checked_at": checked_at,
    } for r in records]
    (outdir / "all.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")

    by_cc = {}
    for r in records:
        if r["cc"]:
            by_cc.setdefault(r["cc"], []).append(r)
    for cc, items in sorted(by_cc.items()):
        body = "\n".join(format_line(r) for r in items) + "\n"
        (countries_dir / f"{cc}.txt").write_text(body, encoding="utf-8")


# ---------------- 主入口 ----------------

def main():
    ap = argparse.ArgumentParser(description="自建 ProxyIP 数据集：候选验证")
    ap.add_argument("--sources", default=str(DEFAULT_SOURCES),
                    help="候选源文件（默认同目录 sources.txt）")
    ap.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY,
                    help=f"探测并发（默认 {DEFAULT_CONCURRENCY}）")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                    help=f"单条连接超时秒数（默认 {DEFAULT_TIMEOUT}）")
    ap.add_argument("--limit", type=int, default=0,
                    help="只测前 N 条（调试用），0 = 不限")
    ap.add_argument("--outdir", default=str(DEFAULT_OUTDIR),
                    help="输出目录（默认 data/valid）")
    args = ap.parse_args()

    candidates = load_candidates(Path(args.sources))
    print(f"候选共 {len(candidates)} 条（去重后）")
    if not candidates:
        # 一个候选都没拉到，多半是网络问题：不覆盖已有输出，直接报错退出
        print("没有可用候选，退出（不改动已有输出）", file=sys.stderr)
        return 1

    checked_at = datetime.now().astimezone().isoformat(timespec="seconds")
    records = asyncio.run(probe_all(
        candidates, args.concurrency, args.timeout, args.limit))
    http_n = sum(1 for r in records if r["level"] == "http")
    print(f"存活 {len(records)} 条（http 级 {http_n} 条，tcp 级 "
          f"{len(records) - http_n} 条）")
    write_outputs(records, Path(args.outdir), checked_at)
    print(f"已写入 {args.outdir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
