rm -f /root/proxyip/known.txt && cat << 'EOF' > /root/proxyip/exp_proxyip.py
#!/usr/bin/env python3
import asyncio, base64, json, os, re, ssl, sys, time, urllib.request
from collections import Counter

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO = "qianqikang900-lang/proxyip"

# 1. 保底固定种子（必须以点结尾）
BASE_SEEDS = ["45.192.206.", "205.186.76.", "141.98.41."]

# 2. 每日源（对应的 raw 直链）
DAILY_LIST_URLS = [
    f"https://raw.githubusercontent.com/{REPO}/main/proxyip-US.txt",
    f"https://raw.githubusercontent.com/{REPO}/main/proxyip-JP.txt",
]

# 3. 密度阈值配置：单个 /24 段在每日名单中至少包含几个独立 IP 才纳入扫描
MIN_IP_PER_CIDR = 3
# 自动挑段数量上限
MAX_AUTO_SEEDS = 15

# 4. KNOWN 过期与防刷屏配置
KNOWN_TTL_DAYS = 7          # 超过 7 天未扫到的 IP 自动过期清理
REFRESH_INTERVAL_HOURS = 24 # 无新 IP 时，至少间隔 24 小时才因过期清理或续期提交一次

INIT_KNOWN = {
    "45.192.206.101", "45.192.206.158", "45.192.206.218",
    "205.186.76.141", "205.186.76.227", "205.186.76.251",
    "141.98.41.28", "141.98.41.29", "141.98.41.70",
}

def load_github_token():
    env_path = os.path.join(BASE_DIR, "github.env")
    if os.path.exists(env_path):
        for line in open(env_path, encoding="utf-8", errors="ignore"):
            m = re.search(r"github_pat_[A-Za-z0-9_]+", line)
            if m:
                return m.group(0)
    return ""

def load_known_from_github(tok, now_ts):
    url = f"https://api.github.com/repos/{REPO}/contents/known.txt"
    headers = {"User-Agent": "selfscan-known"}
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    ttl_sec = KNOWN_TTL_DAYS * 86400
    known_map = {}  # {ip: last_seen_ts}
    sha = None
    expired_count = 0
    latest_ts = 0

    try:
        req = urllib.request.Request(url, headers=headers)
        data = json.load(urllib.request.urlopen(req, timeout=15))
        sha = data.get("sha")
        content = base64.b64decode(data.get("content", "")).decode("utf-8", errors="ignore")
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(",")
            ip = parts[0].strip()
            if not re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                continue
            try:
                ts = int(parts[1].strip()) if len(parts) > 1 else now_ts
            except ValueError:
                ts = now_ts

            if now_ts - ts <= ttl_sec:
                known_map[ip] = ts
                if ts > latest_ts:
                    latest_ts = ts
            else:
                expired_count += 1
    except Exception as e:
        print(f"# info: github known.txt not found or unreachable ({e}), will init", file=sys.stderr)
        for ip in INIT_KNOWN:
            known_map[ip] = now_ts

    return known_map, sha, expired_count, latest_ts

def save_known_to_github(tok, known_map, sha):
    if not tok:
        print("# warn: no github token, skip saving known.txt", file=sys.stderr)
        return
    url = f"https://api.github.com/repos/{REPO}/contents/known.txt"
    sorted_ips = sorted(known_map.keys(), key=lambda s: tuple(int(x) for x in s.split(".")))
    lines = [f"{ip},{known_map[ip]}" for ip in sorted_ips]
    body = {
        "message": f"update known.txt ({len(lines)})",
        "content": base64.b64encode(("\n".join(lines) + "\n").encode()).decode(),
    }
    if sha:
        body["sha"] = sha
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        method="PUT",
        headers={
            "Authorization": f"Bearer {tok}",
            "User-Agent": "selfscan-known",
            "Content-Type": "application/json",
        },
    )
    try:
        status = urllib.request.urlopen(req, timeout=20).status
        print(f"# github known.txt updated: status={status} active={len(lines)}", file=sys.stderr)
    except Exception as e:
        print(f"# warn: update github known.txt failed: {e}", file=sys.stderr)

def fetch_dense_seeds(tok):
    headers = {"User-Agent": "Mozilla/5.0"}
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    unique_ips = set()
    for url in DAILY_LIST_URLS:
        try:
            req = urllib.request.Request(url, headers=headers)
            text = urllib.request.urlopen(req, timeout=15).read().decode("utf-8", errors="ignore")
            for ip in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text):
                unique_ips.add(ip)
        except Exception as e:
            print(f"# warn: fetch {url} failed: {e}", file=sys.stderr)

    counter = Counter(".".join(ip.split(".")[:3]) + "." for ip in unique_ips)
    base_set = set(BASE_SEEDS)

    dense = [
        (prefix, cnt) for prefix, cnt in counter.most_common()
        if prefix not in base_set and cnt >= MIN_IP_PER_CIDR
    ][:MAX_AUTO_SEEDS]

    print(f"# dense_picked({len(dense)}): {dense}", file=sys.stderr)
    return [prefix for prefix, _ in dense]

async def check(ip, sem):
    async with sem:
        t0 = time.time()
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, 443), 3)
        except Exception:
            return None
        tcp = int((time.time() - t0) * 1000)
        w.close()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            r, w = await asyncio.wait_for(
                asyncio.open_connection(ip, 443, ssl=ctx, server_hostname="www.cloudflare.com"), 5
            )
            w.write(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nConnection: close\r\n\r\n")
            await w.drain()
            data = await asyncio.wait_for(r.read(8192), 5)
            w.close()
        except Exception:
            return (ip, tcp, None)
        loc = None
        for line in data.decode(errors="ignore").splitlines():
            if line.startswith("loc="):
                loc = line[4:].strip()
        return (ip, tcp, loc)

async def main():
    now_ts = int(time.time())
    tok = load_github_token()
    known_map, sha, expired_count, latest_ts = load_known_from_github(tok, now_ts)
    auto_seeds = fetch_dense_seeds(tok)
    seeds = BASE_SEEDS + auto_seeds
    print(f"# total_seeds({len(seeds)}): {seeds}", file=sys.stderr)

    ips = [p + str(i) for p in seeds for i in range(1, 255)]
    sem = asyncio.Semaphore(50)
    res = await asyncio.gather(*[check(ip, sem) for ip in ips])
    alive = [r for r in res if r]
    verified = [r for r in alive if r[2] in ("JP", "US")]

    print(f"candidates={len(ips)} tcp_alive={len(alive)} verified_JP_US={len(verified)}")
    for ip, tcp, loc in sorted(verified, key=lambda x: x[1]):
        print(f"{ip}:443#{loc}-tcp{tcp}ms{' KNOWN' if ip in known_map else ' NEW'}")

    new_ips = [r[0] for r in verified if r[0] not in known_map]
    print(f"new={len(new_ips)}")

    # 判断是否需要推送更新到 GitHub known.txt：
    # 1) 首次初始化 (sha is None)
    # 2) 本次发现了新 IP (len(new_ips) > 0)
    # 3) 距离上次更新超过 24 小时，且本次有过期清理或需要为存活的老 IP 续期时间戳
    hours_since_last = (now_ts - latest_ts) / 3600 if latest_ts else 999
    need_daily_refresh = (hours_since_last >= REFRESH_INTERVAL_HOURS) and (expired_count > 0 or len(verified) > 0)

    if sha is None or new_ips or need_daily_refresh:
        for ip, _, _ in verified:
            known_map[ip] = now_ts  # 刷新所有当前仍存活 IP 的时间戳（续期 7 天）
        save_known_to_github(tok, known_map, sha)
    else:
        print(f"# skip github known.txt update (no new IPs, last refresh {hours_since_last:.1f}h ago)", file=sys.stderr)

asyncio.run(main())
EOF
chmod +x /root/proxyip/exp_proxyip.py
