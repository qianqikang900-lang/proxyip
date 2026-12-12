#!/usr/bin/env python3
import asyncio, ssl, sys, time
SEEDS=["45.192.206.","205.186.76.","141.98.41."]
KNOWN={"45.192.206.101","45.192.206.158","45.192.206.218","205.186.76.141","205.186.76.227","205.186.76.251","141.98.41.28","141.98.41.29","141.98.41.70"}
async def check(ip,sem):
    async with sem:
        t0=time.time()
        try:
            r,w=await asyncio.wait_for(asyncio.open_connection(ip,443),3)
        except Exception:
            return None
        tcp=int((time.time()-t0)*1000); w.close()
        ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        try:
            r,w=await asyncio.wait_for(asyncio.open_connection(ip,443,ssl=ctx,server_hostname="www.cloudflare.com"),5)
            w.write(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nConnection: close\r\n\r\n"); await w.drain()
            data=await asyncio.wait_for(r.read(8192),5); w.close()
        except Exception:
            return (ip,tcp,None)
        loc=None
        for line in data.decode(errors="ignore").splitlines():
            if line.startswith("loc="): loc=line[4:].strip()
        return (ip,tcp,loc)
async def main():
    ips=[p+str(i) for p in SEEDS for i in range(1,255)]
    sem=asyncio.Semaphore(100)
    res=await asyncio.gather(*[check(ip,sem) for ip in ips])
    alive=[r for r in res if r]
    verified=[r for r in alive if r[2] in ("JP","US")]
    print(f"candidates={len(ips)} tcp_alive={len(alive)} verified_JP_US={len(verified)}")
    for ip,tcp,loc in sorted(verified,key=lambda x:x[1]):
        print(f"{ip}:443#{loc}-tcp{tcp}ms{' KNOWN' if ip in KNOWN else ' NEW'}")
    new=[r for r in verified if r[0] not in KNOWN]
    print(f"new={len(new)}")
asyncio.run(main())
