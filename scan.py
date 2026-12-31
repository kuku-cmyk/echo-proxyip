import asyncio, ssl, ipaddress, json, random, urllib.request, collections

ORACLE_URL = "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"
SAMPLE_PER_REGION = 1000
CONCURRENCY = 500
TIMEOUT = 2.5

async def check(ip, sem):
    async with sem:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, 443, ssl=ctx, server_hostname="speed.cloudflare.com"),
                TIMEOUT)
            writer.write(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n")
            data = await asyncio.wait_for(reader.read(4096), TIMEOUT)
            writer.close()
            text = data.decode(errors="ignore")
            if "fl=" in text and "ip=" in text:
                fields = dict(l.split("=",1) for l in text.splitlines() if "=" in l)
                return {"ip": ip, "colo": fields.get("colo",""), "loc": fields.get("loc","")}
        except Exception:
            pass
    return None

async def main():
    with urllib.request.urlopen(ORACLE_URL, timeout=30) as r:
        data = json.load(r)
    by_region = collections.defaultdict(list)
    for region in data["regions"]:
        for cidr in region["cidrs"]:
            net = ipaddress.ip_network(cidr["cidr"])
            if net.version == 4:
                by_region[region["region"]].append(net)
    candidates = []
    for region, nets in by_region.items():
        pool = []
        for net in nets:
            pool.extend(str(ip) for ip in net.hosts())
        random.shuffle(pool)
        candidates += [(ip, region) for ip in pool[:SAMPLE_PER_REGION]]
    print(f"candidates: {len(candidates)}")
    sem = asyncio.Semaphore(CONCURRENCY)
    results = await asyncio.gather(*[check(ip, sem) for ip, _ in candidates])
    region_of = dict(candidates)
    good = []
    for r in results:
        if r:
            r["region"] = region_of[r["ip"]]
            good.append(r)
    with open("result.json", "w") as f:
        json.dump(good, f, indent=2, ensure_ascii=False)
    with open("result.txt", "w") as f:
        for r in good:
            f.write(f"{r['ip']}:443#{r['region']}-{r['colo']}\n")
    print(f"qualified: {len(good)}")

asyncio.run(main())
