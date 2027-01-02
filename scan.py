import asyncio, ssl, ipaddress, json, random, urllib.request, collections, re, csv, io, os

CONCURRENCY = 500
TIMEOUT = 2.5

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "echo-proxyip"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode(errors="ignore")

def sample(nets, count):
    nets = [n for n in nets if n.version == 4 and n.num_addresses > 2]
    if not nets:
        return []
    weights = [n.num_addresses for n in nets]
    out = set()
    tries = 0
    while len(out) < count and tries < count * 20:
        tries += 1
        net = random.choices(nets, weights=weights)[0]
        ip = net.network_address + random.randint(1, net.num_addresses - 2)
        out.add(str(ip))
    return list(out)

def oracle():
    data = json.loads(fetch("https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"))
    groups = collections.defaultdict(list)
    for region in data["regions"]:
        for cidr in region["cidrs"]:
            groups[f"oracle-{region['region']}"].append(ipaddress.ip_network(cidr["cidr"]))
    return groups, 1000

def aws():
    data = json.loads(fetch("https://ip-ranges.amazonaws.com/ip-ranges.json"))
    groups = collections.defaultdict(list)
    for p in data["prefixes"]:
        if p["service"] == "EC2":
            groups[f"aws-{p['region']}"].append(ipaddress.ip_network(p["ip_prefix"]))
    return groups, 800

def gcp():
    data = json.loads(fetch("https://www.gstatic.com/ipranges/cloud.json"))
    groups = collections.defaultdict(list)
    for p in data["prefixes"]:
        if "ipv4Prefix" in p:
            groups[f"gcp-{p['scope']}"].append(ipaddress.ip_network(p["ipv4Prefix"]))
    return groups, 800

def azure():
    import datetime
    data = None
    for back in range(14):
        day = (datetime.date.today() - datetime.timedelta(days=back)).strftime("%Y%m%d")
        try:
            data = json.loads(fetch(f"https://download.microsoft.com/download/7/1/D/71D86715-5596-4529-9B13-DA13A5DE5B63/ServiceTags_Public_{day}.json"))
            break
        except Exception:
            continue
    if data is None:
        raise RuntimeError("azure file not found")
    groups = collections.defaultdict(list)
    for v in data["values"]:
        region = v["properties"].get("region") or "global"
        for prefix in v["properties"]["addressPrefixes"]:
            if ":" not in prefix:
                groups[f"azure-{region}"].append(ipaddress.ip_network(prefix))
    return groups, 400

def geofeed(name, url):
    groups = collections.defaultdict(list)
    for row in csv.reader(io.StringIO(fetch(url))):
        if not row or ":" in row[0] or "/" not in row[0]:
            continue
        try:
            net = ipaddress.ip_network(row[0].strip())
        except ValueError:
            continue
        region = row[2].strip() if len(row) > 2 and row[2].strip() else "global"
        groups[f"{name}-{region}"].append(net)
    return groups, 800


ASN_PROVIDERS = {
    "hetzner": [24940], "ovh": [16276], "scaleway": [12876],
    "upcloud": [202053, 25697], "alibaba": [45102, 134963],
    "tencent": [132203, 45090], "ibm": [36351],
    "leaseweb": [60781, 16265], "contabo": [51167, 141995],
    "buyvm": [40633], "kamatera": [396362], "gcore": [199524],
    "equinix": [14509], "rackspace": [33070], "huawei": [55990],
}

def asn_provider(name, asns):
    def fn():
        nets = []
        for asn in asns:
            data = json.loads(fetch(f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"))
            for p in data["data"]["prefixes"]:
                if ":" not in p["prefix"]:
                    nets.append(ipaddress.ip_network(p["prefix"]))
        return {f"{name}-global": nets}, 6000
    return fn

PROVIDERS = [
    ("oracle", oracle),
    ("aws", aws),
    ("gcp", gcp),
    ("azure", azure),
    ("digitalocean", lambda: geofeed("digitalocean", "https://www.digitalocean.com/geo/google.csv")),
    ("vultr", lambda: geofeed("vultr", "https://geofeed.constant.com/")),
    ("linode", lambda: geofeed("linode", "https://geoip.linode.com/")),
] + [(name, asn_provider(name, asns)) for name, asns in ASN_PROVIDERS.items()]

async def check(ip, sem, timeout=TIMEOUT):
    async with sem:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, 443, ssl=ctx, server_hostname="speed.cloudflare.com"),
                timeout)
            writer.write(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n")
            data = await asyncio.wait_for(reader.read(4096), timeout)
            writer.close()
            text = data.decode(errors="ignore")
            if "fl=" in text and "ip=" in text:
                fields = dict(l.split("=", 1) for l in text.splitlines() if "=" in l)
                egress = fields.get("ip", "")
                return {"ip": ip, "colo": fields.get("colo", ""), "loc": fields.get("loc", ""), "egress": egress}
        except Exception:
            pass
    return None

# Cold-region hosting/ISP ASNs, verified 2027-01-02 against RIPEstat
# country-resource-list (ASN registered in that country). Antarctica skipped:
# no hosting providers there. Countries whose ASN could not be verified are
# omitted rather than guessed.
COLD_ASNS = {
    "IS": [44925, 200651], "EE": [3249], "LV": [12578], "LT": [8764],
    "HR": [5391], "BG": [8866], "RS": [8400, 31042], "MT": [12709, 15735],
    "CY": [6866], "GE": [16010], "AM": [12297], "KZ": [9198, 48716],
    "UZ": [8193], "KG": [8449], "NP": [17501, 23752], "LK": [9329],
    "KH": [38623], "MM": [132167, 136255], "BD": [23688], "PK": [17557],
    "MN": [55805], "MU": [23889], "KE": [33771], "NG": [36873, 29465],
    "GH": [29614], "TZ": [33791], "UG": [20294], "MA": [36903],
    "EG": [8452], "JO": [8697], "LB": [9051], "QA": [8781],
    "KW": [6412], "BH": [5416], "EC": [14420], "PE": [6147],
    "BO": [27839], "PY": [23201], "UY": [6057], "CR": [3790],
    "PA": [18809], "JM": [10292], "LU": [6661], "MD": [8926],
    "ME": [8585], "BA": [20875], "SI": [5603], "SK": [6855],
    "AZ": [31721], "DO": [6400], "GT": [14754], "BT": [17660],
    "AD": [6752], "GL": [8818], "BY": [6697], "UA": [6849],
    "SN": [8346], "CI": [29571], "CM": [15964], "TN": [2609],
    "ET": [24757], "PG": [17828], "IQ": [21277, 59588], "LY": [21003],
}

async def cold_scan():
    candidates = []
    for cc, asns in COLD_ASNS.items():
        try:
            nets = []
            for asn in asns:
                data = json.loads(fetch(f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"))
                for p in data["data"]["prefixes"]:
                    if ":" not in p["prefix"]:
                        nets.append(ipaddress.ip_network(p["prefix"]))
            total = sum(n.num_addresses for n in nets)
            if total <= 8192:
                ips = [str(net.network_address + i) for net in nets
                       for i in range(1, net.num_addresses - 1)]
            else:
                ips = sample(nets, 400)
            candidates += [(ip, cc) for ip in ips]
            print(f"cold {cc}: {len(ips)} candidates")
        except Exception as e:
            print(f"cold {cc}: FAILED {e}")
    try:
        with open("cold.json") as f:
            for r in json.load(f):
                candidates.append((r["ip"], r["region"].removeprefix("cold-")))
        print("cold: previous results rechecked")
    except Exception:
        pass
    seen = set()
    candidates = [(ip, cc) for ip, cc in candidates if not (ip in seen or seen.add(ip))]
    random.shuffle(candidates)
    print(f"cold total candidates: {len(candidates)}")
    # Low concurrency + longer timeout: cold-region links are slow
    # (known-good Iceland IP took ~6s to connect from the sandbox).
    sem = asyncio.Semaphore(80)
    results = await asyncio.gather(*[check(ip, sem, timeout=6) for ip, _ in candidates])
    cc_of = dict(candidates)
    per_cc = collections.Counter()
    good = []
    for r in results:
        if r:
            cc = cc_of[r["ip"]]
            if per_cc[cc] < 20:
                per_cc[cc] += 1
                r["region"] = f"cold-{cc}"
                good.append(r)
    good.sort(key=lambda r: (r["region"], r["ip"]))
    with open("cold.json", "w") as f:
        json.dump(good, f, indent=2, ensure_ascii=False)
    with open("cold.txt", "w") as f:
        for r in good:
            kind = "v6" if ":" in r["egress"] else "v4"
            f.write(f"{r['ip']}:443#{r['region']}-{r['colo']}-{kind}\n")
    print(f"cold qualified: {len(good)}, countries: {len(per_cc)}, per-country: {dict(sorted(per_cc.items()))}")

async def main():
    if os.environ.get("ONLY_COLD"):
        await cold_scan()
        return
    candidates = []
    for name, fn in PROVIDERS:
        try:
            groups, per = fn()
            n = 0
            for label, nets in groups.items():
                hot = any(k in label.lower() for k in ("ap-", "asia", "jp", "sg", "hk", "tw", "kr", "us-", "us_", "eu-", "europe", "tokyo", "singapore", "hong", "taiwan", "korea", "osaka", "seoul"))
                for ip in sample(nets, per * 2 if hot else per):
                    candidates.append((ip, label))
                    n += 1
            print(f"{name}: {n} candidates, {len(groups)} regions")
        except Exception as e:
            print(f"{name}: FAILED {e}")
    try:
        with open("result.json") as f:
            for r in json.load(f):
                candidates.append((r["ip"], r["region"]))
        print("previous results rechecked")
    except Exception:
        pass
    seen = set()
    candidates = [(ip, lb) for ip, lb in candidates if not (ip in seen or seen.add(ip))]
    random.shuffle(candidates)
    print(f"total candidates: {len(candidates)}")
    sem = asyncio.Semaphore(CONCURRENCY)
    results = await asyncio.gather(*[check(ip, sem) for ip, _ in candidates])
    label_of = dict(candidates)
    good = []
    for r in results:
        if r:
            r["region"] = label_of[r["ip"]]
            good.append(r)
    with open("result.json", "w") as f:
        json.dump(good, f, indent=2, ensure_ascii=False)
    with open("result.txt", "w") as f:
        for r in good:
            kind = "v6" if ":" in r["egress"] else "v4"
            f.write(f"{r['ip']}:443#{r['region']}-{r['colo']}-{kind}\n")
    print(f"qualified: {len(good)}")
    # Cold-region ProxyIP: runs with every main scan, before the CF weekly gate.
    try:
        await cold_scan()
    except Exception as e:
        print(f"cold: FAILED {e}")
    # Cloudflare official ProxyIP: long-lived, rescan weekly only.
    import datetime as _dt
    if _dt.date.today().toordinal() % 7 != 0:
        print("cloudflare: skipped (weekly)")
        return
    try:
        groups = collections.defaultdict(list)
        for row in csv.reader(io.StringIO(fetch("https://api.cloudflare.com/local-ip-ranges.csv"))):
            if len(row) < 4 or ":" in row[0] or "/" not in row[0]:
                continue
            try:
                net = ipaddress.ip_network(row[0].strip())
            except ValueError:
                continue
            if net.prefixlen >= 24:
                groups[row[3].strip() or row[1].strip()].append(net)
        cf_candidates = []
        for city, nets in groups.items():
            for net in nets:
                cf_candidates += [(str(net.network_address + i), city) for i in range(1, net.num_addresses - 1)]
        print(f"cloudflare cities: {len(groups)}")
        try:
            with open("cf.json") as f:
                cf_candidates += [(r["ip"], r["region"].removeprefix("cloudflare-")) for r in json.load(f)]
        except Exception:
            pass
        seen = set()
        cf_candidates = [(ip, c) for ip, c in cf_candidates if not (ip in seen or seen.add(ip))]
        random.shuffle(cf_candidates)
        print(f"cloudflare candidates: {len(cf_candidates)}")
        cf_sem = asyncio.Semaphore(300)
        cf_results = await asyncio.gather(*[check(ip, cf_sem) for ip, _ in cf_candidates])
        city_of = dict(cf_candidates)
        per_city = collections.Counter()
        cf_good = []
        for r in cf_results:
            if r:
                city = city_of[r["ip"]]
                if per_city[city] < 20:
                    per_city[city] += 1
                    r["region"] = f"cloudflare-{city}"
                    cf_good.append(r)
        with open("cf.json", "w") as f:
            json.dump(cf_good, f, indent=2, ensure_ascii=False)
        with open("cf.txt", "w") as f:
            for r in cf_good:
                f.write(f"{r['ip']}:443#{r['region']}-{r['colo']}-warp\n")
        print(f"cloudflare qualified: {len(cf_good)}, cities: {len(per_city)}")
    except Exception as e:
        print(f"cloudflare: FAILED {e}")

asyncio.run(main())
