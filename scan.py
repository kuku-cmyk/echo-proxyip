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
# omitted rather than guessed. Expanded 2027-01-02 to the full
# cold-region list (incl. Macau); every ASN below verified the same way.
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
    "AF": [55424, 38742], "AL": [8553, 31130], "AO": [36881, 17400], "AW": [264645, 11816],
    "BB": [14813, 35900], "BF": [37073, 25543], "BI": [37336, 25429], "BJ": [328092, 37292],
    "BM": [3855, 10388], "BN": [10094, 45259], "BS": [18635, 8014], "BW": [37257, 37395],
    "CF": [329274, 37460], "CG": [327829, 37451], "CV": [37575, 328941], "CW": [27660, 11081],
    "DJ": [30990, 329140], "DZ": [33779, 329667], "ER": [30987], "FJ": [45349, 9241],
    "FO": [15389, 20963], "GA": [37616, 328124], "GF": [27806, 263175], "GG": [34738, 8680],
    "GI": [34803, 8301], "GM": [328488, 329179], "GN": [37430, 328244], "GP": [63351, 17149],
    "GQ": [37529, 37337], "GU": [9246, 3605], "GW": [327769, 37559], "GY": [52253, 52433],
    "IM": [15766, 42455], "JE": [13173, 13208], "KM": [328061, 36939], "KY": [16437, 13771],
    "LA": [17804, 23900], "LI": [35223, 20634], "LR": [37203, 37410], "LS": [328567, 33767],
    "MC": [6758], "MG": [37037, 37303], "MK": [34547, 34772], "ML": [328253, 21271],
    "MO": [136793, 136167], "MQ": [20776, 48252], "MR": [29544, 37508], "MV": [24016, 55944],
    "MW": [37098, 36913], "MZ": [37489, 36865], "NA": [329067, 36877], "NC": [18200, 134405],
    "NE": [37205, 37385], "NZ": [4049, 4648], "OM": [201684, 205171], "PF": [138179, 55943],
    "PR": [6208, 11367], "RE": [34306, 327697], "RW": [22690, 37006], "SB": [132468, 45891],
    "SC": [43180, 37343], "SD": [37211, 33788], "SL": [328258, 327990], "SM": [15433, 196874],
    "SO": [327768, 328250], "SR": [263799, 52398], "SS": [328605, 327786], "ST": [328191, 327725],
    "SZ": [32398, 37510], "TD": [328604, 327975], "TG": [37229, 30982], "TJ": [8847, 44027],
    "TM": [51495, 20661], "TO": [38201, 38198], "TT": [26317, 61478], "VI": [400099, 393275],
    "VU": [45935, 9249], "WS": [38227, 38800], "YE": [30873, 12486], "YT": [37614],
    "ZM": [37146, 36959], "ZW": [37184, 37183],
    # Added 2027-01-02 (second cold-region batch, incl. IO): same RIPEstat
    # verification; ASNs with no announced IPv4 prefixes dropped. No ASN
    # registered in CX/CC/SJ/EH/UM/BV/TF/HM (served via AU/NO/MA/US), so
    # those are omitted. XK AS21246 = IPKO (Kosovo, registered elsewhere);
    # SH AS210841 = Sure St Helena (registered FK).
    "CU": [27725, 11960], "VE": [8048], "HN": [22869, 7727], "NI": [25607],
    "SV": [16906], "BZ": [10269, 28094], "HT": [27759, 27653], "TL": [38077, 133606],
    "XK": [21246], "VA": [8978], "KI": [132486], "NR": [55722, 140504],
    "TV": [23917], "PW": [17893], "MH": [24439, 154410], "FM": [38875, 45193],
    "CK": [10131], "NU": [55885], "TK": [55523], "WF": [45879],
    "NF": [45168], "AG": [19246, 11594], "LC": [15344, 33582], "GD": [46650],
    "VC": [46408], "KN": [36290], "DM": [11139], "MS": [398821],
    "VG": [22069, 9142], "AI": [2740, 32338], "MF": [393894, 988], "SX": [27781, 262181],
    "BQ": [27745, 28104], "FK": [204649], "SH": [210841], "AX": [41878],
    "PM": [3695], "IR": [8868, 3263], "SY": [48065], "KP": [131279],
    "CD": [37447, 37414], "PS": [12975, 12754], "TC": [22933, 394311], "AS": [9751, 23657],
    "MP": [7131], "BL": [399642], "GS": [207270], "IO": [17458],
}

# Territories with no ASN registered locally, but a prefix geolocated
# there (checked 2027-01-02, IP2Location). Scanned in full, labelled by
# candidate origin; the trace loc may still show the parent country.
# CX: 203.29.114.36/.37 Flying Fish Cove, AS152175 Sat One (AU).
# SJ: 212.105.148.0/23 Starlink, Longyearbyen (512 IPs).
# EH: 82.196.25.188/.189 Laayoune, AS30781 Free Pro (FR).
# CC: none found - only fake-geo CDN/WARP single IPs, no ISP prefix.
COLD_PREFIXES = {
    "CX": ["203.29.114.0/24"],
    "SJ": ["212.105.148.0/23"],
    "EH": ["82.196.25.0/24"],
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
    for cc, prefixes in COLD_PREFIXES.items():
        nets = [ipaddress.ip_network(p) for p in prefixes]
        if sum(n.num_addresses for n in nets) <= 8192:
            ips = [str(net.network_address + i) for net in nets
                   for i in range(1, net.num_addresses - 1)]
        else:
            ips = sample(nets, 400)
        candidates += [(ip, cc) for ip in ips]
        print(f"cold {cc} (prefix): {len(ips)} candidates")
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
