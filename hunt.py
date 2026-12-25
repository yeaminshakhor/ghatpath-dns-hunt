#!/usr/bin/env python3
"""Task 3: Threat Hunt in DNS Logs, steps 2-5. Run from the kit folder."""
import csv, statistics, sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, "starter")
from dnshunt import IST, UTC, open_text, parse_hq_line, registered_domain, shannon_entropy

def parse_depot(line):
    try:
        day, clock, *fields = line.split()
        kv = dict(f.split("=", 1) for f in fields)
        if not all(kv.get(k) for k in ("client", "qtype", "qname", "rcode", "ancount", "resp_len")):
            return None
        ts = datetime.strptime(f"{day} {clock}", "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=IST)
        return dict(ts=ts, client=kv["client"], qname=kv["qname"], qtype=kv["qtype"], rcode=kv["rcode"])
    except ValueError:
        return None

def load(path, parser):
    seen, out, dup, bad = set(), [], 0, 0
    with open_text(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            if line in seen:
                dup += 1
                continue
            seen.add(line)
            r = parser(line)
            if r is None:
                bad += 1
                continue
            r["qname"] = r["qname"].rstrip(".").lower()
            r["domain"] = registered_domain(r["qname"])
            out.append(r)
    print(f"{path}: {len(out)} records kept, {dup} exact duplicates, {bad} damaged")
    return out

def rows(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))

static = {a["static_ip"]: a["hostname"] for a in rows("network/assets.csv")
          if a["ip_assignment"] == "static" and a["static_ip"]}
leases = defaultdict(list)
for l in rows("network/dhcp_leases.csv"):
    s, e = (datetime.strptime(l[k], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
            for k in ("lease_start_utc", "lease_end_utc"))
    leases[l["ip"]].append((s, e, l["hostname"]))

def host(ip, ts):
    if ip in static:
        return static[ip]
    return next((h for s, e, h in leases.get(ip, []) if s <= ts < e), f"UNKNOWN_{ip}")

R = load("logs/dns-hq.jsonl.gz", parse_hq_line) + load("logs/dns-depots.log.gz", parse_depot)
R.sort(key=lambda r: r["ts"])
for r in R:
    r["host"] = host(r["client"], r["ts"])
print("Records with no lease match:", sum(r["host"].startswith("UNKNOWN") for r in R))

known = {k["domain"].lower() for k in rows("network/known_services.csv")}
left = [r for r in R if r["domain"] not in known and not r["qname"].endswith(".gcl.internal")]
print(f"Left after removing known services and internal names: {len(left)} of {len(R)}")

Path("results").mkdir(exist_ok=True)
def save(name, header, data):
    with open(f"results/{name}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(data)
    print(f"\n== {name} (top 10 shown) ==")
    print(*header, sep=" | ")
    for d in data[:10]:
        print(*d, sep=" | ")

t = lambda x: x.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S")
save("top20_domains", ["domain", "queries"], Counter(r["domain"] for r in R).most_common(20))
save("top10_devices", ["device", "queries"], Counter(r["host"] for r in R).most_common(10))
save("left_domains", ["domain", "queries"], Counter(r["domain"] for r in left).most_common())

pairs = defaultdict(list)
for r in left:
    pairs[(r["host"], r["domain"])].append(r)
devices = defaultdict(set)
for h, d in pairs:
    devices[d].add(h)

beacon, long_names = [], []
for (h, d), rs in pairs.items():
    times = [rs[0]["ts"]]
    for r in rs[1:]:
        if (r["ts"] - times[-1]).total_seconds() > 2:
            times.append(r["ts"])
    if len(times) >= 20:
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        med = statistics.median(gaps)
        regular = sum(abs(g - med) <= 0.1 * med for g in gaps) / len(gaps)
        hours = len({x.astimezone(IST).strftime("%d %H") for x in times})
        beacon.append([h, d, len(rs), round(med, 1), round(regular, 2), hours, t(times[0]), t(times[-1])])
    names = {r["qname"] for r in rs}
    labels = [max(n.split("."), key=len) for n in names]
    n_long = sum(len(x) >= 30 for x in labels)
    if n_long:
        long_names.append([h, d, len(rs), len(names), n_long,
                           round(statistics.mean(map(shannon_entropy, labels)), 2),
                           sum(r["qtype"] == "TXT" for r in rs), t(rs[0]["ts"]), t(rs[-1]["ts"])])
beacon.sort(key=lambda x: (-x[4], -x[5]))
long_names.sort(key=lambda x: -x[4])
save("regular_gaps", ["device", "domain", "queries", "median_gap_s", "share_near_median", "hours_active", "first_ist", "last_ist"], beacon)
save("long_names", ["device", "domain", "queries", "unique_names", "long_labels", "mean_entropy", "txt", "first_ist", "last_ist"], long_names)

bursts = defaultdict(set)
for r in left:
    if r["rcode"] == "NXDOMAIN":
        bursts[(r["host"], int(r["ts"].timestamp() // 600))].add(r["domain"])
save("nxdomain_bursts", ["device", "window_start_ist", "different_missing_domains"],
     sorted([[h, t(datetime.fromtimestamp(w * 600, UTC)), len(d)] for (h, w), d in bursts.items() if len(d) >= 5],
            key=lambda x: -x[2]))
save("one_device_domains", ["domain", "device", "queries", "first_ist"],
     sorted([[d, h, len(rs), t(rs[0]["ts"])] for (h, d), rs in pairs.items() if len(devices[d]) == 1],
            key=lambda x: x[3]))
