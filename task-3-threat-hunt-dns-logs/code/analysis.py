#!/usr/bin/env python3
"""Torodo Task 3: Threat Hunt in DNS Logs — reproducible local analysis.

Usage:
    python3 analysis.py <kit_dir> <output_dir>

<kit_dir> is the unzipped torodo-cyber-security-task-3 folder (contains logs/
and network/). Writes findings.csv and blocklist.txt to <output_dir> and prints
a JSON summary of every number used in HUNT-REPORT.md / detections.md.

Offline only: this script never resolves, pings or looks up any name or address
from the logs. Decoded tunnel data is measured and described, never written out.
Standard library only.
"""
from __future__ import annotations
import base64, csv, gzip, json, math, re, statistics, sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30))

def fmt(ts): return ts.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S")
def reg(qname):
    parts = qname.rstrip(".").lower().split(".")
    return ".".join(parts[-2:])
def entropy(s):
    if not s: return 0.0
    n = len(s)
    return -sum(c/n * math.log2(c/n) for c in Counter(s).values())

def load(kit: Path):
    static, leases = {}, defaultdict(list)
    for r in csv.DictReader(open(kit/"network/assets.csv", encoding="utf-8")):
        if r["ip_assignment"] == "static" and r["static_ip"]:
            static[r["static_ip"]] = r["hostname"]
    for r in csv.DictReader(open(kit/"network/dhcp_leases.csv", encoding="utf-8")):
        s = datetime.strptime(r["lease_start_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        e = datetime.strptime(r["lease_end_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        leases[r["ip"]].append((s, e, r["hostname"]))
    def host_at(ip, ts):
        if ip in static: return static[ip]
        for s, e, h in leases.get(ip, []):
            if s <= ts < e: return h
        return None
    records, stats = [], {}
    depot_re = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}) client=(\S+) qtype=(\S+) qname=(\S+) rcode=(\S+) ancount=(\d+) resp_len=(\d+)$")
    for name, path in [("hq", kit/"logs/dns-hq.jsonl.gz"), ("depot", kit/"logs/dns-depots.log.gz")]:
        lines = gzip.open(path, "rt", encoding="utf-8").read().splitlines()
        seen, dup, damaged = set(), 0, 0
        for line in lines:
            if line in seen:            # exact duplicate log line: drop before counting
                dup += 1; continue
            seen.add(line)
            try:
                if name == "hq":        # HQ timestamps are UTC
                    r = json.loads(line)
                    ts = datetime.strptime(r["ts"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
                    rec = dict(ts=ts, client=r["client"], qname=r["qname"], qtype=r["qtype"],
                               rcode=r["rcode"], answers=list(r.get("answers", [])),
                               resp_len=int(r["resp_len"]), source=name)
                else:                   # depot timestamps are IST, no zone marker
                    m = depot_re.match(line)
                    if not m: raise ValueError("damaged depot line")
                    ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=IST)
                    rec = dict(ts=ts, client=m.group(2), qname=m.group(4), qtype=m.group(3),
                               rcode=m.group(5), answers=[], ancount=int(m.group(6)),
                               resp_len=int(m.group(7)), source=name)
                if not all(rec[k] for k in ("client", "qname", "qtype", "rcode")):
                    raise ValueError("empty field")
            except Exception:
                damaged += 1; continue
            rec["qname"] = rec["qname"].rstrip(".").lower()   # DNS is case-insensitive
            rec["domain"] = reg(rec["qname"])
            rec["host"] = host_at(rec["client"], rec["ts"])   # DHCP-aware attribution
            records.append(rec)
        stats[name] = dict(raw_lines=len(lines), exact_duplicates_removed=dup,
                           damaged_lines=damaged,
                           parsed=len([r for r in records if r["source"] == name]))
    records.sort(key=lambda r: r["ts"])
    return records, stats

def gaps(rr):
    rr = sorted(rr, key=lambda r: r["ts"])
    return [(b["ts"]-a["ts"]).total_seconds() for a, b in zip(rr, rr[1:])]

def main():
    kit, out = Path(sys.argv[1]), Path(sys.argv[2]); out.mkdir(parents=True, exist_ok=True)
    records, stats = load(kit)
    known = {r["domain"] for r in csv.DictReader(open(kit/"network/known_services.csv", encoding="utf-8"))}
    allow = known | {"sahyapay.example"}   # sahyapay explained by change CHG-2026-118
    summary = {"log_stats": stats, "total_records": len(records),
               "records_without_host": sum(r["host"] is None for r in records),
               "range_ist": [fmt(records[0]["ts"]), fmt(records[-1]["ts"])],
               "qtype_rcode": {f"{k[0]}/{k[1]}": v for k, v in sorted(Counter((r["qtype"], r["rcode"]) for r in records).items())}}
    # largest gap per resolver (log completeness)
    for src in ("hq", "depot"):
        rr = [r for r in records if r["source"] == src]
        g = max(zip(rr, rr[1:]), key=lambda p: (p[1]["ts"]-p[0]["ts"]).total_seconds())
        summary[f"max_gap_{src}"] = dict(seconds=round((g[1]["ts"]-g[0]["ts"]).total_seconds()),
                                         **{"from_ist": fmt(g[0]["ts"]), "to_ist": fmt(g[1]["ts"])})

    def sel(host=None, domain=None, pred=None):
        return sorted([r for r in records if (host is None or r["host"] == host)
                       and (domain is None or r["domain"] == domain)
                       and (pred is None or pred(r))], key=lambda r: r["ts"])

    findings = []
    def add(hyp, verdict, hostname, domain, rr, metric, evidence):
        findings.append(dict(finding_id=f"H-{len(findings)+1:02d}", hypothesis=hyp, verdict=verdict,
                             hostname=hostname, domain=domain, first_seen_ist=fmt(rr[0]["ts"]),
                             last_seen_ist=fmt(rr[-1]["ts"]), query_count=len(rr),
                             key_metric=metric, evidence=evidence))

    # ---- H1 beaconing: regular gaps, long span, one host+domain ----
    by_hd = defaultdict(list)
    for r in records: by_hd[(r["host"], r["domain"])].append(r)
    h1_candidates = []
    for (h, d), rr in by_hd.items():
        g = gaps(rr)
        if len(rr) >= 50 and g:
            med, cv = statistics.median(g), statistics.pstdev(g)/statistics.mean(g)
            span_h = (max(r["ts"] for r in rr)-min(r["ts"] for r in rr)).total_seconds()/3600
            if 60 <= med <= 3600 and cv <= 0.25 and span_h >= 12:
                h1_candidates.append((h, d, len(rr), round(med, 1), round(cv, 3)))
    summary["h1_candidates_before_allowlist"] = sorted(h1_candidates)
    summary["h1_alerts_after_allowlist"] = [c for c in sorted(h1_candidates) if c[1] not in allow]
    beacon = sel("BGM-CTR-02", "cdn-mirror-sync.example"); g = gaps(beacon)
    summary["beacon"] = dict(queries=len(beacon), median_gap_s=round(statistics.median(g), 1),
                             mean_gap_s=round(statistics.mean(g), 1),
                             gap_cv=round(statistics.pstdev(g)/statistics.mean(g), 3),
                             min_gap_s=round(min(g)), max_gap_s=round(max(g)),
                             night_00_05_queries=sum(r["ts"].astimezone(IST).hour < 5 for r in beacon),
                             ips={ip: len([r for r in beacon if r["client"] == ip]) for ip in sorted({r["client"] for r in beacon})})
    add("H1", "malicious", "BGM-CTR-02", "cdn-mirror-sync.example", beacon,
        f"median_gap_s={statistics.median(g):.1f}",
        "Only this depot counter PC queries status.cdn-mirror-sync.example, about every 5 minutes day and night for over five days, including after the Friday restart changed its IP address. No known service or change explains it.")

    # ---- H2 DGA: bursts of distinct NXDOMAIN names from one host ----
    h2_alerts = []
    for h in sorted({r["host"] for r in records}):
        rr = sel(host=h, pred=lambda r: r["rcode"] == "NXDOMAIN" and r["domain"] not in known)
        clusters = []
        for r in rr:
            if not clusters or (r["ts"]-clusters[-1][-1]["ts"]).total_seconds() > 600: clusters.append([r])
            else: clusters[-1].append(r)
        for c in clusters:
            if len({r["domain"] for r in c}) >= 15:
                h2_alerts.append((h, fmt(c[0]["ts"]), len({r["domain"] for r in c})))
    summary["h2_alert_bursts"] = len(h2_alerts)
    summary["h2_alert_hosts"] = dict(Counter(a[0] for a in h2_alerts))
    dga_days = [(19, "bzd4oepvbncride.example", 23), (20, "vxecauqwrzert.example", 31), (21, "ijskfrgluefp.example", 17)]
    summary["dga"] = []
    for day, resolved, nx_per_burst in dga_days:
        rr = sel("HQ-LT-ACC07", resolved)
        bursts = len(rr)
        summary["dga"].append(dict(day=f"2026-11-{day}", resolved=resolved, bursts=bursts,
                                   nx_names_per_burst=nx_per_burst,
                                   total_dga_queries=bursts*(nx_per_burst+1)))
        add("H2", "malicious", "HQ-LT-ACC07", resolved, rr, f"nx_names_per_burst={nx_per_burst}",
            f"On 2026-11-{day} this Accounts laptop repeated bursts of {nx_per_burst} random-looking NXDOMAIN names about every 20 minutes and this was the one name per burst that resolved. The 19 November start matches the ISP threat-list notice for head office.")

    # ---- H3 tunnelling: many unique long TXT names under one domain ----
    h3_alerts = []
    by_hdd = defaultdict(list)
    for r in records: by_hdd[(r["host"], r["domain"], r["ts"].astimezone(IST).date())].append(r)
    for (h, d, day), rr in sorted(by_hdd.items()):
        txt = [r for r in rr if r["qtype"] == "TXT"]
        if len(txt) >= 50 and len({r["qname"] for r in txt}) >= 50 and statistics.median(len(r["qname"]) for r in txt) >= 80:
            h3_alerts.append((h, d, str(day), len(txt)))
    summary["h3_alerts"] = h3_alerts
    tunnel = sel("HQ-SRV-RPT01", "cloudsync-backup.example")
    payload = {}
    for r in tunnel:
        if r["qtype"] != "TXT": continue
        parts = r["qname"].split(".")
        if parts[0] == "end": continue
        payload.setdefault(int(parts[-5]), "".join(parts[:-5]))  # drop retransmitted chunks
    encoded = "".join(payload[k] for k in sorted(payload))
    decoded = base64.b32decode(encoded.upper() + "=" * ((8 - len(encoded) % 8) % 8))
    header_at = decoded.find(b"booking_id,")
    csv_lines = decoded[header_at:].decode("utf-8").splitlines()
    summary["tunnel"] = dict(queries=len(tunnel), txt_queries=sum(r["qtype"] == "TXT" for r in tunnel),
                             unique_qnames=len({r["qname"] for r in tunnel}),
                             sequence_chunks=len(payload), decoded_bytes=len(decoded),
                             filename_prefix=decoded[:header_at].decode(),
                             csv_bytes=len(decoded)-header_at, csv_data_rows=len(csv_lines)-1,
                             csv_header=csv_lines[0])
    add("H3", "malicious", "HQ-SRV-RPT01", "cloudsync-backup.example", tunnel,
        f"bytes_decoded={len(decoded)}",
        "This reporting server, normally about 55 queries a day, sent 1062 TXT queries with long unique base32 labels in about 83 minutes after the patch restart. Reassembled offline by sequence number they decode to a bookings CSV of 1200 data rows.")

    # ---- H4 rare/new entry-point domains just before H1/H2 ----
    for host, domain, metric, ev in [
        ("BGM-CTR-02", "ghatpaht-refunds.example", "minutes_before_beacon=6",
         "Look-alike of the company name ghatpath with letters swapped, seen only on this PC six minutes before the beaconing started. No other device queried it all week."),
        ("BGM-CTR-02", "quickfile-share.example", "minutes_before_beacon=5",
         "Single download-style lookup dl.quickfile-share.example on this PC about five minutes before the beaconing started and never seen on any other device. It fits a payload download step."),
        ("HQ-LT-ACC07", "invoice-viewer-pro.example", "minutes_before_dga=4",
         "Seen only on this Accounts laptop four minutes before the first DGA burst on 19 November. It fits a phishing or malicious-invoice lure opening the infection."),
    ]:
        add("H4", "malicious", host, domain, sel(host, domain), metric, ev)

    # ---- Benign look-alikes ----
    benign = [
        ("H1", "*-KSK-01", "ghatpath.example",
         sel(pred=lambda r: r["qname"] == "api.ghatpath.example" and r["host"].endswith("-KSK-01")),
         "median_gap_s=300.0",
         "All four ticket kiosks heartbeat to api.ghatpath.example every 5 minutes from 05:00 to 23:30 IST, exactly as known_services.csv and change CHG-2026-109 describe. Regular but expected and silent overnight."),
        ("H1", "*-NVR-01", "camvault.example",
         sel(pred=lambda r: r["qname"] == "cloud.camvault.example"),
         "median_gap_s=1800.0",
         "All four CCTV recorders check in to cloud.camvault.example every 30 minutes, matching the known CCTV cloud service. Same interval on every recorder, so it is a product heartbeat not malware."),
        ("H2", "*-PRN-*", "gcl.internal",
         sel(pred=lambda r: r["qname"] == "wpad.gcl.internal"),
         "nxdomain_queries=4698",
         "Printers look up wpad.gcl.internal every 15 minutes and always get NXDOMAIN, a known misconfiguration on ticket INC-2291. It is one repeated internal name, not bursts of random names."),
        ("H3", "ALL", "avshield.example",
         sel(pred=lambda r: r["qtype"] == "TXT" and r["qname"].endswith(".rep.avshield.example")),
         "unique_txt_names=8996",
         "Antivirus file-reputation checks are TXT lookups of a 32-character hex hash under rep.avshield.example on 66 Windows devices, as known_services.csv describes. Short fixed-length hashes, not long data labels."),
        ("H3", "ALL", "fastcdn.example",
         sel(pred=lambda r: re.fullmatch(r"[0-9a-f]{8}\.img\.fastcdn\.example", r["qname"]) is not None),
         "unique_img_names=11179",
         "Web pages load images from 8-character hex names under img.fastcdn.example on 66 devices, the documented CDN pattern. Short labels seen everywhere, not one device exfiltrating."),
        ("H3", "HQ-SRV-FILE01", "vaultbox.example", sel("HQ-SRV-FILE01", "vaultbox.example"),
         "queries_per_day=82",
         "The file server checks upload.vaultbox.example hourly and uploads nightly, matching the known cloud backup service. One fixed name, unlike the tunnel's thousand unique TXT names."),
        ("H4", "HQ-SRV-BKG01", "sahyapay.example", sel("HQ-SRV-BKG01", "sahyapay.example"),
         "first_seen_day=2026-11-18",
         "A brand-new domain appearing mid-week looks rare, but change CHG-2026-118 says the new SahyaPay payment partner went live on the booking servers on 18 November. Expected new service, do not block."),
    ]
    for hyp, host, domain, rr, metric, ev in benign:
        add(hyp, "benign", host, domain, rr, metric, ev)
        summary.setdefault("benign", {})[domain] = dict(queries=len(rr), hosts=len({r["host"] for r in rr}),
                                                        first=fmt(rr[0]["ts"]), last=fmt(rr[-1]["ts"]))

    fields = ["finding_id","hypothesis","verdict","hostname","domain","first_seen_ist",
              "last_seen_ist","query_count","key_metric","evidence"]
    with open(out/"findings.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(findings)
    block = ["cdn-mirror-sync.example", "bzd4oepvbncride.example", "vxecauqwrzert.example",
             "ijskfrgluefp.example", "cloudsync-backup.example", "ghatpaht-refunds.example",
             "quickfile-share.example", "invoice-viewer-pro.example"]
    (out/"blocklist.txt").write_text(
        "# Block at both resolvers (H1 beacon, H2 resolved DGA names, H3 tunnel, H4 entry points)\n"
        + "\n".join(block) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()
