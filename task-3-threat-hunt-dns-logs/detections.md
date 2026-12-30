# Detection rules — DNS threat hunt, 16–22 November 2026

All three rules run daily on the previous 24 hours (H1 also evaluated over the
full week below, because beaconing is a multi-day pattern). Every rule first
normalises qnames (lower-case, strip trailing dot), removes exact duplicate
log lines, converts times to IST, and attributes each query to a hostname using
static addresses plus DHCP lease intervals — never to a bare IP. The shared
allow-list is `known_services.csv` plus change-log-approved new services
(currently `sahyapay.example`, CHG-2026-118). Allow-listing is by registered
domain **and** expected behaviour, so a known domain behaving abnormally can
still be investigated manually.

## Rule 1 (H1) — Regular-interval beaconing to an unknown domain

**Logic.** For each (hostname, registered domain) pair, count queries, measure
the gaps between consecutive queries, and alert when the rhythm is machine-like
over a long span, including overnight.

**Thresholds.**
- at least 50 queries in the window;
- span at least 12 hours;
- median gap between 60 and 3600 seconds;
- coefficient of variation of gaps (std-dev / mean) at most 0.25 — regular,
  but allowing the small jitter malware adds to avoid exact intervals;
- domain not on the allow-list.

**Pseudo-code.**
```python
for (host, domain), queries in group_by(records, ["host", "domain"]):
    if domain in allow_list: continue
    gaps = diff(sorted(q.ts for q in queries))
    if len(queries) >= 50 and span_hours(queries) >= 12 \
       and 60 <= median(gaps) <= 3600 \
       and pstdev(gaps) / mean(gaps) <= 0.25:
        alert(host, domain, len(queries), median(gaps))
```

**Result on this week's data.** Before the allow-list, 12 host–domain pairs
matched: the real beacon plus 4 CCTV recorders (`camvault.example`, 30-minute
check-ins) and 7 printers (`gcl.internal`, 15-minute `wpad` lookups). After
the allow-list: **1 alert, 0 false alarms** — `BGM-CTR-02` →
`cdn-mirror-sync.example`, 1562 queries, median gap 297.1 s, CV 0.091.
Note the ticket-kiosk heartbeat (exactly 300 s, 05:00–23:30) did not match
because the overnight silence inflates its gap variation; it is allow-listed
anyway, and a future variant should test daytime-only windows separately.

## Rule 2 (H2) — Bursts of distinct NXDOMAIN names (DGA)

**Logic.** Malware with a domain-generation algorithm tries many random names
in a short burst; almost all return NXDOMAIN and occasionally one resolves.
Group each host's NXDOMAIN queries (unknown domains only) into clusters
separated by more than 10 quiet minutes and count distinct registered domains
per cluster.

**Thresholds.**
- at least 15 distinct NXDOMAIN registered domains in one cluster;
- domains not on the allow-list (this removes the printers' repeated
  `wpad.gcl.internal`, which is also only one distinct name, so it cannot
  reach the distinct-name threshold anyway).

**Pseudo-code.**
```python
for host in hosts:
    nx = [q for q in records if q.host == host and q.rcode == "NXDOMAIN"
          and q.domain not in allow_list]
    for cluster in split_on_gap(nx, seconds=600):
        if len({q.domain for q in cluster}) >= 15:
            alert(host, cluster[0].ts, len({q.domain for q in cluster}))
            # also report any same-host NOERROR random-looking domain in the burst
```

**Result on this week's data.** **65 alerts, all on `HQ-LT-ACC07`, 0 false
alarms** — 25 bursts on 19 Nov (23 NXDOMAIN names each), 27 on 20 Nov (31
each) and 13 on 21 Nov (17 each), roughly every 20 minutes in working hours.
Ordinary typing mistakes elsewhere produced at most a handful of NXDOMAINs per
device all week, far below the threshold. For triage, pair each alert with the
one random-looking domain that resolved in the same burst; those three domains
are on the blocklist.

## Rule 3 (H3) — DNS tunnelling / exfiltration in TXT names

**Logic.** Data hidden in query names needs many unique, long labels under one
domain, usually with TXT queries so answers can carry instructions back.
Aggregate per (hostname, registered domain, day).

**Thresholds.**
- at least 50 TXT queries in a day;
- at least 50 unique qnames;
- median qname length at least 80 characters;
- domain not on the allow-list.

**Pseudo-code.**
```python
for (host, domain, day), queries in group_by(records, ["host", "domain", "day_ist"]):
    txt = [q for q in queries if q.qtype == "TXT"]
    if domain in allow_list: continue
    if len(txt) >= 50 and len({q.qname for q in txt}) >= 50 \
       and median(len(q.qname) for q in txt) >= 80:
        alert(host, domain, day, len(txt))
```

**Result on this week's data.** **1 alert, 0 false alarms** —
`HQ-SRV-RPT01` → `cloudsync-backup.example` on 21 Nov: 1062 TXT queries,
1040 unique TXT qnames, median qname length 151 characters. The antivirus
reputation service also makes many unique TXT lookups, but its names are a
fixed 32-character hash (53 characters total) on 66 devices and it is
allow-listed, so the length threshold separates it cleanly. A lower
"watch" threshold (20 long TXT names/day) is worth adding for slower tunnels,
with the antivirus pattern explicitly excluded by label length and suffix.
