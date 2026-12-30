# Task 3: Threat Hunt in DNS Logs

Ghatpath Coach Lines Pvt Ltd (fictional) — hunt window Monday 16 to Sunday 22
November 2026, all times IST unless stated. Analysis was offline and local;
no domain or IP from the logs was resolved, pinged, browsed or looked up.

## Summary

Three devices show confirmed malicious DNS behaviour: **BGM-CTR-02** beaconing
every ~5 minutes since 17 Nov, **HQ-LT-ACC07** running DGA bursts on 19–21 Nov
(matching the ISP notice), and **HQ-SRV-RPT01** tunnelling a 1200-row bookings
CSV out over TXT queries on 21 Nov. Each infection has a likely entry-point
domain minutes before it started, except the reporting server, whose initial
access is not visible in DNS. Recommend isolating and re-imaging all three
devices, blocking the eight domains in `blocklist.txt`, and treating the
bookings data as disclosed.

## How the hunt was done

Both resolver logs were cleaned into one table of **120,605 records**: exact
duplicate lines removed, damaged lines set aside, qnames lower-cased with
trailing dots stripped, HQ times converted from UTC to IST (depot times were
already IST), and every query attributed to a hostname via static addresses in
`assets.csv` plus DHCP lease intervals in `dhcp_leases.csv` (0 records left
without a device). Known services from `known_services.csv` and the five
changes in `change_log.csv` were used to explain normal patterns before
anything was called malicious. Full counts and log problems are at the end;
`code/analysis.py` reproduces every number.

## H1 — Beaconing: confirmed on BGM-CTR-02

**Looked for:** one device querying the same unknown domain many times over
many hours, including at night, with almost-equal gaps.
**How:** grouped by (hostname, registered domain); measured query count, span,
median gap and gap variation (coefficient of variation, CV).

| Device | Domain | Queries | First–last (IST) | Median gap | Gap CV |
| --- | --- | ---: | --- | ---: | ---: |
| BGM-CTR-02 | cdn-mirror-sync.example | 1562 | 2026-11-17 14:25:07 – 2026-11-22 23:59:12 | 297.1 s | 0.091 |

The single qname is `status.cdn-mirror-sync.example`, always A/NOERROR, about
every 5 minutes (gaps 255–345 s apart from one restart gap), with 302 queries
between 00:00 and 05:00 — a counter PC has no reason to do this overnight. It
also explains the "very slow since Tuesday" report: 17 Nov 2026 was the
Tuesday. The Friday 20 Nov restart (CHG-2026-121) did **not** remove it: the
largest gap is 645 s across the restart (06:05:10 → 06:15:55 IST), after which
beaconing resumed from the PC's new DHCP address (10.23.0.42 → 10.23.0.57).
Attributing by IP alone would have split this into two devices; lease history
shows both addresses were BGM-CTR-02. No known service or change explains the
domain, and no other device queried it all week.

## H2 — Domain generation (DGA): confirmed on HQ-LT-ACC07

**Looked for:** bursts of many different random-looking NXDOMAIN names from one
device, with one name resolving.
**How:** clustered each host's unknown-domain NXDOMAIN queries (clusters split
on >10 quiet minutes) and counted distinct domains per cluster.

| Day (IST) | Bursts | NXDOMAIN names/burst | Resolved domain | Resolved queries |
| --- | ---: | ---: | --- | ---: |
| 2026-11-19 | 25 | 23 | bzd4oepvbncride.example | 25 |
| 2026-11-20 | 27 | 31 | vxecauqwrzert.example | 27 |
| 2026-11-21 | 13 | 17 | ijskfrgluefp.example | 13 |

Bursts repeat roughly every 20 minutes in working hours (first burst
2026-11-19 10:02:03 IST). Names are 10–16 random-looking characters; in each
burst exactly one name resolves, and that resolved name is queried once per
burst — the classic DGA rendezvous pattern. Total DGA queries: 600 + 864 + 234
= 1698. The laptop's DHCP address changed each day (10.10.1.37 → 10.10.1.112 →
10.10.1.64), which lease history resolves to the same HQ-LT-ACC07. This is a
head-office device first contacting a resolved DGA domain on 19 November,
matching the ISP threat-list notice. Notably, CHG-2026-119 re-imaged the other
Accounts laptops (ACC01–ACC03) on 19 Nov; ACC07 was booked for the following
week and is the one that is infected. Activity stops after 13:55 on 21 Nov and
the laptop does not appear at all on 22 Nov (weekend or switched off — DNS
cannot tell which).

## H3 — DNS tunnelling: confirmed on HQ-SRV-RPT01

**Looked for:** very long random labels, many unique sub-names under one
domain, TXT queries, from a device that normally asks for few names.
**How:** aggregated TXT volume, unique qnames and qname length per
(host, domain, day).

HQ-SRV-RPT01 normally makes about 55 queries a day (44–60 on other days, all
A records to internal/time/update names). On 21 Nov it made 1131 queries, of
which **1063 were to `cloudsync-backup.example`** between 01:11:41 and
02:35:17 IST: one A lookup, then 1062 TXT queries with 1040 unique qnames,
median length 151 characters, each answer simply `"ok"`. The names have the
form `<base32>.<base32>.<sequence>.k7q2.t.cloudsync-backup.example`. Sorting
the 1039 sequence chunks (00000–01038, dropping 22 retransmitted duplicates
and the final `end` marker) and base32-decoding offline gives **72,677 bytes**:
a 20-byte filename prefix `bookings_nov2026.csv` followed by a 72,657-byte CSV
with header `booking_id,travel_date,route,coach,seat,fare_inr,channel,passenger_ref`
and **1200 data rows** of November 2026 bookings. Per the rules of engagement
the decoded content is described, not reproduced, and was not saved as a file.
The tunnel started about 13 minutes after the server patch window ended
(CHG-2026-123, restarted by 00:58 IST); whether the restart triggered dormant
malware or the timing is coincidence cannot be decided from DNS alone, and no
entry-point domain for this server appears in the week.

## H4 — Rare and new domains: entry points found

**Looked for:** domains only one device queried all week, especially
look-alikes of the company name or visits just before strange behaviour.
**How:** listed single-host domains and checked what each compromised device
queried in the minutes before its H1/H2 pattern began.

| Device | Domain | When (IST) | Queries | Why it matters |
| --- | --- | --- | ---: | --- |
| BGM-CTR-02 | ghatpaht-refunds.example | 2026-11-17 14:18:52 | 2 | Look-alike of `ghatpath` (letters swapped) with a refunds lure; ~6 min before beaconing |
| BGM-CTR-02 | quickfile-share.example | 2026-11-17 14:20:31 | 1 | `dl.` download-style lookup ~5 min before beaconing; never seen elsewhere |
| HQ-LT-ACC07 | invoice-viewer-pro.example | 2026-11-19 09:58:14 | 2 | Invoice-themed domain ~4 min before the first DGA burst; never seen elsewhere |

The sequence on BGM-CTR-02 (look-alike refunds page → file-download lookup →
beaconing five minutes later) and on HQ-LT-ACC07 (invoice viewer → DGA four
minutes later) fits a phishing/download infection chain. DNS alone cannot
prove what was downloaded or clicked, so these are assessed as the likely
entry points, not certainties. The other notable new domain, `sahyapay.example`
from 18 Nov, is benign: change CHG-2026-118 put the new payment partner live
on the booking servers that day.

## Timelines (IST)

**BGM-CTR-02 (Belagavi ticket counter PC)**
- 2026-11-17 14:18:52 — `ghatpaht-refunds.example` (look-alike), then
  14:20:31 `dl.quickfile-share.example`.
- 2026-11-17 14:25:07 — beaconing to `status.cdn-mirror-sync.example` begins,
  ~every 5 minutes, day and night.
- 2026-11-20 06:05–06:15 — restart (CHG-2026-121); IP changes
  10.23.0.42 → 10.23.0.57; beaconing resumes and continues to the end of the
  log window (2026-11-22 23:59:12), 1562 queries in total.

**HQ-LT-ACC07 (Accounts laptop, head office)**
- 2026-11-19 09:58:14 — `invoice-viewer-pro.example` (2 queries).
- 2026-11-19 10:02:03 — first DGA burst; 25 bursts that day, resolved domain
  `bzd4oepvbncride.example`. Matches the ISP notice dated 19 November.
- 2026-11-20 09:49–18:28 — 27 bursts, resolved `vxecauqwrzert.example`.
- 2026-11-21 09:53–13:55 — 13 bursts, resolved `ijskfrgluefp.example`, then
  silence; no queries at all on 22 Nov.

**HQ-SRV-RPT01 (reporting server, head office)**
- 16–20 Nov — normal baseline, ~55 A queries/day, no unknown domains.
- 2026-11-21 00:30–00:58 — monthly patching and restart (CHG-2026-123).
- 2026-11-21 01:11:41 — A lookup of `cloudsync-backup.example`;
  01:12:03–02:35:17 — 1062 TXT tunnel queries carrying the bookings CSV out.
- 2026-11-22 — back to baseline (44 queries); no further tunnel traffic in the
  window, which does not prove the malware is gone.

## What data left the network

From **HQ-SRV-RPT01**, between **01:12 and 02:35 IST on 21 Nov 2026**,
approximately **72.7 KB** left inside DNS TXT query names to
`cloudsync-backup.example`: a file named `bookings_nov2026.csv` containing
1200 November 2026 booking rows (booking ID, travel date, route, coach, seat,
fare, channel and a passenger reference). That is customer booking data and
should be treated as disclosed. For the beaconing and DGA devices, DNS shows
only the contact pattern (query names are fixed or random), so any data
exchanged over the follow-on connections is not visible in these logs.

## Benign look-alikes ruled out

| Pattern | Looks like | Why it is benign |
| --- | --- | --- |
| Kiosks → `api.ghatpath.example` every 300 s, 6216 queries | H1 beaconing | Documented kiosk heartbeat (known services + CHG-2026-109 moved it to 5 minutes); all 4 kiosks, silent 23:30–05:00 |
| CCTV recorders → `cloud.camvault.example` every 30 min, 1344 queries | H1 beaconing | Known CCTV cloud check-in; identical interval on all 4 recorders |
| Printers → `wpad.gcl.internal` NXDOMAIN every 15 min, 4698 queries | H2 NXDOMAIN flood | Known misconfiguration, ticket INC-2291; one repeated internal name, not random bursts |
| TXT `<32-hex>.rep.avshield.example`, 8996 unique names, 66 devices | H3 tunnelling | Documented antivirus file-reputation checks; fixed short hash labels everywhere |
| `<8-hex>.img.fastcdn.example`, 11179 unique names, 66 devices | H3/H4 random names | Documented CDN image hosts; short labels seen on all browsers |
| HQ-SRV-FILE01 → `upload.vaultbox.example`, 574 queries | H3 backup-like exfiltration | Known cloud backup: hourly check plus nightly upload, one fixed name |
| `api.sahyapay.example` appearing 18 Nov on booking servers | H4 rare/new domain | Change CHG-2026-118: new payment partner went live that day |

## Problems in the logs and how they were handled

- **Time zones differ:** HQ log timestamps are UTC, depot log timestamps are
  IST with no marker, DHCP leases are UTC. Everything was converted to
  timezone-aware datetimes and reported in IST; treating depot times as UTC
  would have shifted depot events by 5.5 hours and broken the BGM-CTR-02
  timeline.
- **Exact duplicates:** the depot log contained 57 exact duplicate lines
  (each repeated once); they were removed before any counting, as the brief
  requires. The HQ log had none.
- **Damaged lines:** 3 truncated HQ JSON lines (18 Nov) and 2 depot lines
  (one missing fields, one with empty qtype/qname) could not be parsed and
  were set aside and counted, not guessed at.
- **Name formatting:** depot qnames vary in case and sometimes carry a
  trailing dot; names were lower-cased and stripped before counting, since
  DNS is case-insensitive.
- **A gap in the HQ log:** no HQ queries at all between 01:59:48 and 02:25:29
  IST on 20 Nov (25 min 41 s), far longer than any other gap (depot maximum
  gap 7 min 6 s). This looks like a resolver/logging outage; absence of HQ
  activity in that window should not be treated as evidence. It does not
  overlap the confirmed malicious windows.
- **IP addresses move:** DHCP addresses were reused across devices and days
  (e.g. BGM-CTR-02 changed address at its restart; HQ-LT-ACC07 had a different
  address each DGA day). All attribution used lease intervals, so activity
  follows the device, not the address.
- **Asymmetric detail:** depot logs record only answer counts, HQ logs record
  answers; no SERVFAIL responses appear in the cleaned data despite the
  format allowing them.

## Recommendations

**Now**
1. Isolate BGM-CTR-02, HQ-LT-ACC07 and HQ-SRV-RPT01 from the network,
   preserve them for investigation, then re-image/rebuild from known-good
   media; a restart demonstrably does not clear the beacon.
2. Block the eight domains in `blocklist.txt` at both resolvers and alert on
   any further query for them (a query after blocking means another device is
   infected). Do not block `sahyapay.example` or any known-service domain.
3. Treat the 1200-row bookings file as disclosed: assess notification duties,
   rotate credentials the reporting server could access, and review what else
   that server can reach.
4. Hunt the rest of the estate with the three rules in `detections.md`,
   including logs before 16 Nov if available, and check whether the
   look-alike/invoice lures reached other staff by email.
5. Bring HQ-LT-ACC07's re-image forward and confirm why it missed the
   19 Nov Accounts laptop refresh.

**For the next hunt**
6. Log a time-zone marker (or UTC) on the depot resolver, log answers there
   too, and monitor resolver log gaps as an alertable event.
7. Keep DHCP lease history at least as long as DNS logs; without it this hunt
   would have misattributed two of the three devices.
8. Run the H1/H2/H3 detections daily, restrict or closely monitor outbound
   TXT queries from servers, and maintain the known-services list through
   change control so new services like SahyaPay are allow-listed on day one.
9. Put endpoint protection on counter PCs, laptops and servers; DNS was the
   only telemetry available here, and it cannot show what the beacon or DGA
   connections carried.
