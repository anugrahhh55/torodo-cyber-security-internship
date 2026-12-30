# Task 3: Threat Hunt in DNS Logs

Deliverables for the Torodo Cyber Security internship, Task 3 (full version).
Analysis was done offline on the kit files only; no domain or IP address from
the logs was resolved, pinged, browsed or looked up, and the decoded tunnel
content is described in the report, not saved as a file.

## Contents

- `HUNT-REPORT.md` — summary, one section per hypothesis (H1 beaconing,
  H2 DGA, H3 tunnelling, H4 rare/new domains), IST timelines, data-loss
  assessment, benign look-alikes, log problems and recommendations.
- `findings.csv` — 15 findings (8 malicious, 7 benign) in the brief's format.
- `blocklist.txt` — 8 registered domains to block at both resolvers.
- `detections.md` — daily detection rules for H1, H2 and H3 with alert and
  false-alarm counts on this week's data.
- `code/analysis.py` — reproducible analysis (standard library only).
- `code/dnshunt.py` — the starter helper module with its three TODOs completed
  (depot parser with IST handling, qname normaliser, DHCP-aware host lookup).

## How to run

From a fresh copy of the kit (the folder containing `logs/` and `network/`):

```bash
python3 code/analysis.py /path/to/torodo-cyber-security-task-3 ./out
```

This regenerates `findings.csv` and `blocklist.txt` in `./out` and prints a
JSON summary of every number used in the report (log cleaning counts, beacon
statistics, DGA bursts, tunnel size/rows, benign pattern counts, detection
alert counts). It never writes the decoded tunnel content.

To verify the helper module and the output format, run from the kit folder
with `code/dnshunt.py` copied over `starter/dnshunt.py`:

```bash
python3 starter/test_dnshunt.py -v
python3 tools/check_hunt.py findings.csv blocklist.txt
```

## Verification output (this run)

Starter tests: **8 tests, OK** (4 provided tests + depot parser, damaged-line,
normaliser and host-lookup tests).

Format checker: **18 PASS, 0 FAIL** — header exact, every hypothesis present,
7 benign rows, hostnames valid, domains registered, times inside the hunt
window, blocklist has 8 domains, no known-vendor domain blocked, every
blocked domain appears in the logs.
