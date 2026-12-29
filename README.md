# Task 3: Threat Hunt in DNS Logs — Ghatpath Coach Lines

## Deliverables

- `findings.csv` — 10 findings (5 malicious, 5 benign); 3 compromised devices, 5 malicious domains
- `blocklist.txt` — 5 confirmed malicious registered domains
- `detections.md` — 3 detection rules (H1, H2, H3) with thresholds, pseudo-code and alert counts
- `HUNT-REPORT.md` — full report (summary, H1-H4 analysis, timelines, exfiltration details, recommendations)

## Verification

`python3 tools/check_hunt.py findings.csv blocklist.txt` output:

    18 PASS, 0 FAIL

`python3 starter/test_dnshunt.py -v` output:

    Ran 8 tests ... OK

## Quick summary

Three devices compromised:
1. **BGM-CTR-02** — beaconing to `cdn-mirror-sync.example` every ~5 min since 17 Nov 14:25 IST
2. **HQ-LT-ACC07** — DGA bursts on 19-21 Nov, resolving one random domain per day
3. **HQ-SRV-RPT01** — DNS TXT tunnelling exfiltrating `bookings_nov2026.csv` (72,610 bytes, ~1,199 rows) on 21 Nov 01:12-02:35 IST

Immediate actions: block 5 domains, isolate/re-image the 3 devices, reset credentials, escalate exfiltration to security lead.
