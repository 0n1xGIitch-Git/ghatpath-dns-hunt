# Task 3: Threat Hunt in DNS Logs - Ghatpath Coach Lines

## Summary (5 lines)

1. Confirmed compromise on three devices: BGM-CTR-02 (beaconing), HQ-LT-ACC07 (DGA), HQ-SRV-RPT01 (DNS tunnelling / exfiltration).
2. HQ-SRV-RPT01 exfiltrated bookings_nov2026.csv (72,610 bytes, ~1,199 rows) via DNS TXT to cloudsync-backup.example on 21 Nov 01:12-02:35 IST.
3. BGM-CTR-02 has been beaconing to cdn-mirror-sync.example every ~5 minutes since 17 Nov 14:25 IST - matches the "very slow since Tuesday" depot report (CHG-2026-121).
4. HQ-LT-ACC07 generated DGA bursts on 19-21 Nov, resolving one random domain each day.
5. Immediate actions: block the 5 domains, isolate and re-image the three devices, reset credentials, escalate exfiltration to the security lead.

## H1 - Beaconing

Looked for. One device querying the same domain many times over many hours
(including at night), with near-equal inter-query gaps.

Found - CONFIRMED. Device BGM-CTR-02 queries cdn-mirror-sync.example 1,564 times
between 17 Nov 14:25:07 IST and 22 Nov 23:59:12 IST. Median gap 297.1s (~5 min),
mean 298.4s. 510/1564 (33%) between 22:00 and 06:00 IST. qtype A only, all NOERROR.

Why trusted. cdn-mirror-sync.example is not in known_services.csv. BGM-CTR-02 was
reported "very slow since Tuesday" (17 Nov) - same day beacon starts. Restarted on
20 Nov (CHG-2026-121), beacon continues.

## H2 - Domain Generation Algorithm (DGA)

Looked for. One device making bursts of NXDOMAIN queries to random-looking names,
with one resolving per burst.

Found - CONFIRMED. HQ-LT-ACC07 generated three daily DGA bursts:
- 19 Nov: 575 NXDOMAIN, 23 unique random names, resolved bzd4oepvbncride.example (25 queries), 10:02:03 - 18:01:50 IST
- 20 Nov: 838 NXDOMAIN, 32 unique random names, resolved vxecauqwrzert.example (27 queries), 09:49:00 - 18:28:19 IST
- 21 Nov: 221 NXDOMAIN, 17 unique random names, resolved ijskfrgluefp.example (13 queries), 09:53:48 - 13:55:35 IST

Random names are 10-19 chars, Shannon entropy > 3.0 bits/char. Each burst resolves
exactly one domain per day.

Why trusted. CHG-2026-119 re-images Accounts laptops but explicitly notes
"HQ-LT-ACC07 is booked for next week" - missed in November image rollout.

## H3 - DNS tunnelling

Looked for. Long random-looking subdomain labels, many unique subdomains under one
parent domain, TXT queries, high volume.

Found - CONFIRMED. HQ-SRV-RPT01 sent 1,062 TXT queries to cloudsync-backup.example
between 21 Nov 01:12:03 and 02:35:17 IST (83 min). Avg label 55.9 chars, entropy
4.36, 1,040 unique subdomains. One A query at 01:11:41 and end marker end.01038 at
02:35:17.

Decoded. Base32 gives 72,610 bytes of bookings_nov2026.csv:
- Header: booking_id,travel_date,route,coach,seat,fare_inr,channel,passenger_ref
- ~1,199 data rows (first: GB-2611001,2026-11-02,KLP-BGM,GC-120,L6,990,callcentre,P-348759)
- Window: 01:12:03 - 02:35:17 IST, 21 Nov 2026

Exfiltration started 11 minutes after the monthly patch window closed
(CHG-2026-123, 00:30-01:00 IST).

## H4 - Rare and new domains

Result - NOT FOUND (as separate compromise). No look-alike of ghatpath was
queried. Rare domains either belong to H1/H2/H3 or are benign.

## Benign look-alikes ruled out

1. api.ghatpath.example heartbeat - all 8 kiosks every 5 min (12,252 total). CHG-2026-109 moved interval 10->5 min.
2. wpad.gcl.internal NXDOMAIN - printers every 15 min (4,700 total). Known misconfiguration INC-2291.
3. avshield.example TXT - 32-char hex hash.rep.avshield.example (9,002 total). Allow-listed.
4. camvault.example - CCTV every 30 min (BGM-NVR-01: 364 queries, median gap 1,798s).
5. fastcdn.example hex subdomains - CDN images (17,483 total). Allow-listed.
6. jobsbatmya360.example - 66 different devices (~100 each). Normal job-site browsing.
7. sahyapay.example - new payment partner (CHG-2026-118), 744 queries across HQ-SRV-BKG01/02.

## Compromised device timelines (IST)

BGM-CTR-02 (beaconing):
- 17 Nov 14:25:07 - first query to cdn-mirror-sync.example
- 17 Nov onwards - every ~5 min, 33% at night
- 20 Nov 06:10 - depot restart (CHG-2026-121) - beacon continues
- 22 Nov 23:59:12 - last query before export

HQ-LT-ACC07 (DGA):
- 19 Nov 10:02 - 18:01 - burst 1 (575 NXDOMAIN, resolved bzd4oepvbncride.example)
- 20 Nov 09:49 - 18:28 - burst 2 (838 NXDOMAIN, resolved vxecauqwrzert.example)
- 21 Nov 09:53 - 13:55 - burst 3 (221 NXDOMAIN, resolved ijskfrgluefp.example)

HQ-SRV-RPT01 (exfiltration):
- 21 Nov 01:11:41 - A query cloudsync-backup.example (control)
- 21 Nov 01:12:03 - first TXT chunk
- 21 Nov 02:35:17 - end.01038 marker, complete

## What data left the network

- From: HQ-SRV-RPT01
- When: 21 Nov 2026, 01:12:03 - 02:35:17 IST (83 min)
- Size: 72,610 bytes decoded (1,062 TXT queries, base32)
- Type: bookings CSV (booking_id, travel_date, route, coach, seat, fare_inr, channel, passenger_ref), ~1,199 rows
- Method: DNS TXT tunnelling to cloudsync-backup.example

## Log problems and handling

- Damaged lines HQ: 3 (dropped, counted)
- Damaged lines depots: 2 (dropped, counted)
- Exact duplicate lines: 57 (deduplicated, 120,662 -> 120,605)
- Timezone difference: HQ=UTC, depots=IST; attached timezone-aware before comparisons
- Unmapped IPs: 0 (host_at() resolved all via static + DHCP leases)
- One A query in H3: 01:11:41 control query, not chunk
- End marker: end.01038 at 02:35:17, end-of-transfer signal

## Recommendations

Now (today):
1. Block the 5 domains from blocklist.txt at both resolvers.
2. Isolate and re-image BGM-CTR-02, HQ-LT-ACC07, HQ-SRV-RPT01.
3. Reset credentials for accounts that logged into those devices.
4. Escalate HQ-SRV-RPT01 exfiltration to security lead as a data breach.
5. Keep all logs. Do not contact any outside party.

This week:
6. Check server logs on HQ-SRV-RPT01 around 21 Nov 00:30-01:12 IST.
7. Add endpoint protection to depot counter PCs and HQ servers.
8. Push November laptop image to HQ-LT-ACC07 (overdue per CHG-2026-119).

Longer-term:
9. Add the 3 detection rules from detections.md to hourly monitoring.
10. Close INC-2291 (wpad NXDOMAIN noise).
11. Restrict outbound DNS TXT for internal servers that don't need it.
12. Centralise qname + answer + response-length logging.
