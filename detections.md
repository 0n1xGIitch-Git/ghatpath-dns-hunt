# Detection rules for DNS threat hunt (Ghatpath Coach Lines)

All three rules use network/known_services.csv as an allow-list (both the
registered domain and the full qname). They drop exact duplicate log lines
before counting, and drop damaged lines. All rules run hourly on a rolling 24h
window ending at "now".

## H1 - Beaconing

Logic. For each (hostname, registered_domain) pair not on the allow-list, count
queries in the last 24h. If >= 100 queries, compute inter-query gaps (sorted
timestamps, differences in seconds), take the median. If median is between 180
and 420 seconds (3-7 minutes) and at least 10% of the queries fall in 22:00-06:00
IST, fire an alert.

Thresholds. min_queries=100 per 24h, median_gap_s in [180,420],
night_fraction >= 0.10, allow-list = known_services.csv.

Alerts this week: 1 alert, on BGM-CTR-02 / cdn-mirror-sync.example. 0 false
alarms (kiosk heartbeat to api.ghatpath.example has ~300s median gap but is
allow-listed; camvault is ~1798s, outside the band).

Pseudo-code:
  for (host, dom) in not_allowlisted():
      qs = queries(host, dom, last_24h)
      if len(qs) < 100: continue
      gaps = [(qs[i+1]-qs[i]).total_seconds() for i in range(len(qs)-1)]
      med = median(gaps)
      night = fraction(qs, hour in 22..6 IST)
      if 180 <= med <= 420 and night >= 0.10:
          alert(host, dom, median_gap_s=med)

## H2 - Domain Generation Algorithm (DGA)

Logic. For each hostname, take NXDOMAIN responses in a 1-hour window. Filter to
those where the first label is >= 10 chars and Shannon entropy >= 3.0 bits/char.
If >= 10 such queries with >= 5 unique names, fire an alert.

Thresholds. min_nx_high_entropy=10 in 1h, min_unique_names=5, label_len >= 10,
shannon_entropy >= 3.0.

Alerts this week: 3 alerts, all on HQ-LT-ACC07 (19, 20, 21 Nov). 0 false alarms
(other hosts have 1-2 high-entropy NXDOMAIN total; wpad is one name only and
allow-listed).

Pseudo-code:
  for host in hostnames:
      for (hour, rows) in nxdomain_by_hour(host):
          names = {normalise(r.qname) for r in rows
                   if len(first_label(r.qname)) >= 10
                      and entropy(first_label(r.qname)) >= 3.0}
          if len(names) >= 5 and len(rows) >= 10:
              alert(host, hour, nx_names_per_burst=len(names))

## H3 - DNS tunnelling

Logic. For each (hostname, registered_domain) pair not on the allow-list, take
TXT queries in a 1-hour window. If >= 50 TXT queries, avg first-label length >=
30 chars, and unique subdomains >= 40, fire an alert.

Thresholds. min_txt=50 in 1h, avg_label_len >= 30, min_unique_subdomains=40.

Alerts this week: 1 alert, on HQ-SRV-RPT01 / cloudsync-backup.example (1062 TXT
in 83 min, avg label 55.9, 1040 unique subdomains). 0 false alarms (avshield TXT
is 32-char hex but allow-listed).

Pseudo-code:
  for (host, dom) in not_allowlisted():
      txt = txt_queries(host, dom, last_1h)
      if len(txt) < 50: continue
      labels = [first_label(r.qname) for r in txt]
      avg_len = sum(len(l) for l in labels) / len(labels)
      uniq = len(set(r.qname for r in txt))
      if avg_len >= 30 and uniq >= 40:
          alert(host, dom, bytes_decoded=sum(len(l) for l in labels))
