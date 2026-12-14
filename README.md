# ASN blacklist scanner

Checks the **entire IP space of an autonomous system** against public blocklists in one run, without querying IP by IP. It produces a PDF report and CSVs that sales or support can send to a customer. A second script issues per-IP "clean" certificates through the MxToolbox API for the lists that can only be queried one address at a time.

> Built for an IP reputation audit at a wholesale telecom company. It uses only public data: no internal systems, no credentials in the code.

## How it works

```mermaid
flowchart LR
  A[RIPEstat<br>announced prefixes] --> C[Local match<br>ipaddress]
  B[Spamhaus DROP +<br>FireHOL lists] --> C
  C --> D[PDF report]
  C --> E[resumen_prefijos.csv<br>entradas_listadas.csv]
  C --> F[raw/ downloads<br>for traceability]
```

1. Gets the prefixes announced by the AS from RIPEstat, or reads them from a file.
2. Downloads complete public blocklists: Spamhaus DROP, FireHOL levels 1–3, abusers 30d, blocklist.de, CI Army, ET Compromised, DShield and StopForumSpam.
3. Matches them locally against every prefix: zero per-IP queries, no API key, no quota.
4. Classifies each prefix as clean, partially listed or fully listed, and writes the report.

## Run it

```bash
pip install requests reportlab
python scan_asn_blacklists.py --asn AS64500              # every prefix announced by the AS
python scan_asn_blacklists.py --prefijos prefixes.txt    # your own list
python scan_asn_blacklists.py --asn AS64500 --muestra 3 --incluir-ipv6

# Per-IP certificates (needs a MxToolbox API key)
export MXTOOLBOX_KEY=your-api-key
python mxtoolbox_clean_ips.py ips.txt --muestra 3
```

`AS64500` and the `192.0.2.0/24` ranges are documentation values (RFC 5398 / RFC 5737). Replace them with a real AS.

## Results of the audit

- 102,344 IP addresses audited.
- 88 % of the affected addresses were concentrated in 4 blocks, which turned a vague "we have reputation issues" into a short, actionable list.

## Notes

- **Coverage.** "Clean" means not present in any list downloaded on the report date. DNSBLs that only answer per-IP queries (e.g. Spamhaus ZEN, Barracuda) are covered by the MxToolbox script.
- **Resilience.** Downloads retry, a missing list is reported in the PDF instead of aborting the run, and the MxToolbox script can resume from its own CSV after a quota limit.

## Stack

Python · requests · ipaddress · ReportLab · RIPEstat API · FireHOL · MxToolbox API

---
Built by Marcel Dias with Claude as a development copilot. I'm not a programmer: I automate business processes.
