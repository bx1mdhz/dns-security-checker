# DNS Security Checker v1

Check your **own** domain's DNS security: which records are present (A,
AAAA, MX, NS, TXT, CAA), SPF record (present, valid syntax, `-all` vs
`~all`, lookup count), DKIM selector check (default selectors: `default`,
`google`, `selector1`, `selector2`), DMARC record and policy
(`p=none` / `quarantine` / `reject`), DNSSEC (DS / DNSKEY) and common
misconfigurations (no MX, too many SPF lookups, missing DMARC). Every
check comes with a score out of 100 and a fix written in simple English.

> ⚠️ **Legal warning — read this first.**
> Only check domains **you own** or have **written permission** to test.
> This tool only reads public DNS records (passive lookups) — it contains
> no exploit code, no attack features, and never touches a remote system
> beyond a normal DNS query. All demo data uses a fake domain
> (`demo-example.com`) and fake record values.

## What it checks (100 points)

| Check | Points | Rule |
|---|---|---|
| A record | 5 | Domain has an IPv4 address |
| AAAA record (IPv6) | 5 | Domain has an IPv6 address |
| MX record | 10 | Domain can receive email |
| NS records | 5 | At least 2 name servers |
| SPF present | 10 | An SPF TXT record exists |
| SPF syntax | 5 | Exactly one SPF record, valid format |
| SPF ending | 5 | `-all` (full) beats `~all` (partial); `+all` is dangerous |
| SPF lookups | 5 | 10 DNS lookups or fewer (RFC 7208 limit) |
| DKIM signing | 15 | A DKIM key found for a tried selector |
| DMARC present | 10 | A DMARC record exists at `_dmarc.` |
| DMARC policy | 10 | `p=reject` (full) beats `quarantine`, beats `none` |
| DNSSEC | 10 | DS record present (DNSKEY only = half set up) |
| CAA record | 5 | Only listed CAs may issue certificates |

Score 90+ = A, 80+ = B, 70+ = C, 60+ = D, below 60 = F.

## Run it

```bash
cd dns-security-checker
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

Type a domain and click **Check DNS security**, or click **Try the demo
domain** to see a check of the bundled fake records. Past checks are
listed on the page; open one to read its fixes or download its Markdown
report.

## CLI

```bash
python dns_tool.py check hjwmedia.com
python dns_tool.py check --demo
python dns_tool.py check --records-json demo_data/sample_records.json
python dns_tool.py report --output report.md
python dns_tool.py report --id 1 --output report.md
python dns_tool.py history
python dns_tool.py stats
```

`--records-json` takes a JSON file with `{"domain": ..., "records": {...}}`
in the same format as `demo_data/sample_records.json` — useful for
offline checks with no network.

Without `dnspython` installed, live lookups fall back to `socket`
(A/AAAA only) and the other records are reported as not found.

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (check form, demo button, history, report download) |
| `dns_tool.py` | Command-line interface |
| `dns_checker.py` | Record scoring (`analyze_records`), live lookup (`lookup_records`), demo data, Markdown report |
| `db.py` | SQLite check store (`dns_checks.db`) |
| `demo_data/sample_records.json` | Bundled fake DNS records for the demo domain |
| `templates/`, `static/` | Web UI (dark theme) |
| `tests/test_dns_checker.py` | Unit tests (pytest, offline) |

## Test it

```bash
pip install -r requirements-dev.txt
pytest -q
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
