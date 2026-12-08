#!/usr/bin/env python3
"""DNS Security Checker — core checker module.

Defensive / legal only. Only check domains you own or have written
permission to test. This tool only reads public DNS records (passive
lookups) — it contains no exploit code and never attacks anything.

The core scoring function, analyze_records(), takes record data as input
so it is fully deterministic and testable offline. The live lookup
function, lookup_records(), wraps it with real DNS queries.
"""
import json
import re
import socket
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).parent

DEFAULT_DKIM_SELECTORS = ["default", "google", "selector1", "selector2"]

SPF_MAX_LOOKUPS = 10


def _count_spf_lookups(record):
    """Count DNS lookups an SPF record needs (RFC 7208, section 10.1).

    Each include:, redirect=, exists:, a, mx and ptr mechanism costs one
    lookup. Tokens are split on whitespace so nothing is double-counted
    or skipped.
    """
    count = 0
    for token in record.split():
        t = token.lower()
        if (t.startswith("include:") or t.startswith("redirect=")
                or t.startswith("exists:")):
            count += 1
        elif (t in ("a", "mx", "ptr") or t.startswith(("a:", "a/",
                                                       "mx:", "mx/",
                                                       "ptr:", "ptr/"))):
            count += 1
    return count


def grade_for(score):
    """Letter grade for a 0-100 score."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _check(check_id, name, status, points, max_points, detail, fix=None):
    return {"id": check_id, "name": name, "status": status,
            "points": points, "max_points": max_points,
            "detail": detail, "fix": fix or ""}


def _find_spf(txt_records):
    """Return the list of TXT records that look like SPF records."""
    return [t for t in txt_records
            if t.strip().lower().startswith("v=spf1")]


def _parse_spf(spf_record):
    """Parse an SPF record: validity, 'all' mechanism, lookup count."""
    record = spf_record.strip()
    issues = []
    if not record.lower().startswith("v=spf1"):
        issues.append("SPF record does not start with 'v=spf1'.")
    # An 'all' mechanism must be present and be the last mechanism.
    all_match = re.search(r"(^|\s)([+\-~?])?all(\s|$)", record,
                          re.IGNORECASE)
    all_mech = None
    if all_match:
        all_mech = (all_match.group(2) or "+") + "all"
    else:
        issues.append("SPF record has no 'all' mechanism at the end.")
    lookups = _count_spf_lookups(record)
    if lookups > SPF_MAX_LOOKUPS:
        issues.append(f"SPF record needs {lookups} DNS lookups — more than "
                      f"the limit of {SPF_MAX_LOOKUPS}. Some mail servers "
                      f"will ignore it.")
    return {"valid": not issues, "issues": issues,
            "all_mechanism": all_mech, "lookups": lookups}


def _parse_dmarc(dmarc_record):
    """Parse a DMARC record: policy and validity."""
    if not dmarc_record:
        return None
    record = dmarc_record.strip()
    policy = None
    m = re.search(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)",
                  record, re.IGNORECASE)
    if m:
        policy = m.group(1).lower()
    valid = record.lower().startswith("v=dmarc1") and policy is not None
    return {"record": record, "policy": policy, "valid": valid}


def analyze_records(domain, records):
    """Score a domain from already-fetched DNS record data.

    records is a dict with optional keys (each a list of strings unless
    noted): A, AAAA, MX, NS, TXT, CAA, DS, DNSKEY, DMARC (string or None),
    DKIM (dict mapping selector -> record string or None).

    Returns a dict: domain, score, grade, checks (list), issues (list),
    checked_at.
    """
    domain = domain.strip().rstrip(".").lower()
    records = records or {}
    txt_records = list(records.get("TXT") or [])
    checks = []

    # --- A record (5) -------------------------------------------------------
    a_records = list(records.get("A") or [])
    if a_records:
        checks.append(_check(
            "a_record", "A record", "pass", 5, 5,
            f"A record found: {', '.join(a_records[:3])}"
            + ("…" if len(a_records) > 3 else "")))
    else:
        checks.append(_check(
            "a_record", "A record", "fail", 0, 5,
            "No A record — the domain has no IPv4 address, so a website "
            "cannot load on it.",
            "Add an A record in your DNS settings pointing to your web "
            "server's IPv4 address."))

    # --- AAAA record (5) ----------------------------------------------------
    aaaa_records = list(records.get("AAAA") or [])
    if aaaa_records:
        checks.append(_check(
            "aaaa_record", "AAAA record (IPv6)", "pass", 5, 5,
            f"AAAA record found: {', '.join(aaaa_records[:3])}"
            + ("…" if len(aaaa_records) > 3 else "")))
    else:
        checks.append(_check(
            "aaaa_record", "AAAA record (IPv6)", "warn", 0, 5,
            "No AAAA record — the domain has no IPv6 address. The site "
            "still works, but IPv6-only visitors cannot reach it.",
            "Add an AAAA record pointing to your server's IPv6 address "
            "if your host gives you one."))

    # --- MX record (10) -----------------------------------------------------
    mx_records = list(records.get("MX") or [])
    if mx_records:
        checks.append(_check(
            "mx_record", "MX record (mail)", "pass", 10, 10,
            f"Mail server(s) found: {', '.join(mx_records[:3])}"
            + ("…" if len(mx_records) > 3 else "")))
    else:
        checks.append(_check(
            "mx_record", "MX record (mail)", "fail", 0, 10,
            "No MX record — nobody can send email to this domain.",
            "Add an MX record pointing to your mail provider "
            "(for example Google Workspace or your host's mail server)."))

    # --- NS records (5) -----------------------------------------------------
    ns_records = list(records.get("NS") or [])
    if len(ns_records) >= 2:
        checks.append(_check(
            "ns_records", "NS records", "pass", 5, 5,
            f"{len(ns_records)} name servers: "
            f"{', '.join(ns_records[:3])}"
            + ("…" if len(ns_records) > 3 else "")))
    elif len(ns_records) == 1:
        checks.append(_check(
            "ns_records", "NS records", "warn", 2, 5,
            "Only one name server — if it goes down, your whole domain "
            "goes down with it.",
            "Use at least two name servers, ideally from different "
            "providers."))
    else:
        checks.append(_check(
            "ns_records", "NS records", "fail", 0, 5,
            "No NS records found — the domain may not be set up at all.",
            "Set name servers for the domain at your registrar."))

    # --- SPF (25 total) -----------------------------------------------------
    spf_records = _find_spf(txt_records)
    if not spf_records:
        checks.append(_check(
            "spf_present", "SPF record", "fail", 0, 10,
            "No SPF record — anyone can send fake email that looks like "
            "it comes from your domain.",
            "Add a TXT record: v=spf1 include:_spf.google.com -all "
            "(replace the include with your real mail provider)."))
        checks.append(_check(
            "spf_valid", "SPF syntax", "fail", 0, 5,
            "No SPF record to check."))
        checks.append(_check(
            "spf_all", "SPF ending (-all / ~all)", "fail", 0, 5,
            "No SPF record to check."))
        checks.append(_check(
            "spf_lookups", "SPF DNS lookups (max 10)", "fail", 0, 5,
            "No SPF record to check."))
    else:
        checks.append(_check(
            "spf_present", "SPF record", "pass", 10, 10,
            f"SPF record found: {spf_records[0][:80]}"
            + ("…" if len(spf_records[0]) > 80 else "")))
        if len(spf_records) > 1:
            checks.append(_check(
                "spf_valid", "SPF syntax", "fail", 0, 5,
                f"{len(spf_records)} SPF records found — a domain must "
                f"have exactly one. Mail servers may ignore all of them.",
                "Delete the extra SPF records so only one TXT record "
                "starting with 'v=spf1' is left."))
            checks.append(_check(
                "spf_all", "SPF ending (-all / ~all)", "fail", 0, 5,
                "Cannot tell which SPF record applies — fix the duplicate "
                "records first."))
            checks.append(_check(
                "spf_lookups", "SPF DNS lookups (max 10)", "fail", 0, 5,
                "Cannot tell which SPF record applies — fix the duplicate "
                "records first."))
        else:
            parsed = _parse_spf(spf_records[0])
            if parsed["valid"]:
                checks.append(_check(
                    "spf_valid", "SPF syntax", "pass", 5, 5,
                    "SPF record syntax looks valid."))
            else:
                checks.append(_check(
                    "spf_valid", "SPF syntax", "fail", 0, 5,
                    " ".join(parsed["issues"]),
                    "Fix the SPF record — it must start with 'v=spf1' and "
                    "end with an 'all' mechanism."))
            all_mech = parsed["all_mechanism"]
            if all_mech == "-all":
                checks.append(_check(
                    "spf_all", "SPF ending (-all / ~all)", "pass", 5, 5,
                    "Ends with -all: mail from other servers is rejected. "
                    "This is the safest setting."))
            elif all_mech == "~all":
                checks.append(_check(
                    "spf_all", "SPF ending (-all / ~all)", "warn", 2, 5,
                    "Ends with ~all (soft fail): fake mail is only marked "
                    "as suspicious, not rejected.",
                    "Change '~all' to '-all' once you are sure all your "
                    "real mail passes SPF."))
            elif all_mech == "+all":
                checks.append(_check(
                    "spf_all", "SPF ending (-all / ~all)", "fail", 0, 5,
                    "Ends with +all: ANY server on the internet may send "
                    "mail as your domain. This is very dangerous.",
                    "Change '+all' to '-all' right now."))
            else:
                checks.append(_check(
                    "spf_all", "SPF ending (-all / ~all)", "fail", 0, 5,
                    "No 'all' mechanism — the SPF record is incomplete.",
                    "Add '-all' at the end of the SPF record."))
            if parsed["lookups"] <= SPF_MAX_LOOKUPS:
                checks.append(_check(
                    "spf_lookups", "SPF DNS lookups (max 10)", "pass", 5, 5,
                    f"SPF record needs {parsed['lookups']} DNS lookup(s) "
                    f"(limit is {SPF_MAX_LOOKUPS})."))
            else:
                checks.append(_check(
                    "spf_lookups", "SPF DNS lookups (max 10)", "fail", 0, 5,
                    f"SPF record needs {parsed['lookups']} DNS lookups — "
                    f"more than the limit of {SPF_MAX_LOOKUPS}.",
                    "Remove unused 'include:' entries or flatten the SPF "
                    "record so it needs 10 lookups or fewer."))

    # --- DKIM (15) ----------------------------------------------------------
    dkim = records.get("DKIM") or {}
    found = [sel for sel, rec in dkim.items() if rec]
    if found:
        checks.append(_check(
            "dkim", "DKIM signing", "pass", 15, 15,
            f"DKIM key found for selector(s): {', '.join(found)}. "
            f"Mail from this domain can be signed and verified."))
    else:
        tried = ", ".join(dkim.keys()) or ", ".join(DEFAULT_DKIM_SELECTORS)
        checks.append(_check(
            "dkim", "DKIM signing", "fail", 0, 15,
            f"No DKIM key found for selectors tried ({tried}). "
            f"Signed mail is much harder to fake.",
            "Turn on DKIM in your mail provider and publish the DKIM "
            "TXT record it gives you at "
            "<selector>._domainkey." + domain + "."))

    # --- DMARC (20 total) ---------------------------------------------------
    dmarc_record = records.get("DMARC")
    if dmarc_record is None:
        dmarc_record = next(
            (t for t in txt_records
             if t.strip().lower().startswith("v=dmarc1")), None)
    if not dmarc_record:
        checks.append(_check(
            "dmarc_present", "DMARC record", "fail", 0, 10,
            "No DMARC record — mail servers have no rule for what to do "
            "with mail that fails SPF/DKIM checks.",
            "Add a TXT record at _dmarc." + domain + ": "
            "v=DMARC1; p=quarantine; rua=mailto:you@" + domain))
        checks.append(_check(
            "dmarc_policy", "DMARC policy", "fail", 0, 10,
            "No DMARC record to check."))
    else:
        parsed = _parse_dmarc(dmarc_record)
        if parsed["valid"]:
            checks.append(_check(
                "dmarc_present", "DMARC record", "pass", 10, 10,
                f"DMARC record found: {dmarc_record[:80]}"
                + ("…" if len(dmarc_record) > 80 else "")))
        else:
            checks.append(_check(
                "dmarc_present", "DMARC record", "warn", 5, 10,
                "DMARC record found but it looks broken (missing "
                "'v=DMARC1' or no policy).",
                "Use this format: v=DMARC1; p=quarantine; "
                "rua=mailto:you@" + domain))
        policy = parsed["policy"]
        if policy == "reject":
            checks.append(_check(
                "dmarc_policy", "DMARC policy", "pass", 10, 10,
                "Policy is p=reject: fake mail is blocked. This is the "
                "strongest setting."))
        elif policy == "quarantine":
            checks.append(_check(
                "dmarc_policy", "DMARC policy", "warn", 6, 10,
                "Policy is p=quarantine: fake mail goes to spam, but is "
                "not blocked.",
                "Once your real mail passes DMARC, change the policy to "
                "p=reject."))
        elif policy == "none":
            checks.append(_check(
                "dmarc_policy", "DMARC policy", "warn", 2, 10,
                "Policy is p=none: fake mail is only watched, nothing is "
                "blocked.",
                "Move to p=quarantine, then p=reject, once your real mail "
                "passes DMARC."))
        else:
            checks.append(_check(
                "dmarc_policy", "DMARC policy", "fail", 0, 10,
                "DMARC record has no policy (p=).",
                "Add a policy, for example: v=DMARC1; p=quarantine; "
                "rua=mailto:you@" + domain))

    # --- DNSSEC (10) --------------------------------------------------------
    ds_records = list(records.get("DS") or [])
    dnskey_records = list(records.get("DNSKEY") or [])
    if ds_records:
        checks.append(_check(
            "dnssec", "DNSSEC", "pass", 10, 10,
            f"DS record found ({len(ds_records)}). DNSSEC is on: DNS "
            f"answers for this domain are signed and hard to fake."))
    elif dnskey_records:
        checks.append(_check(
            "dnssec", "DNSSEC", "warn", 5, 10,
            "DNSKEY found but no DS record at the parent — DNSSEC is "
            "only half set up and does not protect the domain yet.",
            "Ask your registrar to publish the DS record for your "
            "domain."))
    else:
        checks.append(_check(
            "dnssec", "DNSSEC", "warn", 0, 10,
            "No DNSSEC (no DS record) — DNS answers for this domain can "
            "be faked.",
            "Turn on DNSSEC at your registrar / DNS provider."))

    # --- CAA (5) ------------------------------------------------------------
    caa_records = list(records.get("CAA") or [])
    if caa_records:
        checks.append(_check(
            "caa", "CAA record", "pass", 5, 5,
            f"CAA record found: {', '.join(caa_records[:2])}"
            + ("…" if len(caa_records) > 2 else "") + " Only the listed "
            "certificate authorities may issue certificates for this "
            "domain."))
    else:
        checks.append(_check(
            "caa", "CAA record", "warn", 0, 5,
            "No CAA record — any certificate authority may issue a "
            "certificate for this domain.",
            "Add a CAA record naming your certificate provider, for "
            "example: 0 issue \"letsencrypt.org\"."))

    score = sum(c["points"] for c in checks)
    score = max(0, min(100, score))
    issues = [c for c in checks if c["status"] != "pass"]
    return {"domain": domain, "score": score, "grade": grade_for(score),
            "checks": checks, "issues": issues,
            "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}


def load_demo_records():
    """Load the bundled demo record data (fake domain, offline)."""
    path = BASE / "demo_data" / "sample_records.json"
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data["domain"], data["records"]


def lookup_records(domain, dkim_selectors=None):
    """Look up real DNS records for a domain (passive lookups only).

    Uses dnspython when installed; otherwise falls back to
    socket.getaddrinfo for A/AAAA only and marks the rest unchecked.
    Returns a records dict in the format analyze_records() expects.
    """
    domain = domain.strip().rstrip(".").lower()
    selectors = dkim_selectors or DEFAULT_DKIM_SELECTORS
    records = {k: [] for k in
               ("A", "AAAA", "MX", "NS", "TXT", "CAA", "DS", "DNSKEY")}
    records["DMARC"] = None
    records["DKIM"] = {sel: None for sel in selectors}

    try:
        import dns.resolver
    except ImportError:
        # Fallback: socket only knows A/AAAA (via getaddrinfo).
        try:
            infos = socket.getaddrinfo(domain, None)
            seen_v4, seen_v6 = set(), set()
            for info in infos:
                ip = info[4][0]
                if ":" in ip:
                    seen_v6.add(ip)
                else:
                    seen_v4.add(ip)
            records["A"] = sorted(seen_v4)
            records["AAAA"] = sorted(seen_v6)
        except socket.gaierror:
            pass
        records["_fallback"] = True
        return records

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0

    def _query(name, rtype):
        try:
            answers = resolver.resolve(name, rtype)
            return [str(r).strip('"') for r in answers]
        except Exception:
            return []

    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CAA", "DS", "DNSKEY"):
        records[rtype] = _query(domain, rtype)
    dmarc = _query(f"_dmarc.{domain}", "TXT")
    records["DMARC"] = next(
        (t for t in dmarc if t.strip().lower().startswith("v=dmarc1")),
        None)
    for sel in selectors:
        dkim_txt = _query(f"{sel}._domainkey.{domain}", "TXT")
        records["DKIM"][sel] = next(
            (t for t in dkim_txt
             if t.strip().lower().startswith("v=dkim1")), None)
    return records


def check_domain(domain, dkim_selectors=None):
    """Live check: look up records, then score them."""
    return analyze_records(domain, lookup_records(domain, dkim_selectors))


def check_demo():
    """Check the bundled demo domain (offline, fake data)."""
    domain, records = load_demo_records()
    return analyze_records(domain, records)


def render_report_markdown(result):
    """Render a check result as a Markdown report."""
    lines = ["# DNS Security Check — " + result["domain"], "",
             f"- **Score:** {result['score']}/100 (grade "
             f"{result['grade']})",
             f"- **Checked:** {result['checked_at']}",
             f"- **Checks passed:** "
             f"{sum(1 for c in result['checks'] if c['status'] == 'pass')}"
             f" / {len(result['checks'])}", "",
             "| Check | Result | Points | Detail |",
             "|---|---|---|---|"]
    for c in result["checks"]:
        lines.append(f"| {c['name']} | {c['status'].upper()} | "
                     f"{c['points']}/{c['max_points']} | {c['detail']} |")
    lines += ["", "## What to fix", ""]
    fixes = [c for c in result["checks"] if c["fix"]]
    if fixes:
        for c in fixes:
            lines.append(f"- **{c['name']}**: {c['fix']}")
    else:
        lines.append("Nothing to fix — all checks passed.")
    lines += ["",
              "> Only check domains you own or have written permission to "
              "test. Passive DNS lookups only.",
              "",
              "BY: KADIM Mohamed"]
    return "\n".join(lines) + "\n"
