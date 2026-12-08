"""Tests for DNS Security Checker v1. All deterministic, offline:
analyze_records() takes record data as input, so no network is needed."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

import db as dbmod  # noqa: E402
import dns_checker  # noqa: E402


def good_records():
    """A fully protected domain — should score 100/100."""
    return {
        "A": ["93.184.216.34"],
        "AAAA": ["2606:2800:220:1:248:1893:25c8:1946"],
        "MX": ["10 mail.example.com."],
        "NS": ["ns1.example.com.", "ns2.example.com."],
        "TXT": ["v=spf1 include:_spf.example.com mx -all"],
        "CAA": ['0 issue "letsencrypt.org"'],
        "DS": ["12345 8 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
               "0123456789ABCDEF"],
        "DNSKEY": ["257 3 8 AwEAAbFakeKey"],
        "DMARC": "v=DMARC1; p=reject; rua=mailto:postmaster@example.com",
        "DKIM": {"default": None, "google": None,
                 "selector1": "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUA",
                 "selector2": None},
    }


def check_by_id(result, check_id):
    found = [c for c in result["checks"] if c["id"] == check_id]
    assert len(found) == 1, f"missing check {check_id}"
    return found[0]


def test_good_domain_scores_90_plus():
    result = dns_checker.analyze_records("example.com", good_records())
    assert result["score"] == 100
    assert result["grade"] == "A"
    assert len(result["checks"]) == 13
    assert all(c["status"] == "pass" for c in result["checks"])
    assert result["issues"] == []


def test_missing_dmarc_loses_points():
    records = good_records()
    records["DMARC"] = None
    result = dns_checker.analyze_records("example.com", records)
    assert result["score"] == 80  # loses DMARC present (10) + policy (10)
    assert check_by_id(result, "dmarc_present")["status"] == "fail"
    assert check_by_id(result, "dmarc_policy")["status"] == "fail"
    assert result["score"] < dns_checker.analyze_records(
        "example.com", good_records())["score"]


def test_no_spf_fails():
    records = good_records()
    records["TXT"] = ["google-site-verification=abc123"]
    result = dns_checker.analyze_records("example.com", records)
    assert check_by_id(result, "spf_present")["status"] == "fail"
    assert check_by_id(result, "spf_valid")["status"] == "fail"
    assert check_by_id(result, "spf_all")["status"] == "fail"
    assert check_by_id(result, "spf_lookups")["status"] == "fail"
    assert result["score"] == 75  # loses all 25 SPF points


def test_dmarc_reject_scores_higher_than_none():
    reject = dns_checker.analyze_records(
        "example.com", {**good_records(),
                        "DMARC": "v=DMARC1; p=reject"})
    none = dns_checker.analyze_records(
        "example.com", {**good_records(),
                        "DMARC": "v=DMARC1; p=none"})
    assert check_by_id(reject, "dmarc_policy")["points"] == 10
    assert check_by_id(none, "dmarc_policy")["points"] == 2
    assert reject["score"] > none["score"]


def test_dmarc_quarantine_between_none_and_reject():
    quarantine = dns_checker.analyze_records(
        "example.com", {**good_records(),
                        "DMARC": "v=DMARC1; p=quarantine"})
    none = dns_checker.analyze_records(
        "example.com", {**good_records(),
                        "DMARC": "v=DMARC1; p=none"})
    reject = dns_checker.analyze_records(
        "example.com", {**good_records(),
                        "DMARC": "v=DMARC1; p=reject"})
    assert (none["score"] < quarantine["score"] < reject["score"])
    assert check_by_id(quarantine, "dmarc_policy")["points"] == 6


def test_invalid_spf_multiple_records_flagged():
    records = good_records()
    records["TXT"] = ["v=spf1 include:_spf.example.com -all",
                      "v=spf1 mx -all"]
    result = dns_checker.analyze_records("example.com", records)
    assert check_by_id(result, "spf_valid")["status"] == "fail"
    assert check_by_id(result, "spf_valid")["points"] == 0
    assert len(result["checks"]) == 13  # all checks still present


def test_spf_tilde_all_scores_less_than_minus_all():
    minus = dns_checker.analyze_records("example.com", good_records())
    tilde_records = good_records()
    tilde_records["TXT"] = ["v=spf1 include:_spf.example.com mx ~all"]
    tilde = dns_checker.analyze_records("example.com", tilde_records)
    assert check_by_id(tilde, "spf_all")["points"] == 2
    assert check_by_id(tilde, "spf_all")["status"] == "warn"
    assert tilde["score"] < minus["score"]


def test_spf_plus_all_is_dangerous():
    records = good_records()
    records["TXT"] = ["v=spf1 mx +all"]
    result = dns_checker.analyze_records("example.com", records)
    assert check_by_id(result, "spf_all")["status"] == "fail"
    assert check_by_id(result, "spf_all")["points"] == 0


def test_spf_too_many_lookups_flagged():
    records = good_records()
    includes = " ".join(f"include:spf{i}.example.com" for i in range(11))
    records["TXT"] = [f"v=spf1 {includes} -all"]
    result = dns_checker.analyze_records("example.com", records)
    assert check_by_id(result, "spf_lookups")["status"] == "fail"
    assert check_by_id(result, "spf_lookups")["points"] == 0
    assert "11" in check_by_id(result, "spf_lookups")["detail"]


def test_spf_ten_lookups_passes():
    records = good_records()
    includes = " ".join(f"include:spf{i}.example.com" for i in range(10))
    records["TXT"] = [f"v=spf1 {includes} -all"]
    result = dns_checker.analyze_records("example.com", records)
    assert check_by_id(result, "spf_lookups")["status"] == "pass"


def test_dkim_found_vs_not_found():
    found = dns_checker.analyze_records("example.com", good_records())
    records = good_records()
    records["DKIM"] = {"default": None, "google": None,
                       "selector1": None, "selector2": None}
    missing = dns_checker.analyze_records("example.com", records)
    assert check_by_id(found, "dkim")["points"] == 15
    assert check_by_id(missing, "dkim")["status"] == "fail"
    assert check_by_id(missing, "dkim")["points"] == 0
    assert found["score"] - missing["score"] == 15


def test_no_mx_flagged():
    records = good_records()
    records["MX"] = []
    result = dns_checker.analyze_records("example.com", records)
    assert check_by_id(result, "mx_record")["status"] == "fail"
    assert result["score"] == 90


def test_dnssec_present_vs_absent():
    with_dnssec = dns_checker.analyze_records("example.com", good_records())
    records = good_records()
    records["DS"] = []
    records["DNSKEY"] = []
    without = dns_checker.analyze_records("example.com", records)
    assert check_by_id(with_dnssec, "dnssec")["points"] == 10
    assert check_by_id(without, "dnssec")["points"] == 0
    assert with_dnssec["score"] - without["score"] == 10


def test_dnskey_only_is_half_setup():
    records = good_records()
    records["DS"] = []
    result = dns_checker.analyze_records("example.com", records)
    assert check_by_id(result, "dnssec")["status"] == "warn"
    assert check_by_id(result, "dnssec")["points"] == 5


def test_caa_present_vs_absent():
    with_caa = dns_checker.analyze_records("example.com", good_records())
    records = good_records()
    records["CAA"] = []
    without = dns_checker.analyze_records("example.com", records)
    assert check_by_id(with_caa, "caa")["points"] == 5
    assert check_by_id(without, "caa")["points"] == 0


def test_empty_records_scores_zero():
    result = dns_checker.analyze_records("example.com", {})
    assert result["score"] == 0
    assert result["grade"] == "F"
    assert len(result["issues"]) == 13


def test_demo_data_scores_90_plus():
    result = dns_checker.check_demo()
    assert result["domain"] == "demo-example.com"
    assert result["score"] == 91
    assert result["grade"] == "A"


def test_report_markdown_contains_domain_score_and_fixes():
    records = good_records()
    records["DMARC"] = None
    records["CAA"] = []
    result = dns_checker.analyze_records("example.com", records)
    md = dns_checker.render_report_markdown(result)
    assert "# DNS Security Check — example.com" in md
    assert "75/100" in md  # loses DMARC (20) + CAA (5)
    assert "DMARC" in md
    assert "What to fix" in md
    assert "BY: KADIM Mohamed" in md


def test_db_save_list_and_get(tmp_path):
    db_path = tmp_path / "test.db"
    result = dns_checker.analyze_records("example.com", good_records())
    row_id = dbmod.save_check(result, path=db_path)
    assert row_id == 1
    rows = dbmod.list_checks(path=db_path)
    assert len(rows) == 1
    assert rows[0]["domain"] == "example.com"
    assert rows[0]["score"] == 100
    got = dbmod.get_check(row_id, path=db_path)
    assert got["domain"] == "example.com"
    assert len(got["checks"]) == 13
    s = dbmod.stats(path=db_path)
    assert s["total"] == 1
    assert s["average_score"] == 100.0
    assert s["best_score"] == 100


def test_flask_index_and_demo_check(tmp_path, monkeypatch):
    import app as appmod
    monkeypatch.setattr(dbmod, "DB_PATH", tmp_path / "web.db")
    monkeypatch.setattr(appmod.dbmod, "DB_PATH", tmp_path / "web.db")
    appmod.app.config["TESTING"] = True
    client = appmod.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"DNS Security Checker" in resp.data
    resp = client.post("/check", data={"demo": "1"})
    assert resp.status_code == 200
    assert b"demo-example.com" in resp.data
    assert b"91/100" in resp.data
    resp = client.get("/check/1")
    assert resp.status_code == 200
    assert b"demo-example.com" in resp.data
    resp = client.get("/report/1")
    assert resp.status_code == 200
    assert b"DNS Security Check" in resp.data
    assert resp.status_code == 200
