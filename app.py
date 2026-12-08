#!/usr/bin/env python3
"""DNS Security Checker v1 — Flask web UI.

Defensive / legal only. Only check domains you own or have written
permission to test. Passive DNS lookups only, no exploit code.
"""
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for

import db as dbmod
import dns_checker

app = Flask(__name__)
app.secret_key = "dns-security-checker-local-only-change-me"

BASE = Path(__file__).parent


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", result=None,
                           history=dbmod.list_checks(limit=20),
                           stats=dbmod.stats(), message=None)


@app.route("/check", methods=["POST"])
def check():
    domain = (request.form.get("domain") or "").strip()
    if request.form.get("demo"):
        result = dns_checker.check_demo()
        message = "Demo check — fake domain, bundled sample records."
    elif not domain:
        return redirect(url_for("index"))
    else:
        result = dns_checker.check_domain(domain)
        message = None
    check_id = dbmod.save_check(result)
    return render_template("index.html", result=result, check_id=check_id,
                           history=dbmod.list_checks(limit=20),
                           stats=dbmod.stats(), message=message)


@app.route("/check/<int:check_id>", methods=["GET"])
def check_detail(check_id):
    result = dbmod.get_check(check_id)
    if not result:
        return "Check not found.", 404
    return render_template("report.html", result=result, check_id=check_id)


@app.route("/report/<int:check_id>", methods=["GET"])
def report(check_id):
    result = dbmod.get_check(check_id)
    if not result:
        return "Check not found.", 404
    md = dns_checker.render_report_markdown(result)
    return md, 200, {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition":
            f"attachment; filename=dns-check-{result['domain']}.md",
    }


if __name__ == "__main__":
    print("DNS Security Checker v1 — http://127.0.0.1:3131")
    print("Defensive use only: check only domains you own or may test.")
    app.run(host="127.0.0.1", port=3131, debug=False)
