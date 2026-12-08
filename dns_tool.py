#!/usr/bin/env python3
"""DNS Security Checker — command-line interface.

Defensive only: only check domains you own or have written permission to
test. Passive DNS lookups only, no exploit code.
"""
import argparse
import json
import sys
from pathlib import Path

import db as dbmod
import dns_checker


def _print_result(result):
    print(f"Domain: {result['domain']}")
    print(f"Score:  {result['score']}/100 (grade {result['grade']})")
    print(f"Checked: {result['checked_at']}")
    print()
    for c in result["checks"]:
        mark = {"pass": "OK  ", "warn": "WARN", "fail": "FAIL"}[c["status"]]
        print(f"[{mark}] {c['name']}: {c['points']}/{c['max_points']} — "
              f"{c['detail']}")
        if c["fix"]:
            print(f"       Fix: {c['fix']}")
    print()
    if result["issues"]:
        print(f"{len(result['issues'])} check(s) need attention.")
    else:
        print("All checks passed.")


def cmd_check(args):
    if args.demo:
        result = dns_checker.check_demo()
        print("Demo mode — fake domain, bundled sample records.")
    elif args.records_json:
        data = json.loads(Path(args.records_json).read_text(
            encoding="utf-8"))
        domain = data.get("domain", args.domain)
        result = dns_checker.analyze_records(domain, data.get("records", {}))
        print(f"Offline mode — records loaded from {args.records_json}.")
    else:
        if not args.domain:
            print("Error: give a domain, or use --demo / --records-json.",
                  file=sys.stderr)
            return 1
        result = dns_checker.check_domain(args.domain)
    _print_result(result)
    row_id = dbmod.save_check(result)
    print(f"Saved as check #{row_id}.")
    return 0


def cmd_report(args):
    if args.id:
        result = dbmod.get_check(args.id)
        if not result:
            print(f"No check with id {args.id}.", file=sys.stderr)
            return 1
    else:
        latest = dbmod.list_checks(limit=1)
        if not latest:
            print("No checks saved yet. Run 'check' first.",
                  file=sys.stderr)
            return 1
        result = dbmod.get_check(latest[0]["id"])
    md = dns_checker.render_report_markdown(result)
    if args.output:
        Path(args.output).write_text(md, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(md)
    return 0


def cmd_history(_args):
    rows = dbmod.list_checks()
    if not rows:
        print("No checks saved yet.")
        return 0
    for r in rows:
        print(f"[{r['id']}] {r['domain']:30} {r['score']:3}/100 "
              f"(grade {r['grade']})  {r['created_at']}")
    return 0


def cmd_stats(_args):
    s = dbmod.stats()
    print(f"Total checks: {s['total']}")
    print(f"Average score: {s['average_score'] if s['average_score'] is not None else '—'}")
    print(f"Best score: {s['best_score'] if s['best_score'] is not None else '—'}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="DNS Security Checker — check your own domain's DNS "
                    "security (passive lookups only).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("check", help="Check a domain's DNS security")
    p.add_argument("domain", nargs="?", help="Domain to check")
    p.add_argument("--demo", action="store_true",
                   help="Check the bundled demo domain (offline, fake data)")
    p.add_argument("--records-json",
                   help="Offline mode: JSON file with {domain, records}")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("report", help="Markdown report of a saved check")
    p.add_argument("--id", type=int, help="Check id (default: latest)")
    p.add_argument("--output", help="Write report to this file")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("history", help="List saved checks")
    p.set_defaults(func=cmd_history)

    p = sub.add_parser("stats", help="Show check counts and scores")
    p.set_defaults(func=cmd_stats)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
