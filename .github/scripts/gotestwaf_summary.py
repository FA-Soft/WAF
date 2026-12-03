#!/usr/bin/env python3
"""Turn a GoTestWAF JSON report into Markdown for the GitHub Actions job summary.

GoTestWAF (https://github.com/wallarm/gotestwaf) sends its own attack payloads and normal requests to the gateway and
counts which were blocked. The JSON report (--reportFormat json) has, under "summary", the true-positive tests (attacks:
blocked is good) and the true-negative tests (normal requests: passed is good), each with totals and per test set and
test case counts.

Usage: gotestwaf_summary.py <report.json> [--ratchet <ratchet.json>]
Prints the Markdown; the workflow appends it to $GITHUB_STEP_SUMMARY. Uses only the Python standard library. With
--ratchet (step 84) it also holds the scan to the committed minimums: the share of attacks blocked may not drop below
"min_attacks_blocked_percent" and the share of normal requests passed below "min_normal_passed_percent"; it then exits 1
when one did, with the reason on stderr. Without it, it exits 0 when the file can be read (docs/detection.md).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def percent(part: int, whole: int) -> str:
    return "–" if whole == 0 else f"{100.0 * part / whole:.0f}%"


def totals_row(label: str, totals: dict, good: str) -> str:
    sent = int(totals.get("total_sent", 0))
    resolved = int(totals.get("resolved_tests", 0))
    blocked = int(totals.get("blocked_tests", 0))
    bypassed = int(totals.get("bypassed_tests", 0))
    unresolved = int(totals.get("unresolved_tests", 0))
    failed = int(totals.get("failed_tests", 0))
    good_count = blocked if good == "blocked" else bypassed
    return (f"| {label} | {sent} | {blocked} | {bypassed} | {unresolved} | {failed} | "
            f"{percent(good_count, resolved)} |")


def test_set_rows(test_sets: dict, good: str) -> list[str]:
    rows = []
    for test_set in sorted(test_sets):
        for case in sorted(test_sets[test_set]):
            c = test_sets[test_set][case]
            blocked, bypassed = int(c.get("blocked", 0)), int(c.get("bypassed", 0))
            good_count = blocked if good == "blocked" else bypassed
            rows.append(f"| {test_set} | {case} | {int(c.get('sent', 0))} | {blocked} | {bypassed} | "
                        f"{int(c.get('unresolved', 0))} | {percent(good_count, blocked + bypassed)} |")
    return rows


def render(report: dict) -> str:
    summary = report.get("summary", {})
    positive = summary.get("true_positive_tests", {})
    negative = summary.get("true_negative_tests", {})
    score = report.get("score", 0)

    lines = ["## GoTestWAF scan", ""]
    lines.append(f"Target `{report.get('url', '?')}`, {report.get('date', '?')}. Overall score: **{float(score):.1f}** "
                 "(average of attacks blocked and normal requests passed). Held to .github/gotestwaf-ratchet.json: see docs/detection.md.")
    lines += ["", "| Tests | Sent | Blocked | Passed | Unresolved | Failed | Good |",
              "|---|---:|---:|---:|---:|---:|---:|"]
    lines.append(totals_row("Attacks (should be blocked)", positive.get("summary", {}), "blocked"))
    lines.append(totals_row("Normal requests (should pass)", negative.get("summary", {}), "bypassed"))

    for title, tests, good in (("Attacks by test set", positive, "blocked"),
                               ("Normal requests by test set", negative, "bypassed")):
        rows = test_set_rows(tests.get("test_sets", {}) or {}, good)
        if rows:
            lines += ["", f"<details><summary>{title}</summary>", "",
                      "| Test set | Test case | Sent | Blocked | Passed | Unresolved | Good |",
                      "|---|---|---:|---:|---:|---:|---:|", *rows, "", "</details>"]

    return "\n".join(lines) + "\n"


def share(totals: dict, good: str) -> float:
    """The share of resolved tests that went the right way, in percent (100 when nothing was resolved)."""
    resolved = int(totals.get("resolved_tests", 0))
    count = int(totals.get("blocked_tests" if good == "blocked" else "bypassed_tests", 0))
    return 100.0 if resolved == 0 else 100.0 * count / resolved


def ratchet_problems(report: dict, ratchet: dict) -> list[str]:
    """What fell below the committed minimums; empty when nothing did."""
    summary = report.get("summary", {})
    blocked = share(summary.get("true_positive_tests", {}).get("summary", {}), "blocked")
    passed = share(summary.get("true_negative_tests", {}).get("summary", {}), "bypassed")
    problems = []
    if blocked < float(ratchet["min_attacks_blocked_percent"]):
        problems.append(f"attacks blocked {blocked:.1f}% < {ratchet['min_attacks_blocked_percent']}%")
    if passed < float(ratchet["min_normal_passed_percent"]):
        problems.append(f"normal requests passed {passed:.1f}% < {ratchet['min_normal_passed_percent']}%")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 4) or len(argv) == 4 and argv[2] != "--ratchet":
        print(__doc__, file=sys.stderr)
        return 2
    report = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    sys.stdout.write(render(report))
    if len(argv) == 4:
        problems = ratchet_problems(report, json.loads(Path(argv[3]).read_text(encoding="utf-8")))
        for problem in problems:
            print(f"::error::GoTestWAF scan below the ratchet ({argv[3]}): {problem}", file=sys.stderr)
        if problems:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
