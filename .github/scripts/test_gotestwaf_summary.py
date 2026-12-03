#!/usr/bin/env python3
"""Tests of gotestwaf_summary.py. Run: python -m unittest discover -s .github/scripts -p "test_*.py"."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import gotestwaf_summary  # noqa: E402

REPORT = {
    "date": "Mon Dec  1 10:00:00 2026",
    "url": "http://127.0.0.1:18080/",
    "score": 61.25,
    "summary": {
        "true_positive_tests": {
            "score": 52.5,
            "summary": {"total_sent": 100, "resolved_tests": 80, "blocked_tests": 42, "bypassed_tests": 38,
                        "unresolved_tests": 20, "failed_tests": 0},
            "test_sets": {
                "owasp": {"sql-injection": {"percentage": 75.0, "sent": 8, "blocked": 6, "bypassed": 2, "unresolved": 0}},
                "community": {"lfi": {"percentage": 0.0, "sent": 4, "blocked": 0, "bypassed": 4, "unresolved": 0}},
            },
        },
        "true_negative_tests": {
            "score": 70.0,
            "summary": {"total_sent": 10, "resolved_tests": 10, "blocked_tests": 3, "bypassed_tests": 7,
                        "unresolved_tests": 0, "failed_tests": 0},
            "test_sets": {"false-pos": {"texts": {"sent": 10, "blocked": 3, "bypassed": 7, "unresolved": 0}}},
        },
    },
}


class RenderTests(unittest.TestCase):
    def test_totals_count_blocked_attacks_and_passed_normal_requests_as_good(self) -> None:
        text = gotestwaf_summary.render(REPORT)

        self.assertIn("Overall score: **61.2**", text)
        self.assertIn("| Attacks (should be blocked) | 100 | 42 | 38 | 20 | 0 | 52% |", text)
        self.assertIn("| Normal requests (should pass) | 10 | 3 | 7 | 0 | 0 | 70% |", text)

    def test_test_sets_are_listed_sorted(self) -> None:
        text = gotestwaf_summary.render(REPORT)

        self.assertLess(text.index("| community | lfi |"), text.index("| owasp | sql-injection |"))
        self.assertIn("| owasp | sql-injection | 8 | 6 | 2 | 0 | 75% |", text)
        self.assertIn("| false-pos | texts | 10 | 3 | 7 | 0 | 70% |", text)

    def test_missing_fields_do_not_fail(self) -> None:
        # GoTestWAF leaves "score" out when it is 0 (omitempty).
        text = gotestwaf_summary.render({"summary": {}})

        self.assertIn("Overall score: **0.0**", text)
        self.assertIn("| Attacks (should be blocked) | 0 | 0 | 0 | 0 | 0 | – |", text)

class RatchetTests(unittest.TestCase):
    def test_the_shares_are_of_the_resolved_tests(self) -> None:
        summary = REPORT["summary"]
        self.assertAlmostEqual(52.5, gotestwaf_summary.share(summary["true_positive_tests"]["summary"], "blocked"))
        self.assertAlmostEqual(70.0, gotestwaf_summary.share(summary["true_negative_tests"]["summary"], "bypassed"))

    def test_below_the_minimums_is_reported_and_at_them_is_not(self) -> None:
        problems = gotestwaf_summary.ratchet_problems(REPORT, {"min_attacks_blocked_percent": 60, "min_normal_passed_percent": 100})
        self.assertEqual(2, len(problems))
        self.assertIn("attacks blocked 52.5% < 60%", problems[0])
        self.assertEqual([], gotestwaf_summary.ratchet_problems(REPORT, {"min_attacks_blocked_percent": 52.5, "min_normal_passed_percent": 70}))



if __name__ == "__main__":
    unittest.main()
