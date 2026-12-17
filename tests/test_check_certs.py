#!/usr/bin/env python3
"""Offline unit tests against sample PEM files (no public internet)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from check_certs import (  # noqa: E402
    check_pem,
    format_report,
    load_targets,
    main,
    run_checks,
    ssl_context,
)


class CertExpiryTests(unittest.TestCase):
    def test_ssl_context_uses_certifi(self) -> None:
        self.assertIsNotNone(ssl_context())

    def test_load_targets_skips_comments(self) -> None:
        targets = load_targets(ROOT / "samples" / "targets-pem.txt")
        self.assertTrue(all(t.startswith("pem:") for t in targets))
        self.assertEqual(len(targets), 3)

    def test_ok_pem_passes_threshold(self) -> None:
        result = check_pem(ROOT / "samples" / "ok.pem", threshold_days=30)
        self.assertTrue(result.ok)
        self.assertIsNotNone(result.days_left)
        self.assertGreater(result.days_left, 30)

    def test_expired_pem_fails(self) -> None:
        result = check_pem(ROOT / "samples" / "expired.pem", threshold_days=30)
        self.assertFalse(result.ok)
        self.assertIsNotNone(result.days_left)
        self.assertLess(result.days_left, 0)

    def test_expiring_soon_fails_30d_threshold(self) -> None:
        result = check_pem(ROOT / "samples" / "expiring-soon.pem", threshold_days=30)
        self.assertFalse(result.ok)
        self.assertIsNotNone(result.days_left)
        # Lab sample is short-lived; still valid as a fail under a 30d gate
        # whether it has a few days left or has already expired.
        self.assertLess(result.days_left, 30)

    def test_run_checks_and_report(self) -> None:
        results = run_checks(
            [
                f"pem:{ROOT / 'samples' / 'ok.pem'}",
                f"pem:{ROOT / 'samples' / 'expired.pem'}",
            ],
            threshold_days=30,
            timeout=2.0,
        )
        report = format_report(results, 30)
        self.assertIn("FAIL", report)
        self.assertIn("1 failed", report)

    def test_main_exit_codes(self) -> None:
        ok_file = ROOT / "samples" / "targets-ok.txt"
        mixed = ROOT / "samples" / "targets-pem.txt"
        # targets use relative pem:samples/... — run from repo root
        import os

        prev = os.getcwd()
        try:
            os.chdir(ROOT)
            self.assertEqual(main([str(ok_file), "--days", "30"]), 0)
            self.assertEqual(main([str(mixed), "--days", "30"]), 1)
        finally:
            os.chdir(prev)


if __name__ == "__main__":
    unittest.main()
