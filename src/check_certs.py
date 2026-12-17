#!/usr/bin/env python3
"""TLS certificate expiry checker — hosts and/or PEM files.

Lab/portfolio tool. Exit 1 if any cert is expired or within the day threshold.
"""

from __future__ import annotations

import argparse
import socket
import ssl
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509


@dataclass
class CertResult:
    target: str
    ok: bool
    days_left: float | None
    not_after: str
    detail: str


def ssl_context() -> ssl.SSLContext:
    try:
        import certifi
    except ImportError as exc:
        raise SystemExit(
            "ERROR: certifi is required for host HTTPS checks.\n"
            "Install with:  python -m pip install -r requirements.txt"
        ) from exc
    return ssl.create_default_context(cafile=certifi.where())


def _aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def cert_not_after(cert: x509.Certificate) -> datetime:
    # cryptography 42+ prefers not_valid_after_utc; older uses not_valid_after
    dt = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    return _aware(dt)


def days_until(not_after: datetime, now: datetime | None = None) -> float:
    now = now or datetime.now(timezone.utc)
    return (not_after - now).total_seconds() / 86400.0


def load_targets(path: Path) -> list[str]:
    targets: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        targets.append(line)
    return targets


def check_pem(path: Path, threshold_days: float) -> CertResult:
    label = f"pem:{path}"
    if not path.is_file():
        return CertResult(label, False, None, "-", f"file not found: {path}")
    try:
        cert = x509.load_pem_x509_certificate(path.read_bytes())
    except Exception as exc:  # noqa: BLE001
        return CertResult(label, False, None, "-", f"{type(exc).__name__}: {exc}")
    not_after = cert_not_after(cert)
    left = days_until(not_after)
    return _evaluate(label, left, not_after, threshold_days)


def check_host(spec: str, threshold_days: float, timeout: float) -> CertResult:
    host, _, port_s = spec.partition(":")
    port = int(port_s) if port_s else 443
    label = f"{host}:{port}"
    try:
        ctx = ssl_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    return CertResult(label, False, None, "-", "no peer certificate")
                cert = x509.load_der_x509_certificate(der)
    except Exception as exc:  # noqa: BLE001
        return CertResult(label, False, None, "-", f"{type(exc).__name__}: {exc}")
    not_after = cert_not_after(cert)
    left = days_until(not_after)
    return _evaluate(label, left, not_after, threshold_days)


def _evaluate(
    label: str,
    days_left: float,
    not_after: datetime,
    threshold_days: float,
) -> CertResult:
    stamp = not_after.strftime("%Y-%m-%dT%H:%MZ")
    if days_left < 0:
        return CertResult(
            label, False, days_left, stamp, f"EXPIRED ({days_left:.1f} days)"
        )
    if days_left < threshold_days:
        return CertResult(
            label,
            False,
            days_left,
            stamp,
            f"expires within {threshold_days:g}d ({days_left:.1f} days left)",
        )
    return CertResult(
        label, True, days_left, stamp, f"OK ({days_left:.1f} days left)"
    )


def check_target(target: str, threshold_days: float, timeout: float) -> CertResult:
    if target.lower().startswith("pem:"):
        return check_pem(Path(target[4:].strip()), threshold_days)
    return check_host(target, threshold_days, timeout)


def run_checks(
    targets: list[str],
    threshold_days: float,
    timeout: float,
) -> list[CertResult]:
    return [check_target(t, threshold_days, timeout) for t in targets]


def format_report(results: list[CertResult], threshold_days: float) -> str:
    lines = [f"=== Cert expiry check (threshold={threshold_days:g}d) ==="]
    for r in results:
        mark = "OK  " if r.ok else "FAIL"
        days = f"{r.days_left:7.1f}" if r.days_left is not None else "      -"
        lines.append(f"{mark}  {days} d  {r.not_after}  {r.target}  ({r.detail})")
    failed = sum(1 for r in results if not r.ok)
    lines.append(f"--- {len(results)} checked, {failed} failed ---")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check TLS cert expiry for hosts and/or PEM files; exit 1 if any fail."
    )
    parser.add_argument(
        "targets_file",
        type=Path,
        help="Text file: host, host:port, or pem:path (one per line)",
    )
    parser.add_argument(
        "--days",
        type=float,
        default=30.0,
        help="Fail if fewer than this many days remain (default: 30)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Host connect timeout in seconds (default: 10)",
    )
    args = parser.parse_args(argv)

    if not args.targets_file.is_file():
        print(f"ERROR: targets file not found: {args.targets_file}", file=sys.stderr)
        return 2

    targets = load_targets(args.targets_file)
    if not targets:
        print(f"ERROR: no targets in {args.targets_file}", file=sys.stderr)
        return 2

    results = run_checks(targets, args.days, args.timeout)
    print(format_report(results, args.days))
    return 0 if all(r.ok for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
