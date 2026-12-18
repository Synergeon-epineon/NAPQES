"""Command line: ``python -m cbom scan | report | serve``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import TOOL_NAME, __version__, cyclonedx, mapping, report, risk
from .model import ScanResult
from .scanners import (
    DEFAULT_EXCLUDES,
    MAX_BYTES,
    default_file_scanners,
    network,
    scan_paths,
)
from .scanners import code as code_scanner


def run_scan(paths: list[str] | None = None, tls: list[str] | None = None, ssh: list[str] | None = None,
             tls_enum: bool = False, context: str | None = None, crqc_year: int = risk.DEFAULT_CRQC_YEAR,
             excludes: list[str] | None = None, timeout: float = 5.0,
             max_bytes: int = MAX_BYTES) -> ScanResult:
    result = ScanResult()
    if paths:
        scan_paths(paths, result, default_file_scanners(),
                   excludes=list(DEFAULT_EXCLUDES) + list(excludes or []), max_bytes=max_bytes)
    for t in tls or []:
        network.scan_tls(t, result, timeout=timeout, enum=tls_enum)
    for t in ssh or []:
        network.scan_ssh(t, result, timeout=timeout)
    risk.assess(result, risk.Context.load(context), crqc_year)
    mapping.apply(result)
    return result


def _write_report(result: ScanResult, out: str, crqc_year: int, scope: list[str], generated: str | None = None):
    text = (report.to_html if out.lower().endswith((".html", ".htm")) else report.to_markdown)(
        result, crqc_year, scope, generated)
    Path(out).write_text(text, encoding="utf-8")


def _print_summary(result: ScanResult, crqc_year: int, out=sys.stderr) -> None:
    s = report.summary(result, crqc_year)
    tiers = "  ".join(f"{t}:{s['tiers'][t]}" for t in report.TIERS)
    print(f"[{TOOL_NAME}] {s['total']} assets ({s['scanned_files']} files, {s['scanned_targets']} targets) "
          f"| {tiers} | HNDL-exposed: {s['hndl']}", file=out)
    if result.errors:
        print(f"[{TOOL_NAME}] {len(result.errors)} parse/probe notes (use -v to list)", file=out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m cbom", description=(
        "Cryptographic inventory (CBOM) and HNDL-ranked PQC migration planning."))
    ap.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="discover crypto assets and write a CycloneDX 1.6 CBOM")
    sc.add_argument("--path", action="append", default=[], help="file or directory to scan (repeatable)")
    sc.add_argument("--tls", action="append", default=[], metavar="HOST:PORT", help="TLS endpoint to probe")
    sc.add_argument("--ssh", action="append", default=[], metavar="HOST:PORT", help="SSH endpoint to probe")
    sc.add_argument("--tls-enum", action="store_true", help="also test legacy TLS versions / cipher families")
    sc.add_argument("--context", help="JSON file mapping locations to secrecy/exposure (see risk.py)")
    sc.add_argument("--crqc-year", type=int, default=risk.DEFAULT_CRQC_YEAR,
                    help=f"assumed year a CRQC exists (default {risk.DEFAULT_CRQC_YEAR})")
    sc.add_argument("--exclude", action="append", default=[], help="glob to skip (repeatable)")
    sc.add_argument("--rules", help="extra code rules (JSON)")
    sc.add_argument("--timeout", type=float, default=5.0, help="network timeout in seconds")
    sc.add_argument("--max-mb", type=int, default=64, help="skip files larger than this (MB)")
    sc.add_argument("--out", default="cbom.cdx.json", help="CBOM output path (default cbom.cdx.json)")
    sc.add_argument("--report", help="also write a report (.md or .html)")
    sc.add_argument("--fail-on", choices=["P0", "P1", "P2", "P3"],
                    help="exit 2 if any asset is at this tier or worse (CI gate)")
    sc.add_argument("-v", "--verbose", action="store_true", help="list parse/probe notes")

    rp = sub.add_parser("report", help="render a report from a saved CBOM")
    rp.add_argument("--in", dest="inp", required=True)
    rp.add_argument("--out", required=True, help=".md or .html")

    sv = sub.add_parser("serve", help="browse a saved CBOM in a local web dashboard")
    sv.add_argument("--in", dest="inp", required=True)
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8020)

    args = ap.parse_args(argv)

    if args.cmd == "scan":
        if not (args.path or args.tls or args.ssh):
            ap.error("scan needs at least one --path, --tls or --ssh")
        if args.rules:
            code_scanner.load_extra_rules(args.rules)
        result = run_scan(args.path, args.tls, args.ssh, args.tls_enum, args.context, args.crqc_year,
                          args.exclude, args.timeout, args.max_mb * 1024 * 1024)
        scope = [f"path:{p}" for p in args.path] + [f"tls:{t}" for t in args.tls] + [f"ssh:{t}" for t in args.ssh]
        Path(args.out).write_text(cyclonedx.dumps(result, crqc_year=args.crqc_year, scope=scope),
                                  encoding="utf-8")
        if args.report:
            _write_report(result, args.report, args.crqc_year, scope)
        _print_summary(result, args.crqc_year)
        if args.verbose:
            for e in result.errors:
                print(f"  note: {e}", file=sys.stderr)
        print(f"[{TOOL_NAME}] CBOM written to {args.out}" + (f", report to {args.report}" if args.report else ""),
              file=sys.stderr)
        if args.fail_on:
            limit = risk.TIER_ORDER[args.fail_on]
            if any(a.risk and risk.TIER_ORDER[a.risk.tier] <= limit for a in result.assets):
                return 2
        return 0

    doc = json.loads(Path(args.inp).read_text(encoding="utf-8"))
    result, info = cyclonedx.from_cyclonedx(doc)
    crqc = info.get("crqc_year") or risk.DEFAULT_CRQC_YEAR
    if args.cmd == "report":
        _write_report(result, args.out, crqc, info.get("scope", []), info.get("timestamp"))
        print(f"[{TOOL_NAME}] report written to {args.out}", file=sys.stderr)
        return 0

    from . import dashboard
    dashboard.serve(result, info, args.host, args.port)
    return 0
