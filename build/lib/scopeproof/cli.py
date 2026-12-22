"""Command-line interface for ScopeProof."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .catalog import CatalogError, load_offline_catalog
from .constants import LEGAL_NOTICE, TOOL_NAME, VERSION
from .gui.server import serve
from .pipeline import run_demo, run_scan
from .reporting import summary_text, write_reports
from .targets import AuthorizationError, ScopeProofError, ValidationError

EXAMPLES = """\
Examples:
  scopeproof demo --scenario nemesiis --out examples/nemesiis
  scopeproof demo --scenario linux_web
  scopeproof serve --port 8765
  scopeproof scan 127.0.0.1 --authorized --ports 8000,8080 --offline --os-hint "Ubuntu 20.04"
  scopeproof scan 10.10.10.5 --authorized --exploit --exploit-cve CVE-2021-41773
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scopeproof",
        description=(
            "Authorized single-host reconnaissance, multi-source CVE correlation, "
            "stack-aware applicability assessment, and check-gated proof of execution."
        ),
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    demo = sub.add_parser("demo", help="Run a bundled, no-network portfolio scenario")
    demo.add_argument("--scenario", choices=["nemesiis", "linux_web"], default="nemesiis")
    demo.add_argument("--no-exploit", action="store_true", help="Skip the simulated proof-of-execution stage")
    demo.add_argument("--out", help="Directory for report.json/report.md/report.html (default: reports/<scan_id>)")
    demo.add_argument("--formats", default="json,md,html", help="Comma list: json,md,html")
    demo.add_argument("--json", action="store_true", help="Print the full JSON report to stdout")

    scan = sub.add_parser("scan", help="Run the full workflow against one authorized host")
    scan.add_argument("target", help="Single hostname or IP address (no URLs, CIDRs, or lists)")
    scan.add_argument("--authorized", action="store_true", help="Attest that you own the target or have written permission")
    scan.add_argument("--ports", default="top100", help="top100, top1000, all, web, db, remote, 22,80,443, or 8000-8100")
    scan.add_argument("--os-hint", dest="os_hint", help='Operator OS hint, e.g. "Ubuntu 20.04" or "Windows Server 2025 Datacenter"')
    scan.add_argument("--offline", action="store_true", help="Use only the bundled offline catalog (no NVD/KEV/EPSS requests)")
    scan.add_argument("--timeout", type=float, default=1.5, help="Per-socket timeout in seconds (default: 1.5)")
    scan.add_argument("--workers", type=int, default=200, help="Concurrent port checks (default: 200)")
    scan.add_argument("--exploit", action="store_true", help="Opt in to a check-gated, canary-only live proof")
    scan.add_argument("--exploit-cve", dest="exploit_cve", help="Explicit CVE for proof (required with --exploit)")
    scan.add_argument("--canary-host", dest="canary_host", help="IP/host the target can reach for the canary callback")
    scan.add_argument("--canary-port", dest="canary_port", type=int, default=8888, help="Canary listener port (0 = ephemeral)")
    scan.add_argument("--allow-public-exploit", action="store_true", help="Override the lab-only live-proof restriction for an authorized public engagement")
    scan.add_argument("--msfconsole", default="msfconsole", help="Path to msfconsole (default: msfconsole)")
    scan.add_argument("--out", help="Directory for reports (default: reports/<scan_id>)")
    scan.add_argument("--formats", default="json,md,html", help="Comma list: json,md,html")
    scan.add_argument("--json", action="store_true", help="Print the full JSON report to stdout")
    scan.add_argument("--quiet", action="store_true", help="Suppress the terminal summary when writing files")

    serve_cmd = sub.add_parser("serve", help="Launch the local web GUI")
    serve_cmd.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    serve_cmd.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765; 0 picks a free port)")
    serve_cmd.add_argument("--no-browser", action="store_true", help="Do not open the browser automatically")

    sources = sub.add_parser("sources", help="Show bundled intelligence catalog statistics")
    sources.add_argument("--json", action="store_true")
    return parser


def _parse_formats(raw: str) -> list[str]:
    formats = [f.strip().lower() for f in str(raw or "").split(",") if f.strip()]
    allowed = {"json", "md", "markdown", "html", "htm"}
    bad = [f for f in formats if f not in allowed]
    if bad:
        raise ValidationError(f"Unsupported format(s): {', '.join(bad)}. Use json, md, html.")
    return formats


def _write_and_report(report: dict[str, Any], out: str | None, formats: list[str], as_json: bool,
                      quiet: bool) -> None:
    written: dict[str, str] = {}
    if out:
        written = write_reports(report, out, formats)
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return
    if not quiet:
        print(summary_text(report))
        if written:
            print("\nReports written:")
            for fmt, path in written.items():
                print(f"  {fmt:<4} {Path(path).resolve()}")
        else:
            print("\nNo files written (use --out DIR to save reports).")
        print(f"\n{LEGAL_NOTICE}")


def _cmd_demo(args: argparse.Namespace) -> int:
    report = run_demo(scenario=args.scenario, exploit=not args.no_exploit)
    formats = _parse_formats(args.formats)
    out = args.out
    if out is None and not args.json:
        out = str(Path("reports") / report["scan_id"])
    _write_and_report(report, out, formats, args.json, quiet=False)
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    if not args.authorized:
        raise AuthorizationError(
            "Live scans require --authorized: attest that you own the target or have explicit written permission."
        )
    if args.exploit and not args.exploit_cve:
        raise ValidationError("--exploit requires --exploit-cve CVE-YYYY-NNNN.")
    formats = _parse_formats(args.formats)
    report = run_scan(
        target=args.target,
        ports=args.ports,
        os_hint=args.os_hint,
        offline=args.offline,
        authorized=True,
        timeout=args.timeout,
        workers=args.workers,
        exploit=args.exploit,
        exploit_cve=args.exploit_cve,
        canary_host=args.canary_host,
        canary_port=args.canary_port,
        allow_public_exploit=args.allow_public_exploit,
        msfconsole=args.msfconsole,
    )
    out = args.out
    if out is None and not args.json:
        out = str(Path("reports") / report["scan_id"])
    _write_and_report(report, out, formats, args.json, quiet=args.quiet)
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    serve(host=args.host, port=args.port, open_browser=not args.no_browser)
    return 0


def _cmd_sources(args: argparse.Namespace) -> int:
    catalog = load_offline_catalog()
    counts = catalog.counts()
    if args.json:
        print(json.dumps({"counts": counts, "sources": catalog.sources}, indent=2, ensure_ascii=False))
        return 0
    print(f"{TOOL_NAME} v{VERSION} bundled intelligence")
    for key, value in counts.items():
        print(f"  {key:<14} {value}")
    print("\nSources:")
    for source in catalog.sources:
        print(f"  {source.get('name'):<12} [{source.get('status')}] {source.get('detail')}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            return _cmd_demo(args)
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "serve":
            return _cmd_serve(args)
        if args.command == "sources":
            return _cmd_sources(args)
        parser.print_help()
        return 2
    except (ScopeProofError, CatalogError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
