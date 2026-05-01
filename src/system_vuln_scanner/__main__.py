"""CLI entry point: python -m system_vuln_scanner [serve|run|list|export]"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from system_vuln_scanner.config import Config
from system_vuln_scanner.engine import run_scan
from system_vuln_scanner.main import app
from system_vuln_scanner.models import ScanRequest
from system_vuln_scanner.storage import (
    get_scan,
    list_scans,
    load_policy,
    save_scan_result,
)


def cmd_doctor(args: argparse.Namespace) -> None:
    """Diagnose system environment."""
    status = Config.check_system()

    print("--- HostScan Diagnostic ---")
    print(f"Data Directory: {Config.HOSTSCAN_DATA_DIR}")
    print(f"Data Dir Writable: {status['data_dir_writable']}")
    print(f"AI (Gemini) Configured: {status['ai_configured']}")
    print("\nRequired System Tools:")
    for tool, found in status["tools"].items():
        print(f"  {tool}: {'OK' if found else 'MISSING'}")

    if not all(status["tools"].values()):
        print("\nSome required tools are missing. Audit depth will be reduced.")
    else:
        print("\nAll systems go!")


def cmd_serve(args: argparse.Namespace) -> None:
    """Start the web UI server."""
    uvicorn.run(app, host=args.host, port=args.port)


def cmd_run(args: argparse.Namespace) -> None:
    """Run a scan and optionally save/export results."""
    policy = load_policy()
    template = args.template if args.template else policy.default_template

    print(f"Running scan with template: {template}")
    result = run_scan(template, policy)

    # Save if requested
    if args.persist:
        result = save_scan_result(result, template, policy)
        print(f"Scan saved: {result.scan_id}")

    # Output results
    if args.output:
        output_path = Path(args.output)
        if args.format == "csv":
            from system_vuln_scanner.export import export_csv

            data = export_csv(result).encode("utf-8")
        elif args.format == "sarif":
            from system_vuln_scanner.export import export_sarif

            data = json.dumps(export_sarif(result), indent=2).encode("utf-8")
        elif args.format == "pdf":
            from system_vuln_scanner.export import export_pdf

            data = export_pdf(result)
        else:  # json
            data = result.model_dump_json(indent=2).encode("utf-8")

        output_path.write_bytes(data)
        print(f"Results written to: {output_path}")
    else:
        # Print to stdout
        if args.format == "csv":
            from system_vuln_scanner.export import export_csv

            print(export_csv(result))
        elif args.format == "sarif":
            from system_vuln_scanner.export import export_sarif

            print(json.dumps(export_sarif(result), indent=2))
        elif args.format == "pdf":
            print("PDF output cannot be printed to stdout. Use --output <file.pdf>")
        else:
            print(result.model_dump_json(indent=2))

    # Print summary
    print(f"\nScan complete: {result.summary.total} findings")
    print(f"Duration: {result.scan_duration_ms:.2f}ms")


def cmd_list(args: argparse.Namespace) -> None:
    """List saved scans."""
    scans = list_scans()
    if not scans:
        print("No saved scans found.")
        return

    print(f"{'ID':<40} {'Date':<20} {'Template':<12} {'Findings':<10}")
    print("=" * 85)
    for s in scans:
        print(
            f"{s.id:<40} {s.created_at:<20} {s.template_id:<12} {s.summary.total:<10}"
        )


def cmd_export(args: argparse.Namespace) -> None:
    """Export a saved scan."""
    scan = get_scan(args.scan_id)
    if scan is None:
        print(f"Scan not found: {args.scan_id}", file=sys.stderr)
        sys.exit(1)

    if args.format == "csv":
        from system_vuln_scanner.export import export_csv

        data = export_csv(scan).encode("utf-8")
    elif args.format == "sarif":
        from system_vuln_scanner.export import export_sarif

        data = json.dumps(export_sarif(scan), indent=2).encode("utf-8")
    elif args.format == "pdf":
        from system_vuln_scanner.export import export_pdf

        data = export_pdf(scan)
    else:  # json
        data = scan.model_dump_json(indent=2).encode("utf-8")

    if args.output:
        output_path = Path(args.output)
        output_path.write_bytes(data)
        print(f"Exported to: {output_path}")
    else:
        if args.format == "pdf":
            print("PDF output cannot be printed to stdout. Use --output <file.pdf>")
        else:
            print(data.decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="System vulnerability scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s serve --port 8765              # Start web UI
  %(prog)s run --template full              # Run scan, print JSON
  %(prog)s run -t quick -o report.json     # Run scan, save to file
  %(prog)s run -t software -f csv -o out.csv # Run software scan, export CSV
  %(prog)s list                              # List saved scans
  %(prog)s export <scan_id> -o report.json  # Export saved scan
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Serve command
    serve_parser = subparsers.add_parser("serve", help="Start web UI server")
    serve_parser.add_argument("--host", default="127.0.0.1", help="Bind address")
    serve_parser.add_argument("--port", type=int, default=8765, help="TCP port")

    # Run command
    run_parser = subparsers.add_parser("run", help="Run a scan")
    run_parser.add_argument(
        "-t",
        "--template",
        default=None,
        help="Scan template (full, quick, network, compliance, software)",
    )
    run_parser.add_argument("-o", "--output", default=None, help="Output file path")
    run_parser.add_argument(
        "-f",
        "--format",
        choices=["json", "csv", "sarif", "pdf"],
        default="json",
        help="Output format",
    )
    run_parser.add_argument(
        "--no-save", dest="persist", action="store_false", help="Don't save to disk"
    )
    run_parser.set_defaults(persist=True)

    # List command
    subparsers.add_parser("list", help="List saved scans")

    # Doctor command
    subparsers.add_parser("doctor", help="Diagnose system environment")

    # Export command
    export_parser = subparsers.add_parser("export", help="Export a saved scan")
    export_parser.add_argument("scan_id", help="Scan ID to export")
    export_parser.add_argument("-o", "--output", default=None, help="Output file path")
    export_parser.add_argument(
        "-f",
        "--format",
        choices=["json", "csv", "sarif", "pdf"],
        default="json",
        help="Output format",
    )

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(0)

    # Dispatch to command handler
    commands = {
        "serve": cmd_serve,
        "run": cmd_run,
        "list": cmd_list,
        "doctor": cmd_doctor,
        "export": cmd_export,
    }

    handler = commands.get(args.command)
    if handler:
        handler(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
