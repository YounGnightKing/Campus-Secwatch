from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyzer import analyze_file
from .report import report_to_json, report_to_text, save_json_report, save_text_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="campus-secwatch",
        description="Campus SecWatch: lightweight campus web access log threat detection.",
    )
    subparsers = parser.add_subparsers(dest="command")

    analyze = subparsers.add_parser("analyze", help="Analyze a web access log file.")
    analyze.add_argument("logfile", help="Path to access log file")
    analyze.add_argument("--config", help="Path to rules JSON config", default=None)
    analyze.add_argument(
        "--format",
        choices=("text", "json", "both"),
        default="text",
        help="Output format",
    )
    analyze.add_argument("--json-output", default=None, help="Path to save JSON report")
    analyze.add_argument("--text-output", default=None, help="Path to save text report")
    analyze.add_argument("--include-clean", action="store_true", help="Include IPs without findings")
    analyze.add_argument("--top", type=int, default=30, help="Max IP rows shown in text report")
    analyze.set_defaults(func=handle_analyze)

    web = subparsers.add_parser("web", help="Start the Flask dashboard.")
    web.add_argument("logfile", help="Path to access log file")
    web.add_argument("--config", help="Path to rules JSON config", default=None)
    web.add_argument("--host", default="127.0.0.1", help="Host to bind")
    web.add_argument("--port", type=int, default=5000, help="Port to bind")
    web.add_argument("--debug", action="store_true", help="Run Flask in debug mode")
    web.set_defaults(func=handle_web)

    return parser


def handle_analyze(args: argparse.Namespace) -> int:
    log_path = Path(args.logfile)
    if not log_path.exists():
        print(f"日志文件不存在: {log_path}", file=sys.stderr)
        return 2

    report = analyze_file(log_path, config_path=args.config, include_clean=args.include_clean)

    if args.format in ("text", "both"):
        text = report_to_text(report, top=args.top)
        print(text, end="")
        if args.text_output:
            save_text_report(report, args.text_output, top=args.top)
            print(f"文本报告已保存: {args.text_output}")

    if args.format in ("json", "both"):
        if args.json_output:
            save_json_report(report, args.json_output)
            print(f"JSON 报告已保存: {args.json_output}")
        else:
            print(report_to_json(report))

    return 0


def handle_web(args: argparse.Namespace) -> int:
    from .web import run_dashboard

    run_dashboard(
        logfile=args.logfile,
        config_path=args.config,
        host=args.host,
        port=args.port,
        debug=args.debug,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 1
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
