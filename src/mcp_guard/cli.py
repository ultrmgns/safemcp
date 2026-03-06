"""CLI interface for MCP Guard."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from typing import Any

from mcp_guard.guard import MCPGuard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-guard",
        description="Security layer for MCP tool calls",
    )
    parser.add_argument("--json", action="store_true", help="Output in JSON format")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # validate
    val_parser = subparsers.add_parser("validate", help="Validate tool parameters")
    val_parser.add_argument("--tool", required=True, help="Tool name")
    val_parser.add_argument("--params", required=True, help="Parameters as JSON string")

    # analyze
    analyze_parser = subparsers.add_parser("analyze", help="Analyze a tool response")
    analyze_parser.add_argument("--tool", required=True, help="Tool name")
    analyze_parser.add_argument("--request", required=True, help="Request params as JSON")
    analyze_parser.add_argument("--response", required=True, help="Response as JSON")
    analyze_parser.add_argument("--duration", type=float, default=0.0, help="Duration in ms")

    # scan
    scan_parser = subparsers.add_parser("scan", help="Scan a JSONL file of MCP calls")
    scan_parser.add_argument("--file", required=True, help="Path to JSONL file")

    # stats
    subparsers.add_parser("stats", help="Show baseline statistics")

    # proxy
    proxy_parser = subparsers.add_parser(
        "proxy",
        help="Run as a transparent MCP proxy",
    )
    proxy_parser.add_argument(
        "--config", default=None, help="Path to guard config JSON file"
    )
    proxy_parser.add_argument(
        "--log", default=None, help="Log file for blocked/anomalous calls"
    )
    proxy_parser.add_argument(
        "child_command",
        nargs=argparse.REMAINDER,
        help="Child MCP server command (after --)",
    )

    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 1

    guard = MCPGuard()
    output_json = args.json

    if args.command == "validate":
        return _cmd_validate(guard, args, output_json)
    elif args.command == "analyze":
        return _cmd_analyze(guard, args, output_json)
    elif args.command == "scan":
        return _cmd_scan(guard, args, output_json)
    elif args.command == "stats":
        return _cmd_stats(guard, output_json)
    elif args.command == "proxy":
        return _cmd_proxy(args)

    return 0


def _cmd_validate(guard: MCPGuard, args: Any, output_json: bool) -> int:
    try:
        params = json.loads(args.params)
    except json.JSONDecodeError as e:
        print(f"Error: invalid JSON in --params: {e}", file=sys.stderr)
        return 1

    result = guard.check_request(args.tool, params)

    if output_json:
        print(json.dumps({
            "safe": result.safe,
            "violations": result.violations,
            "sanitized_params": result.sanitized_params,
        }, indent=2))
    else:
        if result.safe:
            print(f"SAFE: no issues detected for tool '{args.tool}'")
        else:
            print(f"BLOCKED: {len(result.violations)} violation(s) detected for tool '{args.tool}'")
            for v in result.violations:
                print(f"  - {v}")

    return 0 if result.safe else 2


def _cmd_analyze(guard: MCPGuard, args: Any, output_json: bool) -> int:
    try:
        params = json.loads(args.request)
    except json.JSONDecodeError as e:
        print(f"Error: invalid JSON in --request: {e}", file=sys.stderr)
        return 1
    try:
        response = json.loads(args.response)
    except json.JSONDecodeError as e:
        print(f"Error: invalid JSON in --response: {e}", file=sys.stderr)
        return 1

    result = guard.check_response(args.tool, params, response, args.duration)

    if output_json:
        print(json.dumps({
            "score": result.score,
            "warnings": result.warnings,
        }, indent=2))
    else:
        if result.warnings:
            print(f"ANOMALY (score: {result.score:.2f}):")
            for w in result.warnings:
                print(f"  - {w}")
        else:
            print(f"NORMAL (score: {result.score:.2f}): no anomalies detected")

    return 0


def _cmd_scan(guard: MCPGuard, args: Any, output_json: bool) -> int:
    try:
        with open(args.file) as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"Error: file not found: {args.file}", file=sys.stderr)
        return 1

    results = []
    blocked = 0
    total = 0

    for i, line in enumerate(lines, 1):
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            print(f"Warning: skipping invalid JSON on line {i}", file=sys.stderr)
            continue

        tool = entry.get("tool", "unknown")
        params = entry.get("params", {})
        total += 1

        result = guard.check_request(tool, params)
        entry_result = {
            "line": i,
            "tool": tool,
            "safe": result.safe,
            "violations": result.violations,
        }
        results.append(entry_result)
        if not result.safe:
            blocked += 1

    if output_json:
        print(json.dumps({"total": total, "blocked": blocked, "results": results}, indent=2))
    else:
        print(f"Scanned {total} calls: {blocked} blocked, {total - blocked} safe")
        for r in results:
            if not r["safe"]:
                print(f"  Line {r['line']} [{r['tool']}]: {', '.join(r['violations'])}")

    return 0


def _cmd_stats(guard: MCPGuard, output_json: bool) -> int:
    stats = guard.anomaly_detector.get_stats()

    if output_json:
        print(json.dumps(stats, indent=2))
    else:
        if not stats:
            print("No baseline data collected yet.")
        else:
            for tool, s in stats.items():
                print(f"{tool}:")
                print(f"  calls: {s['call_count']}")
                print(f"  avg response size: {s['avg_response_size']}")
                print(f"  avg duration: {s['avg_duration_ms']}ms")
                print(f"  error rate: {s['error_rate']:.1%}")

    return 0


def _cmd_proxy(args: Any) -> int:
    from mcp_guard.proxy import MCPProxy

    # Parse child command — strip leading "--" if present
    child_cmd = args.child_command
    if child_cmd and child_cmd[0] == "--":
        child_cmd = child_cmd[1:]

    if not child_cmd:
        print("Error: no child command specified. Usage: mcp-guard proxy -- <command> [args...]", file=sys.stderr)
        return 1

    # Load config from file if provided
    guard_config = None
    if args.config:
        try:
            with open(args.config) as f:
                guard_config = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError) as e:
            print(f"Error: could not load config: {e}", file=sys.stderr)
            return 1

    # Set up logging
    if args.log:
        logging.basicConfig(
            filename=args.log,
            level=logging.WARNING,
            format="%(asctime)s %(levelname)s %(message)s",
        )
    else:
        logging.basicConfig(
            level=logging.WARNING,
            format="%(levelname)s: %(message)s",
            stream=sys.stderr,
        )

    proxy = MCPProxy(child_cmd, guard_config=guard_config)
    return proxy.run()


if __name__ == "__main__":
    sys.exit(main())
