"""Command-line interface for SefoFinder."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path

from . import __version__
from .core import (
    SOURCE_INFO,
    SOURCES,
    default_sources,
    enumerate_subdomains,
    normalize_domain,
)

BANNER = r"""
  ____        __       ______ _           _
 / ___|  ___ / _| ___ |  ___(_)_ __   __| | ___ _ __
 \___ \ / _ \ |_ / _ \| |_  | | '_ \ / _` |/ _ \ '__|
  ___) |  __/  _| (_) |  _| | | | | | (_| |  __/ |
 |____/ \___|_|  \___/|_|   |_|_| |_|\__,_|\___|_|
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sefofinder",
        description="Passive subdomain discovery. Use only on domains you own or are authorized to assess.",
        epilog="Credits: Elsfa7-110",
    )
    parser.add_argument("-d", "--domain", help="Root domain to enumerate")
    parser.add_argument("-dL", "--domain-list", help="Text file containing one root domain per line")
    parser.add_argument(
        "-s",
        "--sources",
        default=",".join(default_sources()),
        help="Comma-separated source IDs (default: all keyless). Use --list-sources to see them.",
    )
    parser.add_argument("--list-sources", action="store_true", help="List available passive sources and exit")
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=30.0,
        help="Budget in seconds for each source, including retries (1-180, default: 30)",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=5,
        help="Maximum number of sources queried concurrently (1-12, default: 5)",
    )
    parser.add_argument("-o", "--output", help="Write results to a file; format inferred from extension")
    parser.add_argument("--json", action="store_true", help="Print JSON output to stdout")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress the banner and progress messages")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--credits", action="store_true", help="Show project credits")
    return parser


def _parse_domain_lines(lines: Iterable[str], origin: str) -> list[str]:
    domains: list[str] = []
    for number, raw in enumerate(lines, 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            domains.append(normalize_domain(line))
        except ValueError as exc:
            raise ValueError(f"{origin}, line {number}: {exc}") from exc
    if not domains:
        raise ValueError(f"No domains found in {origin}.")
    return list(dict.fromkeys(domains))


def _domains(args: argparse.Namespace) -> list[str]:
    if args.domain and args.domain_list:
        raise ValueError("Use either --domain or --domain-list, not both.")
    if args.domain:
        return [normalize_domain(args.domain)]
    if args.domain_list:
        path = Path(args.domain_list)
        try:
            text = path.read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise OSError(f"Cannot read domain list {path}: {exc.strerror or exc}") from exc
        return _parse_domain_lines(text.splitlines(), str(path))
    if not sys.stdin.isatty():
        return _parse_domain_lines(sys.stdin.read().splitlines(), "stdin")
    raise ValueError("Provide --domain, --domain-list, or pipe domains through stdin.")


def _parse_sources(value: str) -> list[str]:
    selected = [item.strip().lower() for item in value.split(",") if item.strip()]
    if not selected:
        raise ValueError("Select at least one source.")
    unknown = sorted(set(selected) - set(SOURCES))
    if unknown:
        raise ValueError("Unknown source(s): " + ", ".join(unknown) + ". See --list-sources.")
    return list(dict.fromkeys(selected))


def _write(path: Path, records: Sequence[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    suffix = path.suffix.lower()
    if suffix == ".json":
        path.write_text(json.dumps(records, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    elif suffix == ".csv":
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=["domain", "sources", "discovered_at"])
            writer.writeheader()
            for item in records:
                writer.writerow({**item, "sources": ",".join(item["sources"])})
    else:
        path.write_text("".join(item["domain"] + "\n" for item in records), encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_sources:
        print("Available passive sources:")
        for key, info in SOURCE_INFO.items():
            print(f"  {key:<16} {info.name} - {info.description} ({info.auth})")
        return 0
    if args.credits:
        print("SefoFinder | Credits: Elsfa7-110")
        return 0

    if not args.quiet:
        print(BANNER, file=sys.stderr)
        print(f"SefoFinder v{__version__} | Credits: Elsfa7-110", file=sys.stderr)
        print("[!] Passive sources only. Assess only domains you own or are authorized to test.\n", file=sys.stderr)

    try:
        domains = _domains(args)
        sources = _parse_sources(args.sources)
        if not 1 <= args.timeout <= 180:
            raise ValueError("Timeout must be between 1 and 180 seconds.")
        if not 1 <= args.workers <= 12:
            raise ValueError("Workers must be between 1 and 12.")

        all_records: list[dict] = []
        fully_failed: list[str] = []
        for root in domains:
            if not args.quiet:
                print(f"[*] Enumerating {root} ...", file=sys.stderr)
            findings, errors = enumerate_subdomains(root, sources, args.timeout, args.workers)
            if not args.quiet:
                print(f"[+] {len(findings)} unique subdomains found for {root}", file=sys.stderr)
            for source, error in sorted(errors.items()):
                print(f"[!] {source}: {error}", file=sys.stderr)
            if errors and len(errors) == len(sources):
                fully_failed.append(root)
            all_records.extend(findings)

        # De-duplicate across a domain list while preserving source attribution.
        combined: dict[str, dict] = {}
        for record in all_records:
            host = record["domain"]
            if host not in combined:
                combined[host] = record
            else:
                combined[host]["sources"] = sorted(set(combined[host]["sources"]) | set(record["sources"]))
        records = [combined[key] for key in sorted(combined)]

        if args.output:
            _write(Path(args.output), records)
            print(f"[+] Saved {len(records)} results to {args.output}", file=sys.stderr)
        elif args.json:
            print(json.dumps(records, indent=2, ensure_ascii=False))
        else:
            for item in records:
                print(item["domain"])

        if fully_failed:
            listed = ", ".join(fully_failed)
            print(f"[!] All selected sources failed for: {listed}", file=sys.stderr)
            return 1
        return 0
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
        return 130
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
