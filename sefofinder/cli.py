from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from . import __version__
from .core import DEFAULT_SOURCES, SOURCE_INFO, enumerate_subdomains, normalize_domain

BANNER = r"""
  ____        __       ______ _           _
 / ___|  ___ / _| ___ |  ___(_)_ __   __| | ___ _ __
 \___ \ / _ \ |_ / _ \| |_  | | '_ \ / _` |/ _ \ '__|
  ___) |  __/  _| (_) |  _| | | | | | (_| |  __/ |
 |____/ \___|_|  \___/|_|   |_|_| |_|\__,_|\___|_|
"""


def build_parser():
    parser = argparse.ArgumentParser(
        prog="sefofinder",
        description="Passive subdomain discovery. Use only on domains you own or are authorized to assess.",
        epilog="Credits: Elsfa7-110",
    )
    parser.add_argument("-d", "--domain", help="Root domain to enumerate")
    parser.add_argument("-dL", "--domain-list", help="Text file containing one root domain per line")
    parser.add_argument("-s", "--sources", default=",".join(DEFAULT_SOURCES),
                        help="Comma-separated sources: " + ",".join(DEFAULT_SOURCES))
    parser.add_argument("--list-sources", action="store_true", help="List available passive sources and exit")
    parser.add_argument("-t", "--timeout", type=float, default=20.0, help="Per-source timeout in seconds")
    parser.add_argument("-w", "--workers", type=int, default=2, help="Maximum concurrent source requests")
    parser.add_argument("-o", "--output", help="Write results to a file; format inferred from extension")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--credits", action="store_true", help="Show project credits")
    return parser


def _domains(args):
    if args.domain and args.domain_list:
        raise ValueError("Use either --domain or --domain-list, not both.")
    if args.domain:
        return [normalize_domain(args.domain)]
    if args.domain_list:
        values = []
        for line in Path(args.domain_list).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                values.append(normalize_domain(line))
        return list(dict.fromkeys(values))
    if not sys.stdin.isatty():
        return list(dict.fromkeys(normalize_domain(line) for line in sys.stdin if line.strip()))
    raise ValueError("Provide --domain, --domain-list, or pipe domains through stdin.")


def _write(path: Path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    suffix = path.suffix.lower()
    if suffix == ".json":
        path.write_text(json.dumps(records, indent=2), encoding="utf-8")
    elif suffix == ".csv":
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=["domain", "sources", "discovered_at"])
            writer.writeheader()
            for item in records:
                writer.writerow({**item, "sources": ",".join(item["sources"])})
    else:
        path.write_text("".join(item["domain"] + "\n" for item in records), encoding="utf-8")


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.list_sources:
        print("Available passive sources:")
        for key, info in SOURCE_INFO.items():
            print(f"  {key:<14} {info.name} - {info.description} ({info.auth})")
        return 0
    if args.credits:
        print("SefoFinder | Credits: Elsfa7-110")
        return 0
    print(BANNER)
    print(f"SefoFinder v{__version__} | Credits: Elsfa7-110")
    print("[!] Passive sources only. Assess only domains you own or are authorized to test.\n")
    try:
        domains = _domains(args)
        sources = [item.strip().lower() for item in args.sources.split(",") if item.strip()]
        if not 1 <= args.timeout <= 180:
            raise ValueError("Timeout must be between 1 and 180 seconds.")
        if not 1 <= args.workers <= 12:
            raise ValueError("Workers must be between 1 and 12.")
        all_records = []
        for root in domains:
            print(f"[*] Enumerating {root} ...", file=sys.stderr)
            findings, errors = enumerate_subdomains(root, sources, args.timeout, args.workers)
            print(f"[+] {len(findings)} unique subdomains found for {root}", file=sys.stderr)
            for source, error in sorted(errors.items()):
                print(f"[!] {source}: {error}", file=sys.stderr)
            all_records.extend(findings)
        # De-duplicate across a domain list while preserving source attribution.
        combined = {}
        for record in all_records:
            host = record["domain"]
            if host not in combined:
                combined[host] = record
            else:
                combined[host]["sources"] = sorted(set(combined[host]["sources"] + record["sources"]))
        records = [combined[key] for key in sorted(combined)]
        if args.output:
            _write(Path(args.output), records)
            print(f"[+] Saved {len(records)} results to {args.output}", file=sys.stderr)
        elif args.json:
            print(json.dumps(records, indent=2))
        else:
            for item in records:
                print(item["domain"])
        return 0 if records or not domains else 2
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
