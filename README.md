![Hermes-BugHunter](tests/imguuu.jpg)

# SefoFinder

**SefoFinder 1.1.0** is a concurrent, passive subdomain discovery tool.

- Seven passive public-data sources: crt.sh, HackerTarget, AlienVault OTX, Cert Spotter, urlscan.io, Wayback Machine, and ThreatMiner
- Concurrent requests, bounded timeouts, and retry/backoff for transient HTTP failures
- Strict root-domain scope filtering and wildcard cleanup
- Source attribution for every discovered hostname
- TXT, JSON, and CSV output
- Single-domain, domain-list, and stdin input
- No API keys required for the default source set

**Credits: Elsfa7-110**

## Responsible use

Use SefoFinder only for domains you own or have explicit permission to assess. It queries public passive datasets only. It does not brute-force names, perform active DNS enumeration, resolve targets, scan ports, probe services, or exploit vulnerabilities. Public datasets may be incomplete, rate-limited, or temporarily unavailable; a source error does not mean a domain has no subdomains.

## Install

Python 3.10 or newer is required. No third-party Python dependencies are needed.

```bash
python -m pip install .
```

Or run directly:

```bash
python -m sefofinder --help
```

## Usage

```bash
# Run all seven passive sources
sefofinder -d example.com

# Show available source IDs
sefofinder --list-sources

# Select a subset
sefofinder -d example.com --sources crtsh,otx,certspotter

# Save results
sefofinder -d example.com -o results.txt
sefofinder -d example.com -o results.json
sefofinder -d example.com -o results.csv

# Multiple domains or stdin
sefofinder -dL domains.txt -o all-results.json
cat domains.txt | sefofinder --json

# Tune parallelism and timeout
sefofinder -d example.com --timeout 30 --workers 7
```

## Passive sources

| ID | Provider | Data type |
|---|---|---|
| `crtsh` | crt.sh | Certificate Transparency |
| `hackertarget` | HackerTarget | Passive DNS / host search |
| `otx` | AlienVault OTX | Passive DNS |
| `certspotter` | Cert Spotter | Certificate Transparency |
| `urlscan` | urlscan.io | Public scan index |
| `wayback` | Internet Archive | Archived URLs |
| `threatminer` | ThreatMiner | Passive DNS intelligence |

Source availability and rate limits are controlled by the providers and can change. SefoFinder isolates source failures, reports them, and keeps results from sources that succeeded.

## Options

| Option | Description |
|---|---|
| `-d, --domain` | Root domain |
| `-dL, --domain-list` | File containing root domains |
| `-s, --sources` | Comma-separated source IDs; all seven are enabled by default |
| `--list-sources` | List available providers |
| `-t, --timeout` | Per-source timeout in seconds (1–180) |
| `-w, --workers` | Concurrent source requests (1–12) |
| `-o, --output` | Output path; `.json` and `.csv` inferred by extension, otherwise TXT |
| `--json` | Print JSON to stdout |
| `--version` | Show version |
| `--credits` | Show project credits |

## Output

Text output contains one hostname per line. JSON and CSV include source attribution and a discovery timestamp. A hostname is retained only when it equals the root domain or ends with `.` plus the root domain, preventing lookalike suffixes from entering the results.

## Credits and license

Created as an independent implementation by **Elsfa7-110**. Distributed under the MIT License. See `LICENSE`.
