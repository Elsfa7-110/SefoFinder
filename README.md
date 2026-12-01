![Hermes-BugHunter](tests/imguuu.jpg)

# SefoFinder

**SefoFinder 1.6.0** is a concurrent, passive subdomain discovery tool.

- Fifteen passive sources, none of which needs an API key: crt.sh, crt.name, Cert Spotter, HackerTarget, urlscan.io, Wayback Machine, Arquivo.pt, RapidDNS, Mnemonic PassiveDNS, Common Crawl, subdomain.center, AnubisDB, DNSDumpster, scanmalware, and Hudson Rock
- Concurrent requests with a per-source time budget and retry/backoff for transient HTTP failures
- Strict root-domain scope filtering, wildcard cleanup, and IDN (punycode) support
- Source attribution for every discovered hostname
- TXT, JSON, and CSV output
- Single-domain, domain-list, and stdin input
- Clean stdout: banners and progress go to stderr, so `--json` is always valid JSON

**Credits: Elsfa7-110**

## What changed in 1.6.0

- **Removed:** `otx`, `chaos`, `virustotal`, and `netlas` — every source in the tool now works without credentials
- **Removed:** the key registry (`KEY_ENV`, `KEYED_SOURCES`, `default_sources()`); `DEFAULT_SOURCES` is simply every registered source
- **Kept:** `CERTSPOTTER_API_KEY` remains optional — it only raises Cert Spotter's rate limit and is never required

## What changed in 1.5.0

- **Added:** `crtname` (crt.name CT search — the highest-yield new source), `scanmalware` (CT-derived DNS records), and `hudsonrock` (hostnames harvested from infostealer logs)
- **Changed:** crt.name answers text/plain to browsers and JSON to API clients; the parser accepts both
- **Changed:** scanmalware sheds load under pressure with a populated `error` field — partial rows are kept, and the error is only surfaced when nothing usable came back

## What changed in 1.4.0

- **Added:** `anubis` and `dnsdumpster` as keyless sources
- **Added:** `chaos`, `virustotal`, and `netlas` as key-gated sources; each is enabled automatically when `CHAOS_KEY`, `VIRUSTOTAL_API_KEY`, or `NETLAS_API_KEY` is present
- **Changed:** key handling is centralised in `KEY_ENV`, with alias support (`VT_API_KEY`, `PDCP_API_KEY`, `ALIENVAULT_OTX_KEY`)
- **Changed:** key-gated sources fail fast with an actionable message (`CHAOS_KEY is not set`) instead of a network error

## What changed in 1.3.0

- **Added:** `rapiddns`, `mnemonic`, `commoncrawl`, `subdomaincenter`, and `arquivo`
- **Removed:** `threatminer` — the API has been offline (Cloudflare 522) and no longer returns data
- **Changed:** `otx` now needs an API key (AlienVault blocks anonymous passive-DNS access), so it is opt-in and auto-enabled when `OTX_API_KEY` is exported
- **Changed:** `crtsh` and `commoncrawl` get a larger per-source budget because their cold queries are slow; default `--timeout` is now 30s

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
# Run every available source
sefofinder -d example.com

# Show available source IDs
sefofinder --list-sources

# Select a subset
sefofinder -d example.com --sources crtsh,certspotter,rapiddns

# Save results
sefofinder -d example.com -o results.txt
sefofinder -d example.com -o results.json
sefofinder -d example.com -o results.csv

# Multiple domains or stdin
sefofinder -dL domains.txt -o all-results.json
cat domains.txt | sefofinder --json

# Tune the per-source time budget and parallelism
sefofinder -d example.com --timeout 45 --workers 7

# Machine-readable output without progress noise
sefofinder -d example.com --json --quiet
```

## Passive sources

| ID | Provider | Data type | Auth |
|---|---|---|---|
| `crtsh` | crt.sh | Certificate Transparency | No key |
| `certspotter` | Cert Spotter | Certificate Transparency API | Optional `CERTSPOTTER_API_KEY` |
| `hackertarget` | HackerTarget | Passive DNS / host search | No key |
| `urlscan` | urlscan.io | Public scan index | No key |
| `wayback` | Internet Archive | Archived URLs | No key |
| `arquivo` | Arquivo.pt | Web archive URL index | No key |
| `rapiddns` | RapidDNS | Passive DNS aggregation | No key |
| `mnemonic` | Mnemonic PassiveDNS | Passive DNS telemetry | No key |
| `commoncrawl` | Common Crawl | Open web-crawl URL index | No key |
| `subdomaincenter` | subdomain.center | Community passive-DNS aggregator | No key |
| `anubis` | AnubisDB | Historical passive DNS resolutions | No key |
| `dnsdumpster` | DNSDumpster | Passive DNS via HTML report (50 rows free) | No key |
| `crtname` | crt.name | Certificate Transparency search | No key |
| `scanmalware` | scanmalware.com | CT-derived DNS record index | No key |
| `hudsonrock` | Hudson Rock | Hostnames leaked in infostealer logs | No key |

Every source works without credentials, and the default run uses all of them. `CERTSPOTTER_API_KEY` is the only key the tool understands, and only as an optional rate-limit boost.

DNSDumpster only returns 50 rows per domain on its free tier, so treat it as a top-up rather than a full list. AnubisDB and RapidDNS are fast but their upstream data varies by domain age.

Archives can be blocked by IP reputation (Internet Archive answers `429` to datacenter ranges). `arquivo` covers the same use case when `wayback` is throttled, and a throttled source is reported without affecting the others.

Source availability and rate limits are controlled by the providers and can change. SefoFinder isolates source failures, reports them with the provider's error message, and keeps results from sources that succeeded. A source that is rate-limited or down is reported; it never aborts the run.

Slow upstreams get a larger budget than `--timeout`: `crtsh` and `crtname` use 2x and `commoncrawl` 1.5x, because their cold queries regularly take 30-60 seconds.

Cert Spotter also works anonymously; an optional key is read from the environment:

```bash
export CERTSPOTTER_API_KEY="..."   # optional, raises CT rate limits
```

## Options

| Option | Description |
|---|---|
| `-d, --domain` | Root domain (URLs, `*.` wildcards, and `host:port` are accepted) |
| `-dL, --domain-list` | File containing one root domain per line (`#` comments allowed) |
| `-s, --sources` | Comma-separated source IDs; every source is enabled by default |
| `--list-sources` | List available providers |
| `-t, --timeout` | Base time budget per source in seconds, including retries (1–180, default 30) |
| `-w, --workers` | Maximum concurrent source queries (1–12, default 5) |
| `-o, --output` | Output path; `.json` and `.csv` inferred by extension, otherwise TXT |
| `--json` | Print JSON to stdout |
| `-q, --quiet` | Suppress the banner and progress messages |
| `--version` | Show version |
| `--credits` | Show project credits |

## Output

Text output contains one hostname per line. JSON and CSV include source attribution and a discovery timestamp. A hostname is retained only when it equals the root domain or ends with `.` plus the root domain, preventing lookalike suffixes from entering the results.

JSON record shape:

```json
[
  {
    "domain": "api.example.com",
    "sources": ["crtsh", "urlscan"],
    "discovered_at": 1764540000.0
  }
]
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Run completed (including runs that found no subdomains) |
| `1` | Every selected source failed for at least one domain |
| `2` | Invalid usage or input (bad domain, unreadable file, unknown source) |
| `130` | Interrupted with Ctrl-C |

Partial source failures return `0` and are reported on stderr.

## Credits and license

Created as an independent implementation by **Elsfa7-110**. Distributed under the MIT License. See `LICENSE`.
