from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Iterable

USER_AGENT = "SefoFinder/1.1 (+passive-subdomain-enumeration; Elsfa7-110)"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


@dataclass(frozen=True)
class SourceInfo:
    name: str
    description: str
    auth: str = "No API key"


SOURCE_INFO = {
    "crtsh": SourceInfo("crt.sh", "Certificate Transparency logs"),
    "hackertarget": SourceInfo("HackerTarget", "Passive DNS / host search"),
    "otx": SourceInfo("AlienVault OTX", "Passive DNS threat-intelligence data"),
    "certspotter": SourceInfo("Cert Spotter", "Certificate Transparency API"),
    "urlscan": SourceInfo("urlscan.io", "Public web-scan index"),
    "wayback": SourceInfo("Wayback Machine", "Internet Archive URL index"),
    "threatminer": SourceInfo("ThreatMiner", "Public passive-DNS intelligence"),
}


def normalize_domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if "://" in value:
        value = urllib.parse.urlsplit(value).hostname or ""
    if "/" in value or ":" in value or not value:
        raise ValueError(f"Invalid domain: {value!r}")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Invalid internationalized domain: {value!r}") from exc
    if not DOMAIN_RE.fullmatch(value):
        raise ValueError(f"Invalid domain: {value!r}")
    return value


def in_scope(host: str, root: str) -> bool:
    host = host.lower().rstrip(".")
    return host == root or host.endswith("." + root)


def _get(url: str, timeout: float, retries: int = 2) -> bytes:
    last_error: Exception | None = None
    for attempt in range(retries + 1):
        request = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "application/json,text/plain,text/html,*/*"},
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                if response.status != 200:
                    raise RuntimeError(f"HTTP {response.status}")
                return response.read(12 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            last_error = RuntimeError(f"HTTP {exc.code}")
            if exc.code not in (429, 500, 502, 503, 504) or attempt == retries:
                raise last_error from exc
            retry_after = exc.headers.get("Retry-After")
            try:
                delay = min(8.0, max(0.5, float(retry_after))) if retry_after else 0.6 * (2 ** attempt)
            except ValueError:
                delay = 0.6 * (2 ** attempt)
            time.sleep(delay)
        except (urllib.error.URLError, TimeoutError) as exc:
            last_error = exc
            if attempt == retries:
                raise
            time.sleep(0.5 * (2 ** attempt))
    raise RuntimeError(str(last_error or "Request failed"))


def _clean_names(values, root: str) -> set[str]:
    found: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            continue
        for candidate in value.splitlines():
            host = candidate.strip().lower().rstrip(".").removeprefix("*.")
            if host and in_scope(host, root):
                found.add(host)
    return found


def query_crtsh(root: str, timeout: float) -> set[str]:
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": "%25." + root, "output": "json"})
    data = json.loads(_get(url, timeout).decode("utf-8", errors="replace"))
    return _clean_names((row.get("name_value", "") for row in data if isinstance(row, dict)), root) if isinstance(data, list) else set()


def query_hackertarget(root: str, timeout: float) -> set[str]:
    url = "https://api.hackertarget.com/hostsearch/?" + urllib.parse.urlencode({"q": root})
    text = _get(url, timeout).decode("utf-8", errors="replace")
    if "error" in text.lower()[:100] or "API count exceeded" in text:
        raise RuntimeError(text.strip()[:180])
    return _clean_names((line.split(",", 1)[0] for line in text.splitlines()), root)


def query_otx(root: str, timeout: float) -> set[str]:
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(root)}/passive_dns"
    data = json.loads(_get(url, timeout).decode("utf-8", errors="replace"))
    rows = data.get("passive_dns", []) if isinstance(data, dict) else []
    return _clean_names((row.get("hostname", "") for row in rows if isinstance(row, dict)), root)


def query_certspotter(root: str, timeout: float) -> set[str]:
    params = urllib.parse.urlencode({"domain": root, "include_subdomains": "true", "expand": "dns_names"})
    data = json.loads(_get("https://api.certspotter.com/v1/issuances?" + params, timeout).decode("utf-8", errors="replace"))
    names = []
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict):
                names.extend(row.get("dns_names", []))
    return _clean_names(names, root)


def query_urlscan(root: str, timeout: float) -> set[str]:
    params = urllib.parse.urlencode({"q": f"domain:{root}", "size": "1000"})
    data = json.loads(_get("https://urlscan.io/api/v1/search/?" + params, timeout).decode("utf-8", errors="replace"))
    names = []
    for row in data.get("results", []) if isinstance(data, dict) else []:
        if not isinstance(row, dict):
            continue
        page = row.get("page", {})
        task = row.get("task", {})
        if isinstance(page, dict):
            names.append(page.get("domain", ""))
            url = page.get("url", "")
            if url:
                names.append(urllib.parse.urlsplit(url).hostname or "")
        if isinstance(task, dict):
            names.append(task.get("domain", ""))
    return _clean_names(names, root)


def query_wayback(root: str, timeout: float) -> set[str]:
    params = urllib.parse.urlencode({
        "url": f"*.{root}/*", "output": "json", "fl": "original", "collapse": "urlkey", "filter": "statuscode:200"
    })
    data = _get("https://web.archive.org/cdx/search/cdx?" + params, timeout).decode("utf-8", errors="replace")
    names = []
    for line in data.splitlines():
        if line.startswith("["):
            try:
                row = json.loads(line)
                if isinstance(row, list) and row:
                    names.append(urllib.parse.urlsplit(str(row[0])).hostname or "")
            except json.JSONDecodeError:
                continue
    return _clean_names(names, root)


def query_threatminer(root: str, timeout: float) -> set[str]:
    params = urllib.parse.urlencode({"q": root, "rt": "5"})
    data = json.loads(_get("https://api.threatminer.org/v2/domain.php?" + params, timeout).decode("utf-8", errors="replace"))
    rows = data.get("results", []) if isinstance(data, dict) else []
    return _clean_names(rows, root)


SOURCES = {
    "crtsh": query_crtsh,
    "hackertarget": query_hackertarget,
    "otx": query_otx,
    "certspotter": query_certspotter,
    "urlscan": query_urlscan,
    "wayback": query_wayback,
    "threatminer": query_threatminer,
}
DEFAULT_SOURCES = list(SOURCES)


def enumerate_subdomains(root: str, sources: Iterable[str], timeout: float = 20.0, workers: int = 5):
    root = normalize_domain(root)
    selected = list(dict.fromkeys(sources))
    unknown = sorted(set(selected) - SOURCES.keys())
    if unknown:
        raise ValueError("Unknown source(s): " + ", ".join(unknown))
    if not selected:
        raise ValueError("Select at least one source.")
    results: dict[str, set[str]] = {}
    errors: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(selected)))) as pool:
        futures = {pool.submit(SOURCES[name], root, timeout): name for name in selected}
        for future in as_completed(futures):
            name = futures[future]
            try:
                results[name] = future.result()
            except Exception as exc:
                errors[name] = str(exc)[:240]
    merged: dict[str, list[str]] = {}
    for source, hosts in results.items():
        for host in hosts:
            if in_scope(host, root):
                merged.setdefault(host, []).append(source)
    stamp = time.time()
    findings = [
        {"domain": host, "sources": sorted(source_names), "discovered_at": stamp}
        for host, source_names in sorted(merged.items())
    ]
    return findings, errors
