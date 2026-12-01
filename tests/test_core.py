import json

import pytest

from sefofinder import core

# ---------------------------------------------------------------------------
# Domain normalisation and scope
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value,expected",
    [
        ("Example.COM", "example.com"),
        ("*.example.com", "example.com"),
        ("*.*.example.com", "example.com"),
        ("example.com.", "example.com"),
        ("https://example.com/path", "example.com"),
        ("//example.com/path", "example.com"),
        ("https://user:pass@example.com:8443/x", "example.com"),
        ("example.com:443", "example.com"),
        ("пример.рф", "xn--e1afmkfd.xn--p1ai"),
        ("  sub.example.com  ", "sub.example.com"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
    ],
)
def test_normalize_domain(value, expected):
    assert core.normalize_domain(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "  ",
        "localhost",
        "https://",
        "example.com/path",
        "-bad.example.com",
        "bad-.example.com",
        "exa mple.com",
        "example..com",
        "*..example.com",
        None,
        123,
        "example.com:notaport",
        "under_score.example.com",
        "1.2.3.4",
        "example.123",
    ],
)
def test_reject_invalid_domain(value):
    with pytest.raises(ValueError):
        core.normalize_domain(value)


def test_scope_is_label_aware():
    assert core.in_scope("api.example.com", "example.com")
    assert core.in_scope("example.com", "example.com")
    assert core.in_scope("API.Example.com.", "example.com.")
    assert not core.in_scope("notexample.com", "example.com")
    assert not core.in_scope("example.com.attacker.test", "example.com")
    assert not core.in_scope("example.come", "example.com")
    assert not core.in_scope("", "example.com")


def test_clean_names_filters_out_of_scope_and_normalises():
    values = [
        "*.api.example.com\nnotexample.com",
        "EXAMPLE.COM.",
        "https://www.example.com/login",
        ' "dev.example.com" ',
        "a.example.com,b.example.com",
        "bad-.example.com",
        "example.com:8443",
        None,
        "",
    ]
    assert core._clean_names(values, "example.com") == {
        "api.example.com",
        "example.com",
        "www.example.com",
        "dev.example.com",
        "a.example.com",
        "b.example.com",
    }


def test_snippet_extracts_html_title():
    assert core._snippet(b"<html><head><title>429 Too Many Requests</title></head></html>") == "429 Too Many Requests"


# ---------------------------------------------------------------------------
# Parsers (network mocked at the JSON/body level)
# ---------------------------------------------------------------------------


def test_crtsh_uses_single_encoded_like_pattern(monkeypatch):
    captured = {}

    def fake_fetch_json(url, *_args, **_kwargs):
        captured["url"] = url
        return [{"name_value": "a.example.com\nexample.com", "common_name": "a.example.com"}]

    monkeypatch.setattr(core, "_fetch_json", fake_fetch_json)
    assert core.query_crtsh("example.com", 5) == {"a.example.com", "example.com"}
    # Regression: "%.example.com" must be encoded once (%25), not twice (%2525).
    assert "q=%25.example.com" in captured["url"]
    assert "%2525" not in captured["url"]


def test_crtsh_rejects_non_list(monkeypatch):
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: {"nope": True})
    with pytest.raises(core.SourceError):
        core.query_crtsh("example.com", 5)


def test_hackertarget_parses_csv(monkeypatch):
    body = b"www.example.com,93.184.216.34\napi.example.com,93.184.216.35\n"
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: body)
    assert core.query_hackertarget("example.com", 5) == {"www.example.com", "api.example.com"}


@pytest.mark.parametrize(
    "body",
    [
        b"error invalid host",
        b"error check your search parameter",
        b"API count exceeded - Increase Quota with Membership",
    ],
)
def test_hackertarget_surfaces_errors(monkeypatch, body):
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: body)
    with pytest.raises(core.SourceError):
        core.query_hackertarget("example.com", 5)


def test_otx_parser_and_pagination(monkeypatch):
    pages = {
        1: {"has_next": True, "passive_dns": [{"hostname": "a.example.com"}]},
        2: {"has_next": False, "passive_dns": [{"hostname": "b.example.com"}, {"hostname": "badexample.com"}]},
    }

    def fake_fetch_json(url, *_a, **_k):
        assert "page=" in url
        return pages[int(url.rsplit("page=", 1)[1])]

    monkeypatch.setattr(core, "_fetch_json", fake_fetch_json)
    assert core.query_otx("example.com", 5) == {"a.example.com", "b.example.com"}


def test_certspotter_parser_and_pagination(monkeypatch):
    first = [{"id": f"id{i}", "dns_names": [f"h{i}.example.com"]} for i in range(100)]
    second = [{"id": "z", "dns_names": ["www.example.com", "*.dev.example.com", "other.test"]}]
    calls = {"n": 0}

    def fake_fetch_json(url, *_a, **_k):
        calls["n"] += 1
        if calls["n"] == 1:
            assert "after=" not in url
            return first
        assert "after=id99" in url
        return second

    monkeypatch.setattr(core, "_fetch_json", fake_fetch_json)
    result = core.query_certspotter("example.com", 5)
    assert "www.example.com" in result and "dev.example.com" in result
    assert "other.test" not in result
    assert calls["n"] == 2


def test_urlscan_parser_includes_canonical(monkeypatch):
    payload = {
        "results": [
            {
                "page": {"domain": "www.example.com", "url": "https://www.example.com/x"},
                "task": {"domain": "www.example.com"},
            },
            {"canonical": {"page": {"url": "https://api.example.com:8443/"}}, "task": {"domain": ""}},
        ]
    }
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    assert core.query_urlscan("example.com", 5) == {"www.example.com", "api.example.com"}


def test_wayback_parser(monkeypatch):
    body = b'["http://a.example.com/1"]\n["https://b.example.com:8443/x"]\nnot-json\n'
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: body)
    assert core.query_wayback("example.com", 5) == {"a.example.com", "b.example.com"}


def test_wayback_surfaces_html_error(monkeypatch):
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: b"<html><title>429 Too Many Requests</title></html>")
    with pytest.raises(core.SourceError):
        core.query_wayback("example.com", 5)


def test_rapiddns_parses_table_rows(monkeypatch):
    cell = (
        '<tr>\n  <th scope="row ">{i}</th>\n  <td>{host}</td>\n'
        '  <td><a href="/sameip/x">x</a></td>\n  <td>A</td>\n</tr>'
    )
    hosts = ["a.example.com", "badexample.com", "*.c.example.com"]
    rows = "".join(cell.format(i=i, host=host) for i, host in enumerate(hosts, 1))
    body = f"<html><table><tbody>{rows}</tbody></table></html>".encode()
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: body)
    assert core.query_rapiddns("example.com", 5) == {"a.example.com", "c.example.com"}


def test_rapiddns_detects_block_page(monkeypatch):
    body = b"<html><head><title>Just a moment...</title></head></html>"
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: body)
    with pytest.raises(core.SourceError, match="bot-protection"):
        core.query_rapiddns("example.com", 5)


def test_mnemonic_parser_and_pagination(monkeypatch):
    pages = {
        0: {"responseCode": 200, "count": 3, "data": [{"query": "a.example.com"}, {"query": "tesla.com"}]},
        2: {"responseCode": 200, "count": 3, "data": [{"query": "b.example.com", "rrname": "b.example.com"}]},
    }

    def fake_fetch_json(url, *_a, **_k):
        offset = int(url.rsplit("offset=", 1)[1])
        return pages[offset]

    monkeypatch.setattr(core, "_fetch_json", fake_fetch_json)
    assert core.query_mnemonic("example.com", 5) == {"a.example.com", "b.example.com"}


def test_mnemonic_surfaces_error_status(monkeypatch):
    payload = {"responseCode": 404, "messages": [{"message": "no data found"}]}
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    with pytest.raises(core.SourceError, match="no data found"):
        core.query_mnemonic("example.com", 5)


def test_commoncrawl_parses_jsonl_and_caches_index(monkeypatch):
    monkeypatch.setitem(core._CC_INDEX_CACHE, "urls", ["https://index.example/cc-index"])
    body = b'{"url": "https://a.example.com/x"}\n{"url": "http://b.example.com:8080/y"}\nnot-json\n'
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: body)
    assert core.query_commoncrawl("example.com", 5) == {"a.example.com", "b.example.com"}


def test_commoncrawl_falls_back_to_older_index(monkeypatch):
    monkeypatch.setitem(core._CC_INDEX_CACHE, "urls", ["https://new.example/cc", "https://old.example/cc"])
    calls = []

    def fake_fetch(url, *_a, **_k):
        calls.append(url)
        if url.startswith("https://new.example"):
            return b"<html>504 Gateway Time-out</html>"
        return b'{"url": "https://a.example.com/"}\n'

    monkeypatch.setattr(core, "_fetch", fake_fetch)
    assert core.query_commoncrawl("example.com", 5) == {"a.example.com"}
    assert len(calls) == 2


def test_commoncrawl_no_captures_is_not_an_error(monkeypatch):
    monkeypatch.setitem(core._CC_INDEX_CACHE, "urls", ["https://index.example/cc-index"])

    def fake_fetch(url, *_a, **_k):
        raise core.SourceError('HTTP 404: {"message": "No Captures found for: example.com"}')

    monkeypatch.setattr(core, "_fetch", fake_fetch)
    assert core.query_commoncrawl("example.com", 5) == set()


def test_subdomaincenter_parses_array(monkeypatch):
    payload = ["a.example.com", "*.b.example.com", "badexample.com", None]
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    assert core.query_subdomaincenter("example.com", 5) == {"a.example.com", "b.example.com"}


def test_subdomaincenter_surfaces_busy_error(monkeypatch):
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: {"error": "server busy"})
    with pytest.raises(core.SourceError, match="server busy"):
        core.query_subdomaincenter("example.com", 5)


def test_arquivo_parser(monkeypatch):
    body = b'{"url": "https://a.example.com/1"}\n{"url": "https://b.example.com:8443/x"}\n'
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: body)
    assert core.query_arquivo("example.com", 5) == {"a.example.com", "b.example.com"}


def test_anubis_parses_array(monkeypatch):
    payload = ["a.example.com", "*.b.example.com", "badexample.com", 7, None]
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    assert core.query_anubis("example.com", 5) == {"a.example.com", "b.example.com"}


def test_anubis_accepts_wrapped_object(monkeypatch):
    payload = {"subdomains": ["a.example.com"]}
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    assert core.query_anubis("example.com", 5) == {"a.example.com"}


def test_dnsdumpster_posts_target_and_parses_rows(monkeypatch):
    captured = {}

    def fake_fetch(url, *_a, **kwargs):
        captured["url"] = url
        captured["data"] = kwargs.get("data")
        return (
            b"<table><tbody><tr><td>a.example.com</td><td>1.2.3.4<br></td></tr>"
            b"<tr><td>badexample.com</td><td>1.2.3.5</td></tr></tbody></table>"
        )

    monkeypatch.setattr(core, "_fetch", fake_fetch)
    assert core.query_dnsdumpster("example.com", 5) == {"a.example.com"}
    assert captured["url"] == "https://dnsdumpster.com/htmld/"
    assert captured["data"] == b"target=example.com"


def test_dnsdumpster_detects_throttling(monkeypatch):
    body = b"<html><body>You have exceeded the free limit, please wait.</body></html>"
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: body)
    with pytest.raises(core.SourceError, match="throttled"):
        core.query_dnsdumpster("example.com", 5)


def test_chaos_prefixes_relative_labels(monkeypatch):
    monkeypatch.setenv("CHAOS_KEY", "dummy")
    payload = {"domain": "example.com", "subdomains": ["dev", "api.example.com", "badexample.com"]}
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    assert core.query_chaos("example.com", 5) == {"dev.example.com", "api.example.com"}
    monkeypatch.delenv("CHAOS_KEY")


def test_chaos_requires_key(monkeypatch):
    monkeypatch.delenv("CHAOS_KEY", raising=False)
    monkeypatch.delenv("PDCP_API_KEY", raising=False)
    with pytest.raises(core.SourceError, match="CHAOS_KEY"):
        core.query_chaos("example.com", 5)


def test_virustotal_paginates_with_cursor(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "dummy")
    pages = [
        {"data": [{"id": "a.example.com"}], "meta": {"cursor": "page2"}},
        {"data": [{"id": "b.example.com"}, {"id": "badexample.com"}], "meta": {}},
    ]
    calls = []

    def fake_fetch_json(url, *_a, **_k):
        calls.append(url)
        return pages[len(calls) - 1]

    monkeypatch.setattr(core, "_fetch_json", fake_fetch_json)
    assert core.query_virustotal("example.com", 5) == {"a.example.com", "b.example.com"}
    assert "cursor=page2" in calls[1]
    monkeypatch.delenv("VIRUSTOTAL_API_KEY")


def test_virustotal_requires_key(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("VT_API_KEY", raising=False)
    with pytest.raises(core.SourceError, match="VIRUSTOTAL_API_KEY"):
        core.query_virustotal("example.com", 5)


def test_netlas_reads_nested_data_domain(monkeypatch):
    monkeypatch.setenv("NETLAS_API_KEY", "dummy")
    payload = {
        "items": [
            {"data": {"domain": "a.example.com"}},
            {"data": {"domain": "badexample.com"}},
            {"data": {}},
        ]
    }
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    assert core.query_netlas("example.com", 5) == {"a.example.com"}
    monkeypatch.delenv("NETLAS_API_KEY")


def test_netlas_surfaces_daily_limit(monkeypatch):
    monkeypatch.setenv("NETLAS_API_KEY", "dummy")
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: {"error": "daily request limit exceeded"})
    with pytest.raises(core.SourceError, match="daily request limit"):
        core.query_netlas("example.com", 5)
    monkeypatch.delenv("NETLAS_API_KEY")


def test_crtname_parses_json_objects(monkeypatch):
    body = b'[{"sub": "tesla.com"}, {"sub": "auth.tesla.com"}, {"sub": "badexample.org"}]'
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: body)
    assert core.query_crtname("tesla.com", 5) == {"tesla.com", "auth.tesla.com"}


def test_crtname_parses_plain_text(monkeypatch):
    body = b"tesla.com\nauth.tesla.com\nbadexample.org\n*.wild.tesla.com\n"
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: body)
    assert core.query_crtname("tesla.com", 5) == {"tesla.com", "auth.tesla.com", "wild.tesla.com"}


def test_crtname_rejects_html(monkeypatch):
    monkeypatch.setattr(core, "_fetch", lambda *_a, **_k: b"<html>blocked</html>")
    with pytest.raises(core.SourceError, match="HTML"):
        core.query_crtname("tesla.com", 5)


def test_scanmalware_merges_records_and_subdomains(monkeypatch):
    payload = {
        "dns_records": [{"domain": "a.example.com"}, "junk"],
        "subdomains": ["b.example.com", "badexample.com", 5],
        "subdomains_unresolved": ["c.example.com"],
    }
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    assert core.query_scanmalware("example.com", 5) == {
        "a.example.com",
        "b.example.com",
        "c.example.com",
    }


def test_scanmalware_keeps_partial_data_despite_error(monkeypatch):
    payload = {"dns_records": [{"domain": "a.example.com"}], "error": "back pressure"}
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    assert core.query_scanmalware("example.com", 5) == {"a.example.com"}


def test_scanmalware_surfaces_error_when_empty(monkeypatch):
    payload = {"dns_records": [], "subdomains": [], "error": "CT data temporarily unavailable"}
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    with pytest.raises(core.SourceError, match="temporarily unavailable"):
        core.query_scanmalware("example.com", 5)


def test_hudsonrock_collects_url_buckets(monkeypatch):
    payload = {
        "data": {
            "all_urls": [{"url": "https://sso.example.com/adfs/ls"}, {"url": "https://example.com/"}],
            "employees_urls": [{"url": "https://vpn.example.com/"}],
            "clients_urls": [{"url": "https://badexample.org/x"}],
        }
    }
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    assert core.query_hudsonrock("example.com", 5) == {
        "sso.example.com",
        "example.com",
        "vpn.example.com",
    }


def test_hudsonrock_tolerates_missing_data(monkeypatch):
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: {"total": 0})
    assert core.query_hudsonrock("example.com", 5) == set()


def test_env_key_aliases(monkeypatch):
    monkeypatch.setenv("PDCP_API_KEY", "chaos-alias")
    assert core._env_key("chaos") == "chaos-alias"
    monkeypatch.setenv("CHAOS_KEY", "chaos-primary")
    assert core._env_key("chaos") == "chaos-primary"
    monkeypatch.delenv("CHAOS_KEY")
    monkeypatch.delenv("PDCP_API_KEY")


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def test_default_sources_split_keyless_and_keyed():
    assert core.KEYED_SOURCES == {"otx", "chaos", "virustotal", "netlas"}
    assert set(core.DEFAULT_SOURCES) == set(core.SOURCES) - core.KEYED_SOURCES
    assert set(core.default_sources()) == set(core.DEFAULT_SOURCES)  # no keys in the environment


def test_default_sources_enable_keyed_sources_when_keys_exist(monkeypatch):
    monkeypatch.setenv("OTX_API_KEY", "dummy")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "dummy")
    enabled = set(core.default_sources())
    assert {"otx", "virustotal"} <= enabled
    assert "chaos" not in enabled and "netlas" not in enabled


def test_enumerate_merges_attribution_and_isolates_errors(monkeypatch):
    def good(root, *_args):
        return {"a.example.com", "example.com"}

    def bad(*_args):
        raise core.SourceError("boom")

    monkeypatch.setitem(core.SOURCES, "good", good)
    monkeypatch.setitem(core.SOURCES, "bad", bad)
    findings, errors = core.enumerate_subdomains("example.com", ["good", "bad"], timeout=5, workers=2)
    assert [item["domain"] for item in findings] == ["a.example.com", "example.com"]
    assert all(item["sources"] == ["good"] for item in findings)
    assert errors == {"bad": "boom"}


def test_enumerate_rejects_unknown_source():
    with pytest.raises(ValueError, match="Unknown source"):
        core.enumerate_subdomains("example.com", ["doesnotexist"])


def test_enumerate_requires_a_source():
    with pytest.raises(ValueError):
        core.enumerate_subdomains("example.com", [])


def test_findings_are_json_serialisable(monkeypatch):
    monkeypatch.setitem(core.SOURCES, "good", lambda *_a: {"a.example.com"})
    findings, _ = core.enumerate_subdomains("example.com", ["good"])
    assert json.loads(json.dumps(findings))[0]["domain"] == "a.example.com"
