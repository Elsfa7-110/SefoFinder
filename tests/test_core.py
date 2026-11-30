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
    ["", "  ", "localhost", "https://", "example.com/path", "-bad.example.com", "bad-.example.com",
     "exa mple.com", "example..com", "*..example.com", None, 123,
     "example.com:notaport", "under_score.example.com", "1.2.3.4", "example.123"],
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


def test_threatminer_parser(monkeypatch):
    payload = {"status_code": "200", "results": ["a.example.com", "badexample.com"]}
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    assert core.query_threatminer("example.com", 5) == {"a.example.com"}


def test_threatminer_non_200_raises(monkeypatch):
    payload = {"status_code": "404", "status_message": "not found"}
    monkeypatch.setattr(core, "_fetch_json", lambda *_a, **_k: payload)
    with pytest.raises(core.SourceError, match="not found"):
        core.query_threatminer("example.com", 5)


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def test_all_default_sources_registered():
    assert len(core.DEFAULT_SOURCES) == 7
    assert set(core.DEFAULT_SOURCES) == set(core.SOURCES)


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
