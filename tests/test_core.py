import pytest
from sefofinder.core import normalize_domain, in_scope


@pytest.mark.parametrize("value,expected", [
    ("Example.COM", "example.com"),
    ("*.example.com", "example.com"),
    ("https://example.com/path", "example.com"),
])
def test_normalize_domain(value, expected):
    assert normalize_domain(value) == expected


@pytest.mark.parametrize("value", ["", "localhost", "https://", "example.com/path", "-bad.example.com"])
def test_reject_invalid_domain(value):
    with pytest.raises(ValueError):
        normalize_domain(value)


def test_scope_is_label_aware():
    assert in_scope("api.example.com", "example.com")
    assert in_scope("example.com", "example.com")
    assert not in_scope("notexample.com", "example.com")
    assert not in_scope("example.com.attacker.test", "example.com")


def test_clean_names_filters_out_of_scope_and_wildcards():
    from sefofinder.core import _clean_names
    assert _clean_names(["*.api.example.com\nnotexample.com", "EXAMPLE.COM."], "example.com") == {
        "api.example.com", "example.com"
    }


def test_otx_parser(monkeypatch):
    import json
    import sefofinder.core as core
    payload = {"passive_dns": [{"hostname": "api.example.com"}, {"hostname": "badexample.com"}]}
    monkeypatch.setattr(core, "_get", lambda *_args, **_kwargs: json.dumps(payload).encode())
    assert core.query_otx("example.com", 5) == {"api.example.com"}


def test_certspotter_parser(monkeypatch):
    import json
    import sefofinder.core as core
    payload = [{"dns_names": ["www.example.com", "*.dev.example.com", "other.test"]}]
    monkeypatch.setattr(core, "_get", lambda *_args, **_kwargs: json.dumps(payload).encode())
    assert core.query_certspotter("example.com", 5) == {"www.example.com", "dev.example.com"}


def test_all_default_sources_registered():
    from sefofinder.core import DEFAULT_SOURCES, SOURCES
    assert len(DEFAULT_SOURCES) == 7
    assert set(DEFAULT_SOURCES) == set(SOURCES)
