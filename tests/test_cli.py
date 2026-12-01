import json

import pytest

from sefofinder import cli


@pytest.fixture
def fake_enumerate(monkeypatch):
    calls = []

    def fake(root, sources, timeout, workers):
        calls.append((root, list(sources), timeout, workers))
        return (
            [
                {"domain": "api.example.com", "sources": ["crtsh"], "discovered_at": 1700000000.0},
                {"domain": "example.com", "sources": ["crtsh", "urlscan"], "discovered_at": 1700000000.0},
            ],
            {},
        )

    monkeypatch.setattr(cli, "enumerate_subdomains", fake)
    return calls


def test_json_output_is_clean_json_on_stdout(capsys, fake_enumerate):
    assert cli.main(["-d", "example.com", "--json"]) == 0
    out, err = capsys.readouterr()
    records = json.loads(out)  # must be valid JSON: no banner mixed in
    assert [item["domain"] for item in records] == ["api.example.com", "example.com"]
    assert "SefoFinder" in err


def test_quiet_suppresses_banner(capsys, fake_enumerate):
    assert cli.main(["-d", "example.com", "-q", "--json"]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)
    assert err == ""


def test_text_output_one_host_per_line(capsys, fake_enumerate):
    assert cli.main(["-d", "example.com", "-q"]) == 0
    out, _ = capsys.readouterr()
    assert out.splitlines() == ["api.example.com", "example.com"]


def test_zero_results_is_success(capsys, monkeypatch):
    monkeypatch.setattr(cli, "enumerate_subdomains", lambda *a, **k: ([], {}))
    assert cli.main(["-d", "example.com", "-q", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_all_sources_failing_returns_1(capsys, monkeypatch):
    monkeypatch.setattr(cli, "enumerate_subdomains", lambda *a, **k: ([], {"crtsh": "HTTP 502"}))
    assert cli.main(["-d", "example.com", "-q", "-s", "crtsh"]) == 1
    assert "All selected sources failed" in capsys.readouterr().err


def test_partial_source_failure_still_succeeds(capsys, fake_enumerate, monkeypatch):
    def flaky(root, sources, timeout, workers):
        return (
            [{"domain": "a.example.com", "sources": ["urlscan"], "discovered_at": 1.0}],
            {"crtsh": "HTTP 502"},
        )

    monkeypatch.setattr(cli, "enumerate_subdomains", flaky)
    assert cli.main(["-d", "example.com", "-q", "--json"]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)[0]["domain"] == "a.example.com"
    assert "crtsh" in err


def test_csv_and_txt_output(tmp_path, fake_enumerate):
    csv_path = tmp_path / "out.csv"
    assert cli.main(["-d", "example.com", "-q", "-o", str(csv_path)]) == 0
    text = csv_path.read_text(encoding="utf-8")
    assert text.splitlines()[0] == "domain,sources,discovered_at"
    assert "api.example.com,crtsh," in text

    txt_path = tmp_path / "nested" / "out.txt"
    assert cli.main(["-d", "example.com", "-q", "-o", str(txt_path)]) == 0
    assert txt_path.read_text(encoding="utf-8").splitlines() == ["api.example.com", "example.com"]


def test_domain_list_and_dedupe(tmp_path, fake_enumerate, capsys):
    path = tmp_path / "domains.txt"
    path.write_text("\ufeff# comment\nexample.com\n\nEXAMPLE.COM.\n", encoding="utf-8")
    assert cli.main(["-dL", str(path), "-q", "--json"]) == 0
    assert len(fake_enumerate) == 1
    assert fake_enumerate[0][0] == "example.com"


def test_unknown_source_exits_with_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["-d", "example.com", "-s", "bogus"])
    assert exc.value.code == 2
    assert "Unknown source" in capsys.readouterr().err


def test_domain_and_domain_list_are_mutually_exclusive(capsys, tmp_path):
    path = tmp_path / "domains.txt"
    path.write_text("example.com\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        cli.main(["-d", "example.com", "-dL", str(path)])
    assert "not both" in capsys.readouterr().err


def test_no_input_and_tty_errors(capsys, monkeypatch):
    class Tty:
        def isatty(self):
            return True

    monkeypatch.setattr(cli.sys, "stdin", Tty())
    with pytest.raises(SystemExit):
        cli.main([])
    assert "Provide --domain" in capsys.readouterr().err


def test_list_sources_and_credits(capsys):
    assert cli.main(["--list-sources"]) == 0
    out = capsys.readouterr().out
    for source in (
        "crtsh",
        "hackertarget",
        "certspotter",
        "urlscan",
        "wayback",
        "arquivo",
        "rapiddns",
        "mnemonic",
        "commoncrawl",
        "subdomaincenter",
        "anubis",
        "dnsdumpster",
        "crtname",
        "scanmalware",
        "hudsonrock",
    ):
        assert source in out
    for removed in ("threatminer", "otx", "chaos", "virustotal", "netlas"):
        assert removed not in out
    assert cli.main(["--credits"]) == 0
    assert "Elsfa7-110" in capsys.readouterr().out
