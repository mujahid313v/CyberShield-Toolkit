"""Tests for phishing URL detector module."""

from cybershield.phishing_detector import analyze_url


def test_empty_url():
    res = analyze_url("")
    assert res["score"] == 0
    assert res["risk"] == "Low"
    assert "cannot be empty" in res["reasons"][0]


def test_safe_url():
    res = analyze_url("https://www.example.com/login")
    assert res["score"] == 0
    assert res["risk"] == "Low"
    assert "No obvious phishing indicators" in res["reasons"][0]


def test_missing_https():
    res = analyze_url("http://www.example.com")
    assert res["score"] >= 15
    assert any("HTTPS" in r for r in res["reasons"])


def test_ip_address_host():
    res = analyze_url("https://192.168.1.1/login")
    assert res["score"] >= 35
    assert any("IP address" in r for r in res["reasons"])


def test_at_symbol():
    res = analyze_url("https://example.com@evil.com/path")
    assert res["score"] >= 30
    assert any("'@' symbol" in r for r in res["reasons"])


def test_long_url():
    long_url = "https://example.com/" + "a" * 80
    res = analyze_url(long_url)
    assert res["score"] >= 15
    assert any("unusually long" in r for r in res["reasons"])


def test_punycode():
    res = analyze_url("https://xn--exmple-cua.com")
    assert res["score"] >= 25
    assert any("punycode" in r for r in res["reasons"])


def test_suspicious_tld():
    res = analyze_url("https://login.example.xyz")
    assert res["score"] >= 20
    assert any("TLD" in r for r in res["reasons"])


def test_excessive_subdomains():
    res = analyze_url("https://a.b.c.d.example.com")
    assert res["score"] >= 15
    assert any("subdomains" in r for r in res["reasons"])
