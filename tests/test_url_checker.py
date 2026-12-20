
"""Тесты модуля проверки URL."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from phishguard import url_checker  # noqa: E402


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.com", "https://example.com"),
        ("example.com", "http://example.com"),
        ("HTTPS://EXAMPLE.COM", "https://example.com"),
        ("https://www.google.com/", "https://www.google.com/"),
        ("", ""),
    ],
)
def test_normalize_url(url, expected):
    assert url_checker.normalize_url(url) == expected


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("example.com", "example.com"),
        ("www.example.com", "example.com"),
        ("sub.example.com", "example.com"),
        ("shop.example.co.uk", "example.co.uk"),
        ("login.company.com.tr", "company.com.tr"),
        ("a.b.example.com", "example.com"),
        ("localhost", "localhost"),
    ],
)
def test_registrable_domain(host, expected):
    assert url_checker.registrable_domain(host) == expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://bit.ly/abc", True),
        ("https://sub.bit.ly/abc", True),
        ("https://example.com", False),
        ("https://tinyurl.com/test", True),
    ],
)
def test_shortener_detection(url, expected):
    report = url_checker.check_url(url)
    assert report.is_shortener is expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://192.168.1.1/login", True),
        ("http://999.999.999.999/login", False),
        ("http://[2001:db8::1]/login", True),
    ],
)
def test_ip_host_detection(url, expected):
    report = url_checker.check_url(url)
    assert report.has_ip_host is expected


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/login",
        "https://example.com/search?q=python",
        "https://www.google.com/",
    ],
)
def test_normal_url_has_no_suspicious_characters(url):
    report = url_checker.check_url(url)
    assert report.has_suspicious_chars is False


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/path/../login",
        "https://example.com/login%2Fadmin",
        "https://apple.com@evil.ru/login",
    ],
)
def test_suspicious_url_characters_are_detected(url):
    report = url_checker.check_url(url)
    assert report.has_suspicious_chars is True


@pytest.mark.parametrize(
    "url",
    [
        "https://xn--80ak6aa92e.com/",
        "https://login.xn--e1afmkfd.xn--p1ai/",
    ],
)
def test_punycode_detection(url):
    report = url_checker.check_url(url)
    assert report.has_punycode is True


@pytest.mark.parametrize(
    "url",
    [
        "",
        "not a url",
        "https://",
        "http://[invalid-ipv6",
        "https://example.com:invalid/",
    ],
)
def test_invalid_url_does_not_crash(url):
    report = url_checker.check_url(url)
    assert report is not None
    assert 0.0 <= report.score <= 100.0


def test_www_is_not_added_during_normalization():
    report = url_checker.check_url("192.168.1.1/login")
    assert report.normalized_url == "http://192.168.1.1/login"


def test_brand_in_subdomain_is_detected():
    report = url_checker.check_url(
        "https://sberbank.secure-login.ru/verify"
    )
    assert report.score > 0
    assert any("sberbank" in reason for reason in report.reasons)


def test_score_is_within_valid_range():
    report = url_checker.check_url(
        "http://xn--sberbank-80ak6aa92e.a.bit.ly/login"
    )
    assert 0.0 <= report.score <= 100.0


def test_stage_result_contains_url_information():
    report = url_checker.check_url("https://example.com")
    result = url_checker.stage_result(report)

    assert result.stage == "url"
    assert result.score == report.score
    assert result.details["normalized_url"] == report.normalized_url
    assert result.details["registrable_domain"] == "example.com"
