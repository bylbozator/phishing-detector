"""Тесты этапа 2: разбор признаков страницы и подсчёт баллов.

Скоринг (_score) — чистая функция, браузер не нужен. Тесты строят
PageFeatures руками и проверяют, какие правила сработали.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from phishguard.models import CertInfo, FormInfo, IframeInfo, PageFeatures  # noqa: E402
from phishguard.page_analyzer import (  # noqa: E402
    RULES,
    _collect_external_hosts,
    _fmt_date,
    _score,
)


def make_features(**kwargs) -> PageFeatures:
    defaults = dict(
        title="Example",
        final_url="https://example.com/login",
        page_text="",
        forms=[],
        iframes=[],
        external_hosts=[],
        login_keywords=[],
        brand_names=[],
        has_login_form=False,
        html_size=1000,
        cert=CertInfo(),
    )
    defaults.update(kwargs)
    return PageFeatures(**defaults)


# --- iframe / скрытые поля (зона Кузнецова по issue #7) ---


def test_hidden_external_iframe_adds_score():
    features = make_features(
        iframes=[
            IframeInfo(
                src="https://evil.example/collect",
                host_of_src="evil.example",
                hidden=True,
            )
        ]
    )
    report = _score("https://example.com/login", features)

    assert report.score == RULES["hidden_external_iframe"]
    assert any("скрытый iframe" in r for r in report.reasons)
    assert any("evil.example" in r for r in report.reasons)


def test_visible_external_iframe_does_not_trigger_hidden_rule():
    features = make_features(
        iframes=[
            IframeInfo(
                src="https://widget.example/embed",
                host_of_src="widget.example",
                hidden=False,
            )
        ]
    )
    report = _score("https://example.com/login", features)

    assert report.score == 0.0
    assert not any("скрытый iframe" in r for r in report.reasons)


def test_hidden_same_host_iframe_does_not_trigger_rule():
    features = make_features(
        final_url="https://example.com/login",
        iframes=[
            IframeInfo(
                src="/internal/frame",
                host_of_src="example.com",
                hidden=True,
            )
        ],
    )
    report = _score("https://example.com/login", features)

    assert report.score == 0.0
    assert not any("скрытый iframe" in r for r in report.reasons)


def test_hidden_iframe_on_same_registrable_subdomain_is_not_flagged():
    features = make_features(
        final_url="https://www.example.com/login",
        iframes=[
            IframeInfo(
                src="https://cdn.example.com/widget",
                host_of_src="cdn.example.com",
                hidden=True,
            )
        ],
    )
    report = _score("https://www.example.com/login", features)

    assert report.score == 0.0
    assert not any("скрытый iframe" in r for r in report.reasons)


def test_hidden_iframe_without_host_does_not_trigger_rule():
    features = make_features(
        iframes=[IframeInfo(src="about:blank", host_of_src="", hidden=True)]
    )
    report = _score("https://example.com/login", features)

    assert report.score == 0.0
    assert not any("скрытый iframe" in r for r in report.reasons)


def test_multiple_hidden_external_iframes_accumulate_score():
    features = make_features(
        iframes=[
            IframeInfo(src="https://a.evil/x", host_of_src="a.evil", hidden=True),
            IframeInfo(src="https://b.evil/y", host_of_src="b.evil", hidden=True),
        ]
    )
    report = _score("https://example.com/login", features)

    assert report.score == min(100.0, RULES["hidden_external_iframe"] * 2)
    assert sum("скрытый iframe" in r for r in report.reasons) == 2


def test_form_collects_hidden_fields_in_model():
    form = FormInfo(
        action="/login",
        method="post",
        host_of_action="example.com",
        has_password_field=True,
        visible_fields=["username", "password"],
        hidden_fields=["csrf_token", "redirect_url"],
    )

    assert form.hidden_fields == ["csrf_token", "redirect_url"]
    assert form.has_password_field is True


# --- формы ---


def test_password_form_to_external_host_scores_high():
    features = make_features(
        forms=[
            FormInfo(
                action="https://evil.example/steal",
                method="post",
                host_of_action="evil.example",
                has_password_field=True,
                visible_fields=["email", "password"],
            )
        ],
        has_login_form=True,
    )
    report = _score("https://example.com/login", features)

    assert report.score == RULES["password_form_external"]
    assert any("форму с паролем" in r.lower() or "форма с паролем" in r for r in report.reasons)


def test_non_password_form_to_external_host_scores_lower():
    features = make_features(
        forms=[
            FormInfo(
                action="https://analytics.example/collect",
                method="post",
                host_of_action="analytics.example",
                has_password_field=False,
                visible_fields=["email"],
            )
        ]
    )
    report = _score("https://example.com/login", features)

    assert report.score == RULES["form_action_external"]
    assert any("сторонний хост" in r for r in report.reasons)


def test_form_to_same_host_does_not_trigger_external_rule():
    features = make_features(
        final_url="https://example.com/login",
        forms=[
            FormInfo(
                action="/signin",
                method="post",
                host_of_action="example.com",
                has_password_field=True,
                visible_fields=["password"],
            )
        ],
        has_login_form=True,
    )
    report = _score("https://example.com/login", features)

    assert report.score == 0.0


def test_form_to_same_registrable_subdomain_is_not_flagged():
    features = make_features(
        final_url="https://www.example.com/login",
        forms=[
            FormInfo(
                action="https://accounts.example.com/session",
                method="post",
                host_of_action="accounts.example.com",
                has_password_field=True,
                visible_fields=["password"],
            )
        ],
        has_login_form=True,
    )
    report = _score("https://www.example.com/login", features)

    assert report.score == 0.0
    assert not any("сторонний хост" in r for r in report.reasons)


def test_same_site_host_matching_does_not_strip_letters():
    # регрессия: lstrip("www.") срезал буквы w из walmart.com
    features = make_features(
        final_url="https://walmart.com/login",
        forms=[
            FormInfo(
                action="https://walmart.com/signin",
                method="post",
                host_of_action="walmart.com",
                has_password_field=True,
            )
        ],
        has_login_form=True,
    )
    report = _score("https://walmart.com/login", features)

    assert report.score == 0.0
    assert not any("сторонний хост" in r for r in report.reasons)


# --- редирект ---


def test_redirect_to_different_host_is_flagged():
    features = make_features(final_url="https://phish.example/login")
    report = _score("https://example.com/login", features)

    assert report.score == RULES["redirect_host_changed"]
    assert any("переадресация" in r for r in report.reasons)


def test_redirect_same_host_ignores_www():
    features = make_features(final_url="https://www.example.com/login")
    report = _score("https://example.com/login", features)

    assert report.score == 0.0


def test_redirect_same_registrable_domain_is_not_flagged():
    features = make_features(final_url="https://login.example.com/callback")
    report = _score("https://www.example.com/login", features)

    assert report.score == 0.0
    assert not any("переадресация" in r for r in report.reasons)


# --- сертификат ---


@pytest.mark.parametrize(
    ("cert", "rule_key", "text"),
    [
        (CertInfo(hostname_mismatch=True), "cert_hostname_mismatch", "имя в сертификате"),
        (CertInfo(self_signed=True), "cert_self_signed", "самоподписанный"),
        (CertInfo(expired=True), "cert_expired", "истёк"),
        (CertInfo(untrusted=True), "cert_untrusted", "неизвестным центром"),
    ],
)
def test_cert_flags_add_score(cert, rule_key, text):
    report = _score("https://example.com", make_features(cert=cert))

    assert report.score >= RULES[rule_key]
    assert any(text in r.lower() for r in report.reasons)


def test_cert_expiring_soon_is_flagged():
    report = _score(
        "https://example.com",
        make_features(cert=CertInfo(days_left=7)),
    )

    assert report.score == RULES["cert_expires_soon"]
    assert any("7 дн" in r for r in report.reasons)


def test_cert_expiring_in_15_days_is_not_flagged():
    report = _score(
        "https://example.com",
        make_features(cert=CertInfo(days_left=15)),
    )

    assert report.score == 0.0


def test_fmt_date_keeps_gmt_as_utc():
    # регрессия: naive datetime трактовался как локальное время
    assert _fmt_date("Jan 05 10:00:00 2025 GMT") == "2025-01-05T10:00:00+00:00"


# --- бренд ---


def test_brand_not_owner_of_domain_is_flagged():
    features = make_features(
        final_url="https://secure-login.ru/sber",
        brand_names=["sberbank"],
    )
    report = _score("https://secure-login.ru/sber", features)

    assert report.score == RULES["brand_not_owner_of_domain"]
    assert any("sberbank" in r for r in report.reasons)


def test_brand_on_own_domain_is_not_flagged():
    features = make_features(
        final_url="https://sberbank.ru/login",
        brand_names=["sberbank"],
    )
    report = _score("https://sberbank.ru/login", features)

    assert report.score == 0.0


# --- общее ---


def test_clean_page_has_zero_score_and_no_reason_message():
    report = _score("https://example.com", make_features())

    assert report.score == 0.0
    assert report.implemented is True
    assert report.reasons == ["существенных признаков в содержимом страницы не найдено"]


def test_score_is_capped_at_100():
    features = make_features(
        final_url="https://phish.example/login",
        forms=[
            FormInfo(
                action="https://evil.example/steal",
                method="post",
                host_of_action="evil.example",
                has_password_field=True,
            )
        ],
        iframes=[
            IframeInfo(src="https://a.evil/x", host_of_src="a.evil", hidden=True),
            IframeInfo(src="https://b.evil/y", host_of_src="b.evil", hidden=True),
        ],
        cert=CertInfo(hostname_mismatch=True, self_signed=True, expired=True, untrusted=True),
        brand_names=["sberbank"],
    )
    report = _score("https://example.com/login", features)

    assert report.score == 100.0


class _FakeDriver:
    def __init__(self, hosts):
        self._hosts = hosts

    def execute_script(self, script):
        return self._hosts


def test_collect_external_hosts_strips_www_without_mangling_names():
    # регрессия: lstrip("www.") удалял символы w из walmart.com
    driver = _FakeDriver(
        ["www.example.com", "cdn.example.com", "login.example.com", "walmart.com"]
    )

    hosts = _collect_external_hosts(driver, "www.example.com")

    assert "example.com" not in hosts
    assert "cdn.example.com" in hosts
    assert "login.example.com" in hosts
    assert "walmart.com" in hosts
    assert "almart.com" not in hosts
