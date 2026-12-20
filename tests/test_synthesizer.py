import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import pytest

from phishguard.models import (
    LlmReport,
    PageReport,
    StageResult,
    UrlReport,
)
from phishguard import synthesizer


@pytest.fixture
def url_report():
    return UrlReport(
        original_url="https://example.com",
        normalized_url="https://example.com",
        registrable_domain="example.com",
        score=20.0,
        reasons=["Подозрительный URL"],
    )


@pytest.fixture
def page_report():
    return PageReport(
        url="https://example.com",
        score=40.0,
        reasons=["Подозрительная форма"],
    )


@pytest.fixture
def llm_report():
    return LlmReport(
        url="https://example.com",
        score=60.0,
        verdict="suspicious",
        reasons=["Обнаружены признаки фишинга"],
    )


def test_combine_all_stages(url_report, page_report, llm_report):
    result = synthesizer.combine(url_report, page_report, llm_report)

    # 20 * 0.25 + 40 * 0.40 + 60 * 0.35 = 42
    assert result == pytest.approx(42.0)


def test_combine_only_url(url_report):
    result = synthesizer.combine(url_report, None, None)

    assert result == pytest.approx(20.0)


def test_unimplemented_page_is_excluded(url_report, page_report):
    page_report.implemented = False

    result = synthesizer.combine(url_report, page_report, None)

    assert result == pytest.approx(20.0)


def test_unimplemented_llm_is_excluded(url_report, llm_report):
    llm_report.implemented = False

    result = synthesizer.combine(url_report, None, llm_report)

    assert result == pytest.approx(20.0)


def test_llm_with_error_is_excluded(url_report, llm_report):
    llm_report.error = "Ollama недоступна"

    result = synthesizer.combine(url_report, None, llm_report)

    assert result == pytest.approx(20.0)


def test_page_with_error_is_excluded(url_report, page_report):
    page_report.error = "Ошибка анализа страницы"

    result = synthesizer.combine(url_report, page_report, None)

    assert result == pytest.approx(20.0)


def test_collect_reasons_adds_stage_labels(
    url_report, page_report, llm_report
):
    reasons = synthesizer.collect_reasons(
        url_report, page_report, llm_report
    )

    assert "[URL] Подозрительный URL" in reasons
    assert "[структура] Подозрительная форма" in reasons
    assert "[LLM] Обнаружены признаки фишинга" in reasons


def test_collect_reasons_ignores_unimplemented_stages(
    url_report, page_report, llm_report
):
    page_report.implemented = False
    llm_report.implemented = False

    reasons = synthesizer.collect_reasons(
        url_report, page_report, llm_report
    )

    assert reasons == ["[URL] Подозрительный URL"]


def test_collect_reasons_returns_default_message(url_report):
    url_report.reasons = []

    reasons = synthesizer.collect_reasons(url_report, None, None)

    assert reasons == ["существенных признаков фишинга не найдено"]


def test_summarize_creates_report(url_report, page_report, llm_report):
    report = synthesizer.summarize(
        url_report, page_report, llm_report
    )

    assert report.url == "https://example.com"
    assert report.final_score == pytest.approx(42.0)
    assert report.risk == "medium"
    assert report.recommendation
    assert len(report.reasons) == 3


def test_summarize_adds_summary_stage(url_report):
    report = synthesizer.summarize(url_report)

    assert report.stages[-1].stage == "summary"
    assert report.stages[-1].score == pytest.approx(20.0)


def test_summarize_preserves_extra_stages(url_report):
    stages = [
        StageResult(stage="url", score=20.0),
    ]

    report = synthesizer.summarize(
        url_report,
        extra_stages=stages,
    )

    assert report.stages[0].stage == "url"
    assert report.stages[-1].stage == "summary"


def test_render_contains_verdict(url_report):
    report = synthesizer.summarize(url_report)
    output = synthesizer.render(report)

    assert "Итоговый риск" in output
    assert "Рекомендация" in output
    assert "https://example.com" in output


def test_render_with_llm_calls_generator(url_report):
    report = synthesizer.summarize(url_report)

    def fake_generator(received_report):
        return f"Проверен сайт: {received_report.url}"

    output = synthesizer.render_with_llm(report, fake_generator)

    assert output == "Проверен сайт: https://example.com"
