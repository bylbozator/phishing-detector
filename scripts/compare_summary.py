"""Сравнение шаблонного и LLM-суммаризатора отчёта (неделя 4).

Запуск:
  python scripts/compare_summary.py <url> [url ...] [--model ...] [--repeats 3]
  python scripts/compare_summary.py --file urls.txt --markdown --json-out out.json

Для каждого URL строит один и тот же Report (без LLM-стадии) и сравнивает:
- шаблон: synthesizer.render(report) — детерминированный, быстрый;
- LLM: synthesizer.render_with_llm(report, generate) — генерация через Ollama,
  измеряем время и повторяемость при одинаковых параметрах.

Повторяемость считается как доля точных совпадений (exact match):
шаблон должен быть 1.00, LLM обычно ниже.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from phishguard import llm_judge, pipeline, synthesizer  # noqa: E402
from phishguard.models import Report  # noqa: E402

for _stream in (sys.stdout, sys.stderr):
    if _stream is not None and _stream.encoding and _stream.encoding.lower() != "utf-8":
        _stream.reconfigure(encoding="utf-8", errors="replace")

# Задаём короткий текстовый ответ, чтобы оценивать время и стабильность.
_REPORT_PROMPT = (
    "Ты — аналитик безопасности. Дай краткий отчёт по сайту в JSON.\n"
    "Напиши понятное резюме для пользователя (3-5 предложений): итоговый риск,\n"
    "главные причины и что делать. Не выдумывай факты, используй только отчёт.\n"
    "Ответь только текстом резюме, без пояснений и markdown.\n\n"
    "Отчёт: {payload}"
)


def _report_payload(report: Report) -> str:
    """Компактный JSON отчёта для промпта."""
    return json.dumps(
        {
            "url": report.url,
            "final_score": round(report.final_score, 1),
            "risk": report.risk,
            "recommendation": report.recommendation,
            "reasons": report.reasons,
        },
        ensure_ascii=False,
    )


def make_llm_generate(model: str):
    """Функция для render_with_llm: Report -> текст от Ollama."""
    import ollama

    client = ollama.Client(host=llm_judge.OLLAMA_HOST, timeout=llm_judge.REQUEST_TIMEOUT)

    def generate(report: Report) -> str:
        response = client.chat(
            model=model,
            messages=[{"role": "user", "content": _REPORT_PROMPT.format(payload=_report_payload(report))}],
            options={"temperature": 0, "seed": 0},
            keep_alive=llm_judge.KEEP_ALIVE,
        )
        message = response["message"]
        return message["content"] if isinstance(message, dict) else message.content

    return generate


def _timed(fn) -> tuple[str, float]:
    started = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - started


def _match_rate(outputs: list[str]) -> float:
    """Доля точных совпадений среди попарных сравнений."""
    pairs = 0
    matches = 0
    for i in range(len(outputs)):
        for j in range(i + 1, len(outputs)):
            pairs += 1
            if outputs[i] == outputs[j]:
                matches += 1
    return matches / pairs if pairs else 1.0


def _load_urls(args: argparse.Namespace) -> list[str]:
    urls = list(args.urls)
    if args.file:
        for line in Path(args.file).read_text(encoding="utf-8-sig").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def compare_one(url: str, model: str, repeats: int, use_llm: bool) -> dict:
    report = pipeline.run(url, pipeline.PipelineConfig(use_llm=False))

    template_text, template_sec = _timed(lambda: synthesizer.render(report))
    row = {
        "url": url,
        "final_score": round(report.final_score, 1),
        "risk": report.risk,
        "template_sec": template_sec,
        "template_len": len(template_text),
        "template_text": template_text,
        "llm_avg_sec": None,
        "llm_repeatability": None,
        "llm_outputs": [],
        "llm_times": [],
        "llm_error": None,
    }

    if not use_llm:
        return row

    generate = make_llm_generate(model)
    outputs: list[str] = []
    times: list[float] = []
    for index in range(repeats):
        try:
            text, sec = _timed(lambda: synthesizer.render_with_llm(report, generate))
        except Exception as exc:  # noqa: BLE001 - показываем ошибку, но не падаем молча
            row["llm_error"] = f"{type(exc).__name__}: {exc}"
            print(f"  LLM #{index + 1}: ошибка {row['llm_error']}")
            break
        outputs.append(text)
        times.append(sec)
        print(f"  LLM #{index + 1}: {sec * 1000:8.1f} мс, {len(text)} симв.")

    row["llm_outputs"] = outputs
    row["llm_times"] = times
    if times:
        row["llm_avg_sec"] = sum(times) / len(times)
        row["llm_repeatability"] = _match_rate(outputs)

    return row


def print_markdown(rows: list[dict]) -> None:
    print("\n| URL | Риск | Шаблон, мс | LLM ср., мс | Повторяемость LLM | Ошибка LLM |")
    print("|---|---:|---:|---:|---:|---|")
    for r in rows:
        llm_ms = f"{r['llm_avg_sec'] * 1000:.1f}" if r["llm_avg_sec"] is not None else "-"
        rep = f"{r['llm_repeatability']:.2f}" if r["llm_repeatability"] is not None else "-"
        err = r["llm_error"] or ""
        print(
            f"| {r['url']} | {r['risk']} ({r['final_score']}) | {r['template_sec'] * 1000:.1f} | {llm_ms} | {rep} | {err} |"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Сравнение шаблонного и LLM-суммаризатора.")
    parser.add_argument("urls", nargs="*", help="Проверяемые URL")
    parser.add_argument("--file", help="Файл с URL, по одному на строку")
    parser.add_argument("--model", default=llm_judge.DEFAULT_MODEL, help="Локальная модель Ollama")
    parser.add_argument("--repeats", type=int, default=3, help="Число прогонов LLM для повторяемости")
    parser.add_argument("--no-llm", action="store_true", help="Только шаблонный отчёт")
    parser.add_argument("--markdown", action="store_true", help="Вывести итоговую таблицу в Markdown")
    parser.add_argument("--json-out", help="Сохранить подробный результат в JSON")
    args = parser.parse_args()

    urls = _load_urls(args)
    if not urls:
        parser.error("нужно указать URL или --file")

    rows: list[dict] = []
    for url in urls:
        print(f"\n== {url} ==")
        row = compare_one(url, args.model, args.repeats, use_llm=not args.no_llm)
        rows.append(row)
        print(
            f"  шаблон: {row['template_sec'] * 1000:.1f} мс, {row['template_len']} симв., риск={row['risk']} ({row['final_score']})"
        )
        if row["llm_avg_sec"] is not None:
            ratio = row["llm_avg_sec"] / row["template_sec"] if row["template_sec"] else 0
            print(
                f"  LLM ср.: {row['llm_avg_sec'] * 1000:.1f} мс, повторяемость={row['llm_repeatability']:.2f}, в {ratio:.0f} раз медленнее шаблона"
            )
        elif row["llm_error"]:
            print(f"  LLM ошибка: {row['llm_error']}")

    if args.markdown:
        print_markdown(rows)

    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nJSON сохранён: {out}")

    # Для одиночного URL показываем тексты, как раньше.
    if len(rows) == 1:
        r = rows[0]
        print("\n--- Шаблонный вердикт ---\n" + r["template_text"])
        if r["llm_outputs"]:
            print("\n--- LLM-версия (последний запуск) ---\n" + r["llm_outputs"][-1])

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
