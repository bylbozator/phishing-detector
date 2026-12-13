"""Сравнение шаблонной и LLM-суммаризации отчёта (неделя 4).

Запуск:
  python scripts/compare_summary.py <url> [url ...] [--model ...] [--repeats 3]
  python scripts/compare_summary.py --file urls.txt --markdown

Две версии вердикта из одного и того же отчёта:
- шаблон: synthesizer.render(report) — детерминированный, мгновенный;
- LLM: synthesizer.render_with_llm(report, generate) — генерация через
  локальную Ollama, замеряем время и повторяемость при нескольких запусках.

Повторяемость меряем количеством совпадающих пар запусков (exact match):
шаблон должен совпадать всегда, LLM — показывает разброс.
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

# Сжатое описание отчёта для модели: баллы этапов, вердикты и причины.
_REPORT_PROMPT = (
    "Ты — аналитик безопасности. Ниже отчёт детектора фишинга в JSON.\n"
    "Напиши короткое резюме для пользователя (3-5 предложений): итоговый риск,\n"
    "главные причины и что делать. Не выдумывай факты, которых нет в отчёте.\n"
    "Ответ — только текст резюме, без заголовков и списков.\n\n"
    "Отчёт: {payload}"
)


def _report_payload(report: Report) -> str:
    """Компактное представление отчёта для промпта."""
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
    """Генератор для render_with_llm: Report -> строка-резюме через Ollama."""
    import ollama

    client = ollama.Client(host=llm_judge.OLLAMA_HOST, timeout=llm_judge.REQUEST_TIMEOUT)

    def generate(report: Report) -> str:
        response = client.chat(
            model=model,
            messages=[
                {
                    "role": "user",
                    "content": _REPORT_PROMPT.format(payload=_report_payload(report)),
                }
            ],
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
    """Доля пар запусков с полностью одинаковым текстом."""
    pairs = 0
    matches = 0
    for i in range(len(outputs)):
        for j in range(i + 1, len(outputs)):
            pairs += 1
            if outputs[i] == outputs[j]:
                matches += 1
    return matches / pairs if pairs else 1.0


def _load_urls(args: argparse.Namespace) -> list[str]:
    urls = list(args.urls or [])
    if args.file:
        for line in Path(args.file).read_text(encoding="utf-8-sig").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def compare_one(url: str, model: str, repeats: int, use_llm: bool) -> dict:
    """Сравнивает шаблон и LLM на одном URL, возвращает метрики."""
    report = pipeline.run(url, pipeline.PipelineConfig(use_llm=False))

    template_text, template_sec = _timed(lambda: synthesizer.render(report))
    row = {
        "url": report.url,
        "risk": report.risk,
        "final_score": round(report.final_score, 1),
        "template_ms": template_sec * 1000,
        "template_chars": len(template_text),
        "template_text": template_text,
        "llm_model": model if use_llm else "",
        "llm_avg_ms": None,
        "llm_repeatability": None,
        "llm_outputs": [],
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
        except Exception as exc:  # noqa: BLE001 - сравнение не должно падать
            row["llm_error"] = f"{type(exc).__name__}: {exc}"
            break
        outputs.append(text)
        times.append(sec)
        print(f"  LLM #{index + 1}: {sec * 1000:8.1f} мс, {len(text)} симв.")

    if times:
        row["llm_avg_ms"] = (sum(times) / len(times)) * 1000
        row["llm_repeatability"] = _match_rate(outputs)
        row["llm_outputs"] = outputs
    return row


def print_markdown(rows: list[dict]) -> None:
    print("\n| URL | Риск | Шаблон, мс | LLM ср., мс | Повторяемость LLM | Ошибка LLM |")
    print("|---|---:|---:|---:|---:|---|")
    for r in rows:
        llm_ms = f"{r['llm_avg_ms']:.1f}" if r["llm_avg_ms"] is not None else "-"
        rep = f"{r['llm_repeatability']:.2f}" if r["llm_repeatability"] is not None else "-"
        err = (r["llm_error"] or "-").replace("|", "/").replace("\n", " ")
        print(
            f"| {r['url']} | {r['risk']} {r['final_score']:.0f} | "
            f"{r['template_ms']:.1f} | {llm_ms} | {rep} | {err} |"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Сравнение шаблонной и LLM-суммаризации.")
    parser.add_argument("urls", nargs="*", help="проверяемые адреса")
    parser.add_argument("--file", help="файл с URL, по одному на строку")
    parser.add_argument("--model", default=llm_judge.DEFAULT_MODEL, help="локальная модель Ollama")
    parser.add_argument("--repeats", type=int, default=3, help="сколько раз генерировать LLM-версию")
    parser.add_argument("--no-llm", action="store_true", help="только шаблонная версия")
    parser.add_argument("--markdown", action="store_true", help="вывести итоговую таблицу в Markdown")
    parser.add_argument("--json-out", help="сохранить результаты сравнения в JSON")
    args = parser.parse_args()

    urls = _load_urls(args)
    if not urls:
        parser.error("укажите хотя бы один URL или --file")

    rows: list[dict] = []
    for url in urls:
        print(f"\n== {url} ==")
        row = compare_one(url, args.model, args.repeats, not args.no_llm)
        rows.append(row)
        print(
            f"  шаблон: {row['template_ms']:.1f} мс, {row['template_chars']} симв., "
            f"risk={row['risk']} score={row['final_score']:.0f}"
        )
        if row["llm_avg_ms"] is not None:
            ratio = row["llm_avg_ms"] / row["template_ms"] if row["template_ms"] else float("inf")
            print(
                f"  LLM среднее: {row['llm_avg_ms']:.1f} мс (x{ratio:.0f} к шаблону), "
                f"повторяемость={row['llm_repeatability']:.2f}"
            )
        elif row["llm_error"]:
            print(f"  LLM ошибка: {row['llm_error']}")

    if args.markdown or len(rows) > 1:
        print_markdown(rows)

    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        safe_rows = []
        for r in rows:
            item = dict(r)
            item.pop("template_text", None)
            item.pop("llm_outputs", None)
            safe_rows.append(item)
        out.write_text(json.dumps(safe_rows, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nJSON сохранён: {out}")

    # Для одиночного URL показываем тексты, как раньше.
    if len(rows) == 1:
        r = rows[0]
        print("\n--- шаблонный вердикт ---\n" + r["template_text"])
        if r["llm_outputs"]:
            print("\n--- LLM-версия (последний запуск) ---\n" + r["llm_outputs"][-1])

    return 0


if __name__ == "__main__":
    raise SystemExit(main())