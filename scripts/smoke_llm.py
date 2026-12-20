"""Smoke-прогон этапа 3 с реальной локальной LLM.

Запуск:
  python scripts/smoke_llm.py <url> [url ...] --model qwen2.5:7b-instruct
  python scripts/smoke_llm.py <url> --json-out docs/llm-smoke.json

Скрипт прогоняет полный конвейер и сохраняет в JSON то, что удобно показать
на защите: вердикт LLM, её score, сырой ответ, итоговый риск и время.
В отличие от юнит-тестов, здесь вызывается настоящая Ollama — тесты в CI
подменяют `_ask_ollama` и модель не запускают.

`insufficient_data` считается успешным исходом: это осознанный ответ модели,
когда на странице нет данных для оценки. Ошибка connections/JSON при этом
остаётся в поле `error`, поэтому её видно в сохранённом отчёте.
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from phishguard import llm_judge, pipeline  # noqa: E402

for _stream in (sys.stdout, sys.stderr):
    if _stream is not None and _stream.encoding and _stream.encoding.lower() != "utf-8":
        _stream.reconfigure(encoding="utf-8", errors="replace")


def smoke_one(url: str, model: str, timeout: int) -> dict:
    """Один прогон конвейера с реальной LLM."""
    started = time.perf_counter()
    config = pipeline.PipelineConfig(
        use_page_analyzer=True,
        use_llm=True,
        llm_model=model,
        timeout=timeout,
    )
    report = pipeline.run(url, config)
    llm = report.llm_report
    stage = next((s for s in report.stages if s.stage == "llm"), None)

    # insufficient_data — валидный ответ модели, но сигнал риска он не даёт,
    # поэтому error в LlmReport ожидаем (см. llm_judge.judge).
    ok = (
        llm is not None
        and llm.implemented
        and bool((llm.raw_response or "").strip())
        and (llm.error is None or llm.verdict == "insufficient_data")
        and stage is not None
    )

    return {
        "url": report.url,
        "ok": ok,
        "elapsed_sec": round(time.perf_counter() - started, 2),
        "final_score": round(report.final_score, 2),
        "risk": report.risk,
        "page_ok": (
            report.page_report is not None
            and report.page_report.implemented
            and report.page_report.error is None
        ),
        "page_error": (
            report.page_report.error if report.page_report is not None else None
        ),
        "llm": (
            {
                "model": llm.model,
                "verdict": llm.verdict,
                "score": llm.score,
                "error": llm.error,
                "reasons": llm.reasons,
                "raw_response": llm.raw_response,
            }
            if llm is not None
            else None
        ),
        "llm_stage": (
            {
                "implemented": stage.implemented,
                "score": stage.score,
                "error": stage.error,
                "details": stage.details,
            }
            if stage is not None
            else None
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Прогон детектора с реальной локальной LLM и сохранением доказательства."
    )
    parser.add_argument("urls", nargs="+", help="проверяемые адреса")
    parser.add_argument(
        "--model", default=llm_judge.DEFAULT_MODEL, help="локальная модель Ollama"
    )
    parser.add_argument(
        "--timeout", type=int, default=30, help="таймаут загрузки страницы, секунд"
    )
    parser.add_argument(
        "--json-out", help="куда сохранить JSON-отчёт proof-прогона"
    )
    args = parser.parse_args()

    checks = [smoke_one(url, args.model, args.timeout) for url in args.urls]
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "ollama_host": llm_judge.OLLAMA_HOST,
        "model": args.model,
        "checks": checks,
    }

    for item in checks:
        llm = item["llm"] or {}
        print(
            f"{item['url']}: {'OK' if item['ok'] else 'FAIL'} | "
            f"risk={item['risk']} score={item['final_score']:.1f} | "
            f"llm={llm.get('verdict')} score={llm.get('score')} "
            f"error={llm.get('error')} | {item['elapsed_sec']}s"
        )

    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"JSON сохранён: {out}")

    return 0 if all(item["ok"] for item in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
