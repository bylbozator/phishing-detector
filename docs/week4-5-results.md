# Результаты недель 4-5

Дата замера: 2026-11-30  
Ветка: `feat/week4-5-experiments` (PR #10)

## Окружение

- OS: Windows 10.0.26300
- Python: 3.10
- Ollama: 0.40.12 (`http://127.0.0.1:11434`)
- Модель LLM: `qwen2.5:3b-instruct` (выбрана вместо `qwen2.5:7b-instruct` из-за нестабильной докачки 7b)
- Локальные тестовые страницы: `python -m http.server 8077/8078`

## Неделя 4 — смоук-тест этапа 3 (реальная LLM)

Команды:

```powershell
python main.py http://127.0.0.1:8077/phish.html --model qwen2.5:3b-instruct --json
python main.py http://127.0.0.1:8077/benign.html --model qwen2.5:3b-instruct --json
```

| URL | Final score | Risk | URL stage | Page stage | LLM stage | LLM verdict | Время |
|---|---:|---|---:|---:|---:|---|---:|
| `/phish.html` | 53.1 | high | 55.0 | 45.0 | 61.0 | phishing | ~38.0s |
| `/benign.html` | 21.15 | medium | 55.0 | 0.0 | 0.0 | insufficient_data | ~9.8s |

Итог: LLM-стадия работает end-to-end через Ollama, JSON парсится, ошибки не возвращаются.

## Неделя 4 — сравнение «шаблон vs LLM»

Скрипт: `python scripts/compare_summary.py <url> --model qwen2.5:3b-instruct --repeats 3`

Скрипт строит один `Report` (`pipeline.run(..., use_llm=False)`), затем сравнивает:
- `synthesizer.render(report)` — шаблон;
- `synthesizer.render_with_llm(report, generate)` — генерация через Ollama (`temperature=0`, `seed=0`).

| Страница | Шаблон | LLM ср. | Повторяемость LLM | Итог |
|---|---:|---:|---:|---|
| `01_benign_login.html` | ~0ms, 741 симв. | 6105ms | 0.33 | 49/high |
| `03_phish_credentials.html` | ~0ms, 747 симв. | 6072ms | 0.33 | 49/high |
| `05_suspicious_frame.html` | ~0ms, 733 симв. | 7995ms | 0.33 | 21/medium |

Наблюдения:

- Шаблон детерминирован и мгновенный.
- LLM даёт разный текст при повторных запусках (повторяемость 0.33 из 3 запусков).
- На `05_suspicious_frame.html` LLM сформулировала противоречие: «риск высокий… (final_score: 21.2, риск: medium)».
- Для пользовательского отчёта критичны воспроизводимость и согласованность с числовым риском.

## Решение (неделя 4)

- **Основной вердикт:** `synthesizer.render()` — шаблонный, детерминированный.
- **LLM:** опциональная стадия анализа/пояснения (`llm_judge`, `render_with_llm`), не источник истины для итогового risk/score.

## Неделя 5 — замер точности на `docs/examples`

Команда: `python main.py http://127.0.0.1:8078/<file> --json` (без `--model`, LLM не использовалась).

Ожидаемые метки взяты из `docs/examples/README.md`.

| Файл | Ожидание | Risk | Score | URL | Page | Совпадение |
|---|---|---|---:|---:|---:|---|
| `01_benign_login.html` | benign | high | 48.8 | 55 | 45 | нет |
| `02_benign_shop.html` | benign | medium | 21.2 | 55 | 0 | условно |
| `03_phish_credentials.html` | phishing | high | 48.8 | 55 | 45 | да |
| `04_phish_brand.html` | phishing | high | 58.1 | 55 | 60 | да |
| `05_suspicious_frame.html` | suspicious | medium | 21.2 | 55 | 0 | да |

## Интерпретация

- **01_benign_login.html**: помечен в наборе как benign, но содержит форму пароля, отправляющую данные на внешний хост `demo-bank.example.ru`; page analyzer обоснованно даёт 45. Расхождение скорее вопрос разметки/ожидания, чем ложное срабатывание детектора.
- **02_benign_shop.html / 05_suspicious_frame.html**: итоговый risk=medium в основном из-за URL-штрафов локального теста (`127.0.0.1`, no HTTPS), page score=0. На реальном HTTPS-домене URL-вклад был бы ниже.
- **03/04**: фишинговые кейсы детектируются как high.

## Ограничения замера

- Локальный хостинг добавляет систематический URL-штраф (+55): IP-адрес и отсутствие HTTPS.
- Набор маленький (5 страниц) и учебный; он подходит для демонстрации поведения, но не является полноценной оценкой качества.
- LLM-замер делался на 3b-модели; поведение 7b/других моделей может отличаться.
