# Smoke-проверка этапа 3 с реальной LLM

Юнит-тесты в `tests/test_llm_judge.py` подменяют вызов Ollama, поэтому CI
проверяет только парсинг и обработку ошибок. Для защиты нужен один настоящий
прогон, где модель действительно отвечает. Этот прогон делает
`scripts/smoke_llm.py`: он запускает полный конвейер и сохраняет JSON с
вердиктом LLM, её сырым ответом, итоговым риском и временем.

## 1. Поднять окружение

```powershell
ollama serve
ollama pull qwen2.5:7b-instruct
```

`qwen2.5:7b-instruct` — основная модель из `llm_judge.DEFAULT_MODEL`. Если
нужно воспроизвести результаты недель 4–5, используйте
`qwen2.5:3b-instruct` и передавайте его имя через `--model`.

## 2. Поднять тестовые страницы

Из корня репозитория:

```powershell
python -m http.server 8077 --directory docs/examples
```

Страницы доступны по адресам вида `http://127.0.0.1:8077/03_phish_credentials.html`.
Локальный IP и отсутствие HTTPS добавляют штраф этапа 1 — это ожидаемо.

## 3. Запустить smoke-прогон

```powershell
python scripts/smoke_llm.py http://127.0.0.1:8077/03_phish_credentials.html --model qwen2.5:7b-instruct --json-out docs/llm-smoke-phish.json
python scripts/smoke_llm.py http://127.0.0.1:8077/01_benign_login.html --model qwen2.5:7b-instruct --json-out docs/llm-smoke-benign.json
```

Можно передать несколько URL сразу: `--json-out` тогда сохранит один файл с
массивом `checks`.

## 4. Что считать успехом

В сохранённом JSON для каждого URL смотрите:

- `ok: true`;
- `llm.verdict` — `phishing`, `suspicious`, `benign` или `insufficient_data`;
- `llm.score` согласован с verdict: benign 0–20, suspicious 21–60,
  phishing 61–100 (для `insufficient_data` score 0);
- `llm.raw_response` не пустой;
- `llm.error` отсутствует; для `insufficient_data` он может быть заполнен
  намеренно — это способ исключить этап из итогового балла;
- `llm_stage.details` содержит ту же модель и verdict;
- `final_score` и `risk` соответствуют числам, показанным в консоли.

Если `ok: false`, в `page_error` или `llm.error` будет понятная причина:
неподнятая Ollama, отсутствующая модель, невалидный JSON или недоступный
Chrome для Selenium.

## 5. Что показывать на защите

Достаточно двух файлов `docs/llm-smoke-*.json` и команд из раздела 3.
Они подтверждают, что:

- модель запускалась локально, без внешних API;
- промпт из `llm_judge.py` вернул JSON;
- ответ разобран и попал в итоговый отчёт;
- при ошибке конвейер не падает, а помечает этап.

В репозитории лежат два файла, снятых с реального прогона 20 декабря 2026
года на модели `qwen2.5:3b-instruct`: `docs/llm-smoke-phish.json` и
`docs/llm-smoke-benign.json`. Это доказательство конкретного запуска, а не
исходный код. Остальные сгенерированные `docs/llm-smoke*.json` в репозиторий не попадают —
они нужны только локально.

Оба файла показывают `ok: true`: на фишинговой странице модель вернула
`phishing` с score 95, на безобидной — `insufficient_data` с пустым сигналом
риска. Второй исход осознанный: на странице нет формы входа или оплаты.
