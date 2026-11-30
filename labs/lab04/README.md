# Лабораторна робота №4, варіант 14

**Інтеграція з NVD CVE API 2.0 та автоматизоване тестування.**
Консольна утиліта знаходить запис про вразливість у National
Vulnerability Database за ідентифікатором CVE, перевіряє структуру
відповіді, застосовує правило варіанта і друкує JSON-звіт.

## Правило варіанта 14

| Напрям відбору                | Поріг `T` | Поле `field`         | `expected` |
|-------------------------------|-----------|----------------------|------------|
| Низький вплив на доступність  | 6.0       | `availabilityImpact` | `LOW`      |

Умова: `baseScore >= 6.0` **і** `cvssData.availabilityImpact == "LOW"`
в одній і тій самій вибраній оцінці CVSS v3.1. Вибирається перший
елемент `metrics.cvssMetricV31` з `type == "Primary"`, а якщо його
немає — перший елемент списку.

`availabilityImpact` (метрика впливу CVSS v3.1, позначка `A` у
векторі) описує, наскільки успішна атака погіршує доступність
уразливого компонента: `NONE` — не впливає, `LOW` — часткове або
періодичне погіршення роботи, `HIGH` — повна втрата доступності.
Поріг 6.0 — навчальний параметр, а не категорія CVSS.

## Структура

```
labs/lab04/
├── __init__.py
├── main.py             # Аргументи, виклик функцій, повідомлення, коди
├── api_client.py       # Заголовки та один GET-запит до NVD
├── analysis.py         # Перевірка даних і правило варіанта
├── data/
│   └── nvd_sample.json # Синтетична відповідь (CVE-2099-10001)
├── tests/
│   ├── __init__.py
│   ├── conftest.py      # Автоізоляція: без ключа й без мережі
│   ├── payloads.py      # Генератори синтетичних відповідей
│   ├── test_analysis.py # Модульні тести аналізу
│   ├── test_api_client.py # Тести HTTP-клієнта з двійником requests.get
│   └── test_main.py     # Інтеграційні тести CLI
└── README.md
```

## Встановлення

Усі команди виконуються **з кореня репозиторію** в активованому
віртуальному середовищі (Python 3.12+):

```bash
pip install -r requirements.txt
```

## Запуск

Локальний режим (без мережі):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Очікуваний результат для варіанта 14 — `decision: "other"`, бо в
синтетичному записі `availabilityImpact` дорівнює `HIGH`:

```json
{
    "cve_id": "CVE-2099-10001",
    "variant": 14,
    "description": "Synthetic vulnerability for offline API testing.",
    "vuln_status": "Analyzed",
    "cvss_version": "3.1",
    "score": 9.8,
    "score_source": "nvd@nist.gov",
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "rule": {
        "threshold": 6.0,
        "field": "availabilityImpact",
        "expected": "LOW"
    },
    "observed": "HIGH",
    "decision": "other"
}
```

Мережевий режим (один ручний запит до NVD):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Ключ NVD необов'язковий. Якщо він є, задайте його лише у змінній
середовища (не у файлах проєкту):

```bash
export NVD_API_KEY="ваш-ключ"          # Linux / macOS
$env:NVD_API_KEY = "ваш-ключ"          # Windows PowerShell
```

Ключ передається в HTTP-заголовку `apiKey` і ніколи не виводиться.

## Аргументи

| Аргумент   | Обов'язковий | Опис                                                       |
|------------|--------------|------------------------------------------------------------|
| `--cve`    | так          | Повний збіг з `CVE-[0-9]{4}-[0-9]{4,}`, регістр важливий   |
| `--input`  | ні           | Шлях до UTF-8 JSON-відповіді NVD; тоді мережа не потрібна  |

Номер варіанта береться з `shared.student.VARIANT_NUMBER` (ціле 1–15).

## Формат звіту

| Ключ           | Значення                                         |
|----------------|--------------------------------------------------|
| `cve_id`       | Запитаний ідентифікатор                          |
| `variant`      | Номер варіанта                                   |
| `description`  | Перший непорожній англійський опис або `null`    |
| `vuln_status`  | Статус NVD або `null`                            |
| `cvss_version` | `"3.1"` або `null`                               |
| `score`        | `baseScore` вибраної оцінки або `null`           |
| `score_source` | `source` вибраної оцінки або `null`              |
| `vector`       | `vectorString` вибраної оцінки або `null`        |
| `rule`         | `{threshold, field, expected}` варіанта          |
| `observed`     | Значення `availabilityImpact` або `null`         |
| `decision`     | Один зі станів нижче                             |

Стани застосовуються в такому порядку:

| Умова                                                       | `decision`          |
|-------------------------------------------------------------|---------------------|
| Порожній `vulnerabilities`                                  | `not_found`         |
| `vulnStatus == "Rejected"`                                  | `rejected`          |
| Немає статусу, оцінки v3.1 або поля `availabilityImpact`    | `insufficient_data` |
| `score >= 6.0` і `availabilityImpact == "LOW"`              | `review`            |
| Даних досить, але умова не виконується                      | `other`             |

`other` та `insufficient_data` **не означають**, що вразливість
безпечна; `review` — це лише відповідність навчальному правилу.

## Коди завершення

| Код | Значення                                                         |
|-----|------------------------------------------------------------------|
| 0   | Звіт сформовано (зокрема `not_found`, `rejected`, `insufficient_data`) |
| 1   | Помилка мережі, HTTP, JSON, читання файла або структури даних    |
| 2   | Неправильні аргументи або номер варіанта                         |

Повідомлення про помилки виводяться у `stderr` без трасування стека.

## Тести та стиль

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `tests/conftest.py` перед кожним тестом
видаляє `NVD_API_KEY` і `requests.sessions.Session.request`. HTTP-клієнт
перевіряється підміною `api_client.requests.get`, CLI — через
`capsys`, `tmp_path` і `monkeypatch`.

Тест межі порога (`test_threshold_with_low_availability`) перевіряє
5.9 → `other`, **6.0 → `review`**, 6.1 → `review`. Якщо в правилі
замінити `>=` на `>`, падає саме випадок 6.0.
