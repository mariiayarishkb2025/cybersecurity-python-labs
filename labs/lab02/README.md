# Лабораторна робота №2 — варіант 14

**Варіант 14: Агрегатор інцидентів та сповіщень EDR / Антивіруса.**

## Встановлення залежностей

З кореня репозиторію, в активованому середовищі з ЛР №1:

```bash
pip install -r requirements.txt
```

## Структура файлів

```
labs/lab02/
├── task1.py   # Завдання 1: User, Admin, Session, AuditLog, UserAccount
├── task2.py   # Завдання 2: агрегатор EDR-сповіщень (варіант 14)
├── main.py    # CLI з командами demo та analyze
├── README.md
└── data/
    └── edr_alerts.json   # вхідний журнал подій EDR/антивіруса (11 подій)
```

## Запуск Завдання 1 (демонстрація ООП)

```bash
python -m labs.lab02.main demo
```

Показує: успішний/невдалий вхід, валідацію email через `@property`,
права адміністратора (`Admin`), спрацювання `__getitem__`/`__setitem__`
(включно з `KeyError` і `TypeError`), завершення сесії за таймаутом,
вихід і повний журнал `AuditLog`.

## Запуск Завдання 2 (аналіз EDR-журналу)

```bash
python -m labs.lab02.main analyze \
    --edr-log labs/lab02/data/edr_alerts.json \
    --min-severity High \
    --out-csv labs/lab02/data/edr_summary.csv \
    --log-file labs/lab02/data/edr_audit.log
```

### Параметри CLI

| Параметр         | Обов'язковий | Опис                                                                 |
|------------------|:---:|-----------------------------------------------------------------------------|
| `--edr-log`      | так | Шлях до JSON-журналу подій EDR (`AlertID`, `Timestamp`, `Hostname`, `ThreatName`, `Severity`, `ActionTaken`) |
| `--min-severity` | ні  | Мінімальний рівень критичності (`Low`/`Medium`/`High`/`Critical`) для списку неліквідованих загроз. За замовчуванням `Low` (показати всі). |
| `--out-csv`      | так | Шлях для збереження агрегованого звіту (CSV)                                |
| `--log-file`     | ні  | Якщо вказано — логи дублюються у цей файл; інакше лише в консоль            |

### Поведінка при помилках

- Якщо `--edr-log` вказує на неіснуючий файл — програма друкує
  `[ERROR] Файл журналу EDR не знайдено: ...` і завершується без падіння.
- Якщо JSON пошкоджений — `[ERROR] Файл журналу EDR містить некоректний
  JSON: ...`.
- Якщо окремий запис у журналі має відсутнє чи некоректне поле — цей
  один запис пропускається з `[WARNING]`, решта обробляється далі.
- Кожна неліквідована загроза (`ActionTaken` не `Quarantined` і не
  `Deleted`) логується окремо через `logging.error`.

### Вихідні дані (на реальному `edr_alerts.json`, 11 подій)

```
=== Severity Distribution ===
Critical  : 4
High      : 4
Medium    : 1
Low       : 2

=== Unresolved Security Threats (severity >= High, ...) ===
[CRITICAL] Host: SRV-DB01 | Threat: CredentialDumping.Demo | Action: Detected
[CRITICAL] Host: SRV-DB01 | Threat: Ransomware.Demo | Action: Blocked
[CRITICAL] Host: WS-005 | Threat: CredentialDumping.Demo | Action: NoAction
[HIGH] Host: WS-002 | Threat: SuspiciousPowerShell | Action: Blocked
[HIGH] Host: WS-002 | Threat: SuspiciousPowerShell | Action: Ignored

=== Top Affected Hosts ===
1. WS-002 (3 threats)
2. SRV-DB01 (2 threats)
3. SRV-WEB01 (2 threats)
...
```

`edr_summary.csv` містить по одному рядку на кожну подію (AlertID,
Timestamp, Hostname, ThreatName, Severity, ActionTaken, Resolved) —
це і є "агрегована матриця інцидентів" з прикладу методички.

## Перевірка стилю (Ruff)

```bash
ruff check .
ruff format --check .
```
