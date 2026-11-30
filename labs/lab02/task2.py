"""Завдання 2, варіант 14: агрегатор інцидентів та сповіщень EDR.

Консольна утиліта читає JSON-журнал подій антивірусної/EDR-системи,
рахує розподіл подій за рівнем критичності (Severity), агрегує (об'єднання,
групування та підрахунку окремих записів для отримання узагальненої статистики,
замість перегляду кожного сповіщення окремо.) кількість
інцидентів за хостами та типами загроз і знаходить загрози, які досі не
ліквідовані (ActionTaken не дорівнює 'Quarantined' і не дорівнює
'Deleted'). Результат зберігається у CSV, а кожна неліквідована загроза
додатково логується через logging.error.

Запуск (окремо від цього файлу):
    python -m labs.lab02.main analyze \
        --edr-log labs/lab02/data/edr_alerts.json \
        --min-severity High \
        --out-csv labs/lab02/data/edr_summary.csv \
        --log-file labs/lab02/data/edr_audit.log
"""

import argparse
import csv
import json
import logging
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

# Порядок рівнів критичності від найменшого до найбільшого. Використовуємо
# числові ваги, щоб порівнювати рівні (--min-severity High означає
# "High і все, що критичніше, тобто ще й Critical").
# словник
SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

# Дії, які вважаються успішним усуненням загрози. Усе інше - неліквідовано.
RESOLVED_ACTIONS = {"Quarantined", "Deleted"}


@dataclass
class EdrAlert:
    """Один розібраний запис EDR-журналу."""

    alert_id: str
    timestamp: datetime
    hostname: str
    threat_name: str    # саме ім'я виявленого шкідливого ПЗ
    severity: str       # рівень небезпеки: Low, Medium, High, Critical
    action_taken: str   # що антивірус зробив із файлом

    @property
    def is_resolved(self) -> bool:
        """Чи ліквідовано загрозу (Quarantined або Deleted)."""
        return self.action_taken in RESOLVED_ACTIONS

    @property
    def severity_level(self) -> int:
        """Числова вага рівня критичності для порівнянь/сортування."""
        return SEVERITY_ORDER.get(self.severity, 0)


def load_edr_alerts(path: Path) -> list[EdrAlert]:
    """Читає JSON-файл подій EDR і повертає список EdrAlert.

    Записи з відсутніми або некоректними полями пропускаються з
    попередженням у лог, щоб один пошкоджений запис не зупиняв весь аналіз.
    """
    with open(path, encoding="utf-8") as file:
        raw_events = json.load(file)

    alerts = []
    for raw in raw_events:
        try:
            alerts.append(
                EdrAlert(
                    alert_id=raw["AlertID"],
                    timestamp=datetime.fromisoformat(raw["Timestamp"]),
                    hostname=raw["Hostname"],
                    threat_name=raw["ThreatName"],
                    severity=raw["Severity"],
                    action_taken=raw["ActionTaken"],
                )
            )
        except (KeyError, ValueError) as error:
            logger.warning("Пропущено некоректний запис %r: %s", raw, error)
    return alerts


def severity_distribution(alerts: list[EdrAlert]) -> dict[str, int]:
    """Рахує кількість подій для кожного рівня критичності.

    Порядок рівнів фіксований (Critical -> Low), а не випадковий, як
    був би при простому Counter, що зручніше для звіту.
    """
    counts = defaultdict(int)
    for alert in alerts:
        counts[alert.severity] += 1
    ordered_levels = sorted(
        counts, key=lambda level: SEVERITY_ORDER.get(level, 0), reverse=True
    )
    return {level: counts[level] for level in ordered_levels}


def aggregate_by_host_and_threat(
    alerts: list[EdrAlert],
) -> tuple[dict[str, int], dict[str, int]]:
    """Агрегує кількість інцидентів за хостами та за типами загроз."""
    by_host = defaultdict(int)
    by_threat = defaultdict(int)
    for alert in alerts:
        by_host[alert.hostname] += 1
        by_threat[alert.threat_name] += 1
    return dict(by_host), dict(by_threat)


def find_unresolved(
    alerts: list[EdrAlert], min_severity: str
) -> list[EdrAlert]:
    """Повертає неліквідовані загрози з рівнем >= min_severity.

    "Неліквідована" означає ActionTaken не є ні 'Quarantined', ні
    'Deleted' (навіть 'Blocked' чи 'Detected' тут вважаються такими, що
    потребують подальшої уваги безпеки).
    """
    threshold = SEVERITY_ORDER.get(min_severity, 0)
    unresolved = [
        alert
        for alert in alerts
        if not alert.is_resolved and alert.severity_level >= threshold
    ]
    # Найкритичніші - першими.
    unresolved.sort(key=lambda alert: alert.severity_level, reverse=True)
    return unresolved


def build_report(alerts: list[EdrAlert], min_severity: str) -> dict:
    """Збирає всі агреговані дані в один словник звіту."""
    by_host, by_threat = aggregate_by_host_and_threat(alerts)
    top_hosts = sorted(by_host.items(), key=lambda item: item[1], reverse=True)

    return {
        "total_events": len(alerts),
        "severity_distribution": severity_distribution(alerts),
        "incidents_by_host": by_host,
        "incidents_by_threat": by_threat,
        "top_hosts": top_hosts,
        "unresolved": find_unresolved(alerts, min_severity),
    }


def print_report(report: dict, min_severity: str) -> None:
    """Друкує звіт."""
    print("=== Severity Distribution ===")
    for level, count in report["severity_distribution"].items():
        print(f"{level:<10}: {count}")
    print()

    print(
        f"=== Unresolved Security Threats "
        f"(severity >= {min_severity}, Action Not Quarantined/Deleted) ==="
    )
    if not report["unresolved"]:
        print(
            "(загроз із такою критичністю, що досі не ліквідовані, "
            "не знайдено)"
        )
    for alert in report["unresolved"]:
        print(
            f"[{alert.severity.upper()}] Host: {alert.hostname} | "
            f"Threat: {alert.threat_name} | Action: {alert.action_taken}"
        )
    print()

    print("=== Top Affected Hosts ===")
    for position, (host, count) in enumerate(report["top_hosts"], start=1):
        print(f"{position}. {host} ({count} threats)")


def save_report_csv(
    report: dict, alerts: list[EdrAlert], output_path: Path
) -> None:
    """Зберігає агрегований "incident matrix" звіт у CSV-файл.

    Один рядок на кожну подію, збагачений ознакою is_resolved - це і є
    агрегована матриця інцидентів, яку можна відкрити в Excel чи
    завантажити в SIEM для подальшого аналізу.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "AlertID",
        "Timestamp",
        "Hostname",
        "ThreatName",
        "Severity",
        "ActionTaken",
        "Resolved",
    ]
    with open(output_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        for alert in alerts:
            writer.writerow(
                {
                    "AlertID": alert.alert_id,
                    "Timestamp": alert.timestamp.isoformat(),
                    "Hostname": alert.hostname,
                    "ThreatName": alert.threat_name,
                    "Severity": alert.severity,
                    "ActionTaken": alert.action_taken,
                    "Resolved": alert.is_resolved,
                }
            )


def build_arg_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка для цієї утиліти."""
    parser = argparse.ArgumentParser(
        description="Агрегатор інцидентів та сповіщень EDR/антивіруса."
    )
    parser.add_argument(
        "--edr-log",
        type=Path,
        required=True,
        help="Шлях до JSON-журналу подій EDR",
    )
    parser.add_argument(
        "--min-severity",
        default="Low",
        choices=list(SEVERITY_ORDER),
        help=(
            "Мінімальний рівень критичності для списку неліквідованих "
            "загроз (за замовчуванням Low - показати всі)"
        ),
    )
    parser.add_argument(
        "--out-csv",
        type=Path,
        required=True,
        help="Шлях для збереження агрегованого звіту у форматі CSV",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help="Шлях до файлу логу (якщо не вказано - лише консоль)",
    )
    return parser


def configure_logging(log_file: Path | None) -> None:
    """Налаштовує логування у консоль і, за потреби, у файл."""
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))

    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
        handlers=handlers,
        force=True,
    )


def main(argv: list[str] | None = None) -> None:
    """Точка входу утиліти: парсить аргументи й виконує аналіз."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    configure_logging(args.log_file)

    logger.info("Aggregating EDR alerts from %s...", args.edr_log)
    try:
        alerts = load_edr_alerts(args.edr_log)
    except FileNotFoundError:
        logger.error("Файл журналу EDR не знайдено: %s", args.edr_log)
        return
    except json.JSONDecodeError as error:
        logger.error("Файл журналу EDR містить некоректний JSON: %s", error)
        return

    logger.info("Processed %d antivirus incident events.", len(alerts))

    report = build_report(alerts, args.min_severity)

    # Кожна неліквідована загроза - це окрема подія безпеки, тому
    # логуємо її через logging.error (а не просто друкуємо), як і
    # вимагає методичка.
    for alert in report["unresolved"]:
        logger.error(
            "Unresolved threat on %s: %s (Severity=%s, Action=%s)",
            alert.hostname,
            alert.threat_name,
            alert.severity,
            alert.action_taken,
        )

    print_report(report, args.min_severity)

    save_report_csv(report, alerts, args.out_csv)
    logger.info("Aggregated incident matrix saved to %s", args.out_csv)


if __name__ == "__main__":
    main()
