"""Лабораторна робота №2: точка входу з командами demo та analyze.

Запуск з кореня репозиторію:
    python -m labs.lab02.main demo
    python -m labs.lab02.main analyze --edr-log ... --out-csv ...
"""

import sys
from pathlib import Path

# Додаємо корінь репозиторію до шляху пошуку модулів (як у ЛР №1),
# щоб працював імпорт shared.student незалежно від способу запуску.
ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import argparse

from labs.lab02 import task2
from labs.lab02.task1 import run_demo
from shared.student import VARIANT_NUMBER


def build_main_parser() -> argparse.ArgumentParser:
    """Створює головний парсер із підкомандами demo та analyze."""
    parser = argparse.ArgumentParser(
        prog="labs.lab02.main",
        description=f"Лабораторна робота №2 (варіант {VARIANT_NUMBER}).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "demo", help="Запустити демонстрацію Завдання 1 (ООП-модель)"
    )

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Запустити агрегатор EDR-сповіщень (Завдання 2, варіант 14)",
    )
    analyze_parser.add_argument(
        "--edr-log", type=Path, required=True, help="Шлях до edr_alerts.json"
    )
    analyze_parser.add_argument(
        "--min-severity",
        default="Low",
        choices=["Low", "Medium", "High", "Critical"],
        help="Мінімальний рівень критичності для списку неліквідованих загроз",
    )
    analyze_parser.add_argument(
        "--out-csv", type=Path, required=True, help="Шлях для звіту CSV"
    )
    analyze_parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help="Шлях до файлу логу (необов'язково)",
    )
    return parser


def main() -> None:
    """Розбирає команду (demo/analyze) і виконує відповідну дію."""
    parser = build_main_parser()
    args = parser.parse_args()

    if args.command == "demo":
        run_demo()
    elif args.command == "analyze":
        argv = [
            "--edr-log",
            str(args.edr_log),
            "--min-severity",
            args.min_severity,
            "--out-csv",
            str(args.out_csv),
        ]
        if args.log_file is not None:
            argv += ["--log-file", str(args.log_file)]
        task2.main(argv)


if __name__ == "__main__":
    main()
