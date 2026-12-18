"""Командний інтерфейс ЛР №5: HTML -> аналітичний звіт (варіант 14).

Запуск із кореня репозиторію:
    python -m labs.lab05.main --input-dir labs/lab05/data/variant_14 \
        --output-dir labs/lab05/results/run_14

Послідовність: перевірка аргументів -> читання і розбір обох сторінок
-> очищення та аналіз -> підготовка всього вмісту -> ЛИШЕ ПОТІМ запис
чотирьох файлів (clean.csv, rejected.csv, group_summary.csv,
summary.json) -> повідомлення про успіх.

Коди завершення:
    0 — усі чотири файли записано;
    1 — помилка вхідних даних, обчислення або запису;
    2 — неправильні аргументи, налаштування варіанта або непорожній
        каталог результатів.
"""

import argparse
import json
import sys
from pathlib import Path

from labs.lab05.analysis import AnalysisError, run_analysis, top_groups
from labs.lab05.parsing import PageStructureError, load_raw_table
from shared.student import VARIANT_NUMBER

# Налаштування ЛИШЕ мого варіанта (усі 15 реалізовувати не потрібно).
VARIANT_SETTINGS = {
    14: {
        "domain": "Обслуговування: погодинне спостереження центру",
        "x": "Кількість відвідувачів",
        "y": "Середній час очікування, хв",
        "threshold": 30,
    },
}

# Імена вихідних файлів.
CLEAN_FILE = "clean.csv"
REJECTED_FILE = "rejected.csv"
GROUP_SUMMARY_FILE = "group_summary.csv"
SUMMARY_FILE = "summary.json"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів --input-dir і --output-dir."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab05.main",
        description="Парсинг двох HTML-сторінок і аналітичний звіт.",
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="каталог із page_1.html і page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="новий або порожній каталог для результатів",
    )
    return parser


def print_error(message: str) -> None:
    """Друкує зрозуміле повідомлення у stderr (без трасування стека)."""
    print(f"Помилка: {message}", file=sys.stderr)


def output_dir_problem(path: Path) -> str | None:
    """Повертає опис проблеми з каталогом результатів або None.

    Каталог має не існувати або бути порожнім — так попередні
    результати не буде перезаписано.
    """
    if not path.exists():
        return None
    if not path.is_dir():
        return f"{path} існує, але це не каталог"
    if any(path.iterdir()):
        return (
            f"каталог результатів {path} непорожній; "
            "оберіть новий або порожній каталог"
        )
    return None


def render_outputs(result: dict) -> dict[str, str]:
    """Готує ТЕКСТ усіх чотирьох файлів у пам'яті (до запису на диск).

    CSV — без індексу pandas; дати — YYYY-MM-DD; пропущений y — порожня
    комірка (na_rep за замовчуванням ""). JSON серіалізується з
    allow_nan=False: NaN чи нескінченність викличуть ValueError тут,
    ще до створення будь-якого файла.
    """
    return {
        CLEAN_FILE: result["clean"].to_csv(
            index=False, date_format="%Y-%m-%d"
        ),
        REJECTED_FILE: result["rejected"].to_csv(index=False),
        GROUP_SUMMARY_FILE: result["group_summary"].to_csv(index=False),
        SUMMARY_FILE: json.dumps(
            result["summary"], ensure_ascii=False, indent=2, allow_nan=False
        )
        + "\n",
    }


def write_outputs(output_dir: Path, contents: dict[str, str]) -> None:
    """Створює каталог (за потреби) і записує файли в UTF-8.

    newline="" — щоб у Windows рядки CSV не отримали подвійний \\r.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, text in contents.items():
        (output_dir / name).write_text(text, encoding="utf-8", newline="")


def print_conclusion(result: dict, settings: dict) -> None:
    """Друкує короткий висновок за завданням 4."""
    summary = result["summary"]
    quality = summary["quality"]
    threshold = summary["threshold"]
    groups = ", ".join(top_groups(result["group_summary"]))
    overall = summary["correlation"]["overall"]

    print(
        f"Якість: карток {quality['raw_count']}, "
        f"відхилено {quality['rejected_count']}, "
        f"повторних появ {quality['duplicate_count']}, "
        f"чистих {quality['clean_count']} "
        f"(з них без y: {quality['missing_y_count']})."
    )
    print(f"Найбільше записів із y >= {threshold}: {groups}.")
    if overall["status"] == "ok":
        print(
            f"Кореляція Пірсона x/y для всього набору: r = "
            f"{overall['r']:.3f} (повних пар: {overall['pairs']})."
        )
    else:
        print(f"Кореляція для всього набору: {overall['status']}.")
    for group, item in summary["correlation"]["by_group"].items():
        value = "—" if item["r"] is None else f"{item['r']:.3f}"
        print(f"  {group}: r = {value}, статус {item['status']}")
    print(f"x — {settings['x']}; y — {settings['y']}.")


def main(argv: list[str] | None = None) -> int:
    """Точка входу CLI. Повертає код завершення 0, 1 або 2."""
    args = build_parser().parse_args(argv)

    # 1. Налаштування варіанта зі спільного модуля shared/student.py.
    settings = VARIANT_SETTINGS.get(VARIANT_NUMBER)
    if settings is None:
        print_error(f"немає налаштувань для варіанта {VARIANT_NUMBER}")
        return EXIT_USAGE

    # 2. Каталог результатів: новий або порожній.
    problem = output_dir_problem(args.output_dir)
    if problem is not None:
        print_error(problem)
        return EXIT_USAGE

    # 3. Читання та розбір обох сторінок.
    try:
        raw = load_raw_table(args.input_dir)
    except FileNotFoundError as error:
        print_error(f"файл не знайдено: {error.filename}")
        return EXIT_ERROR
    except UnicodeDecodeError:
        print_error(f"файл у {args.input_dir} не є текстом у UTF-8")
        return EXIT_ERROR
    except PageStructureError as error:
        print_error(f"неправильна структура сторінки: {error}")
        return EXIT_ERROR
    except OSError as error:
        print_error(f"не вдалося прочитати {error.filename}")
        return EXIT_ERROR

    # 4. Очищення та аналіз.
    try:
        result = run_analysis(raw, VARIANT_NUMBER, settings["threshold"])
    except AnalysisError as error:
        print_error(f"помилка аналізу: {error}")
        return EXIT_ERROR

    # 5. Підготовка вмісту всіх файлів у пам'яті.
    try:
        contents = render_outputs(result)
    except ValueError:
        # json.dumps(allow_nan=False) не пропустив NaN/нескінченність.
        print_error("помилка обчислення: у summary.json потрапило б NaN")
        return EXIT_ERROR

    # 6. Лише тепер — запис файлів.
    try:
        write_outputs(args.output_dir, contents)
    except OSError as error:
        print_error(
            f"не вдалося записати {error.filename or args.output_dir}; "
            "результат неповний"
        )
        return EXIT_ERROR

    # 7. Повідомлення про успіх — після запису ВСІХ файлів.
    print(f"Готово: результати записано до {args.output_dir}")
    print_conclusion(result, settings)
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
