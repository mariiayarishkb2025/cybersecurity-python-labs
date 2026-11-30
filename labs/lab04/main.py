"""Командний інтерфейс ЛР №4: перегляд запису CVE з NVD (варіант 14).

Запуск із кореня репозиторію:
    python -m labs.lab04.main --cve CVE-2099-10001 \
        --input labs/lab04/data/nvd_sample.json      # локально
    python -m labs.lab04.main --cve CVE-2021-44228   # запит до NVD

Коди завершення:
    0 — дані опрацьовано, звіт сформовано (зокрема not_found,
        rejected, insufficient_data);
    1 — помилка отримання, читання чи перевірки даних;
    2 — неправильні аргументи або номер варіанта.
"""

import argparse
import json
import re
import sys
from pathlib import Path

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

# Повний збіг: "CVE-", 4 цифри року, "-", щонайменше 4 цифри номера.
# [0-9] замість \d, бо \d у Python збігається і з не-ASCII цифрами.
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

# Допустимий діапазон номерів варіантів.
MIN_VARIANT = 1
MAX_VARIANT = 15

# Коди завершення програми.
EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2

# Маркер "дані не отримано". Не використовуємо None, бо файл може
# законно містити JSON null — його відхилить уже extract_record().
FAILED = object()


def cve_id_type(value: str) -> str:
    """Тип аргументу --cve для argparse: перевіряє повний збіг шаблону.

    fullmatch (а не match/search) не пропускає зайвих символів на
    початку чи в кінці. Регістр має значення: "cve-..." відхиляється.
    """
    if CVE_PATTERN.fullmatch(value) is None:
        # ArgumentTypeError -> argparse друкує повідомлення в stderr
        # і завершує програму через SystemExit(2).
        raise argparse.ArgumentTypeError(
            f"неправильний ідентифікатор {value!r}; очікується формат "
            "CVE-РРРР-NNNN (наприклад, CVE-2021-44228)"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description=(
            "Перегляд запису CVE з NVD і перевірка правила варіанта. "
            "Результат — один JSON-об'єкт у stdout."
        ),
    )
    parser.add_argument(
        "--cve",
        required=True,
        type=cve_id_type,
        help="ідентифікатор CVE, наприклад CVE-2021-44228",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="шлях до локальної відповіді NVD (UTF-8 JSON); "
        "якщо задано, мережеві запити не виконуються",
    )
    return parser


def is_valid_variant(value: object) -> bool:
    """Перевіряє, що номер варіанта — ціле від 1 до 15 і не bool."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and MIN_VARIANT <= value <= MAX_VARIANT
    )


def load_response(path: Path) -> object:
    """Читає локальну відповідь NVD з UTF-8 JSON-файла.

    Мережа не використовується. Винятки не перехоплюються тут, а
    передаються в main(): OSError (немає файла, немає доступу),
    UnicodeDecodeError (файл не в UTF-8), json.JSONDecodeError.
    """
    text = Path(path).read_text(encoding="utf-8")
    return json.loads(text)


def print_error(message: str) -> None:
    """Друкує зрозуміле повідомлення про помилку в stderr (без стека)."""
    print(f"Помилка: {message}", file=sys.stderr)


def read_local(path: Path) -> object:
    """Завантажує локальний файл; за помилки друкує її й повертає FAILED."""
    try:
        return load_response(path)
    except FileNotFoundError:
        print_error(f"файл не знайдено: {path}")
    except IsADirectoryError:
        print_error(f"шлях вказує на директорію, а не на файл: {path}")
    except UnicodeDecodeError:
        # UnicodeDecodeError — підклас ValueError, тому стоїть ДО
        # json.JSONDecodeError, хоч вони й не перетинаються.
        print_error(f"файл не є текстом у кодуванні UTF-8: {path}")
    except json.JSONDecodeError as error:
        # Позиція помилки корисна й не містить секретів.
        print_error(
            f"файл містить некоректний JSON (рядок {error.lineno}, "
            f"стовпець {error.colno}): {path}"
        )
    except OSError as error:
        # Інші помилки читання: немає прав доступу тощо.
        print_error(f"не вдалося прочитати файл {path} ({error.strerror})")
    return FAILED


def read_remote(cve_id: str) -> object:
    """Отримує відповідь з NVD; за помилки друкує її й повертає FAILED.

    Свідомо НЕ виводимо текст мережевого винятку, заголовки, ключ або
    тіло помилкової відповіді — лише власне повідомлення і код статусу.
    Порядок except важливий: ConnectTimeout є водночас і Timeout, і
    ConnectionError; JSONDecodeError є підкласом RequestException.
    """
    try:
        return api_client.fetch_response(cve_id)
    except requests.exceptions.Timeout:
        print_error("NVD не відповів вчасно (перевищено таймаут)")
    except requests.exceptions.ConnectionError:
        print_error("не вдалося з'єднатися з NVD (перевірте мережу)")
    except requests.exceptions.HTTPError as error:
        status = getattr(error.response, "status_code", None)
        print_error(f"NVD повернув HTTP-помилку, статус {status}")
    except api_client.UnexpectedStatusError as error:
        print_error(f"NVD повернув неочікуваний статус {error.status_code}")
    except requests.exceptions.JSONDecodeError:
        print_error("відповідь NVD не є коректним JSON")
    except requests.exceptions.RequestException:
        # Інші помилки Requests (наприклад, некоректна відповідь).
        print_error("не вдалося виконати запит до NVD")
    return FAILED


def main(argv: list[str] | None = None) -> int:
    """Точка входу CLI. Повертає код завершення (0, 1 або 2)."""
    # Варіант перевіряємо на самому початку запуску. Читаємо ім'я
    # VARIANT_NUMBER з цього модуля, тому тест може підмінити його
    # через monkeypatch.setattr(main, "VARIANT_NUMBER", ...).
    if not is_valid_variant(VARIANT_NUMBER):
        print_error(
            "shared/student.py: VARIANT_NUMBER має бути цілим числом "
            "від 1 до 15"
        )
        return EXIT_USAGE_ERROR

    # Помилки аргументів: argparse сам друкує повідомлення в stderr і
    # піднімає SystemExit(2) — це допустима стандартна поведінка.
    args = build_parser().parse_args(argv)

    # Етап 1. Отримання даних: або локальний файл, або один запит.
    if args.input is not None:
        payload = read_local(args.input)
    else:
        payload = read_remote(args.cve)
    if payload is FAILED:
        # Повідомлення про причину вже надруковано в stderr.
        return EXIT_DATA_ERROR

    # Етап 2. Перевірка структури й застосування правила варіанта.
    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as error:
        # Тексти ValueError формуємо самі в analysis.py: вони не
        # містять секретів чи тіла відповіді, тож їх можна показати.
        print_error(f"некоректні дані NVD: {error}")
        return EXIT_DATA_ERROR

    # Етап 3. Успіх: у stdout — ЛИШЕ один JSON-об'єкт звіту.
    print(json.dumps(report, ensure_ascii=False, indent=4))
    return EXIT_OK


if __name__ == "__main__":
    # Код завершення з main() передаємо інтерпретатору.
    raise SystemExit(main())
