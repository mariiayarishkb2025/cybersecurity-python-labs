"""Початкове заповнення бази з data/seed.json (варіант 14).

Порядок роботи:
1. Створити таблиці (initialize_database) — це окрема дія, ПОЗА
   транзакцією додавання записів.
2. Прочитати seed.json і перевірити його через Pydantic та додаткові
   перевірки (кількість, унікальність, посилання на категорії).
3. Якщо база вже містить дані — нічого не змінювати й вивести
   повідомлення (повторний запуск не створює дублікатів).
4. Якщо база порожня — додати 3 категорії та 8 записів в ОДНІЙ
   транзакції. Будь-яка помилка скасовує весь пакет.

Запуск із кореня репозиторію:
    python -m labs.lab03.seed
"""

import logging
import sqlite3
import sys
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from labs.lab03 import config, repository
from labs.lab03.database import DATABASE_PATH, initialize_database
from labs.lab03.schemas import RecordCreate

logger = logging.getLogger(__name__)

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"


class SeedError(Exception):
    """Початкові дані некоректні."""


class SeedCategory(BaseModel):
    """Категорія в seed.json — на відміну від API, тут id задається."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    id: int = Field(gt=0, strict=True)
    name: str = Field(
        min_length=config.CATEGORY_NAME_MIN,
        max_length=config.CATEGORY_NAME_MAX,
    )


class SeedData(BaseModel):
    """Структура seed.json: об'єкт із двома масивами.

    Кожен запис перевіряється тією самою моделлю RecordCreate, що й
    у POST /records, тому правила для JSON і для API однакові.
    """

    model_config = ConfigDict(extra="forbid")

    categories: list[SeedCategory]
    records: list[RecordCreate]


def load_seed_data(path: Path = SEED_PATH) -> SeedData:
    """Прочитати й перевірити seed.json; SeedError, якщо дані некоректні."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        message = f"Файл початкових даних не знайдено: {path}"
        raise SeedError(message) from error

    try:
        # model_validate_json перевіряє і синтаксис JSON, і типи/межі.
        data = SeedData.model_validate_json(text)
    except ValidationError as error:
        raise SeedError(f"Початкові дані некоректні:\n{error}") from error

    _check_seed_consistency(data)
    return data


def _check_seed_consistency(data: SeedData) -> None:
    """Перевірки, які стосуються набору даних загалом, а не одного поля."""
    if len(data.categories) != config.SEED_CATEGORIES_COUNT:
        raise SeedError(
            f"Очікується {config.SEED_CATEGORIES_COUNT} категорії, "
            f"отримано {len(data.categories)}"
        )
    if len(data.records) != config.SEED_RECORDS_COUNT:
        raise SeedError(
            f"Очікується {config.SEED_RECORDS_COUNT} записів, "
            f"отримано {len(data.records)}"
        )

    category_ids = [item.id for item in data.categories]
    category_names = [item.name for item in data.categories]
    record_codes = [item.code for item in data.records]

    # set прибирає повтори: якщо довжина зменшилася — є дублікати.
    if len(set(category_ids)) != len(category_ids):
        raise SeedError("У seed.json повторюються id категорій")
    if len(set(category_names)) != len(category_names):
        raise SeedError("У seed.json повторюються назви категорій")
    if len(set(record_codes)) != len(record_codes):
        raise SeedError("У seed.json повторюються code записів")

    for record in data.records:
        if record.category_id not in category_ids:
            raise SeedError(
                f"Запис {record.code} посилається на неіснуючу "
                f"категорію id={record.category_id}"
            )


def seed_database(path: Path = SEED_PATH) -> int:
    """Виконати заповнення. Повертає код завершення (0 — успіх)."""
    try:
        initialize_database()
        data = load_seed_data(path)
    except SeedError as error:
        print(f"[ПОМИЛКА] {error}")
        print("Заповнення скасовано, база не змінена.")
        return 1
    except sqlite3.Error:
        logger.exception("Не вдалося створити таблиці бази даних")
        print("[ПОМИЛКА] Не вдалося створити таблиці бази даних.")
        return 1

    if not repository.is_database_empty():
        print(
            "База вже містить дані — повторне заповнення пропущено, "
            "дані не змінено."
        )
        return 0

    try:
        repository.insert_seed_data(
            [item.model_dump() for item in data.categories],
            [item.model_dump() for item in data.records],
        )
    except sqlite3.Error:
        # Технічні деталі (текст помилки SQLite) — лише в журнал.
        logger.exception("Помилка під час початкового заповнення")
        print(
            "[ПОМИЛКА] Початкові дані порушують обмеження бази. "
            "Весь пакет скасовано, жоден запис не збережено."
        )
        return 1

    above_threshold = sum(
        1 for item in data.records if item.value >= config.RISK_THRESHOLD
    )
    print(f"Базу {DATABASE_PATH.name} заповнено початковими даними.")
    print(
        f"Додано категорій: {len(data.categories)}, "
        f"записів: {len(data.records)}."
    )
    print(
        f"Знахідок із ризиком >= {config.RISK_THRESHOLD} "
        f"{config.VALUE_UNIT}: {above_threshold}."
    )
    return 0


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    sys.exit(seed_database())
