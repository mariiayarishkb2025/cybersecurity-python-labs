"""Шар доступу до даних: усі SQL-запити ЛР №3 (варіант 14).

Правила, яких дотримується модуль:

1. Кожна функція сама відкриває з'єднання (get_connection) і
   ОБОВ'ЯЗКОВО закриває його через contextlib.closing — одного
   глобального з'єднання на всі HTTP-запити немає.
2. Усі значення від користувача передаються ЛИШЕ параметрами "?"
   (параметризовані запити) — це захист від SQL-ін'єкцій.
3. Зміни даних виконуються в блоці "with connection:" — це транзакція:
   за успіху виконується commit(), за будь-якого винятку — rollback().
4. Модуль не імпортує FastAPI. Замість HTTP-помилок він піднімає власні
   винятки (RecordNotFoundError, DuplicateError, ...), а маршрути вже
   перетворюють їх на коди 404/409.
"""

import sqlite3
from collections.abc import Iterable
from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection

# --- Власні винятки шару даних -------------------------------------------


class RepositoryError(Exception):
    """Базовий клас для очікуваних помилок роботи з даними."""


class CategoryNotFoundError(RepositoryError):
    """Категорії з таким id не існує (-> HTTP 404)."""


class RecordNotFoundError(RepositoryError):
    """Запису з таким id не існує (-> HTTP 404)."""


class DuplicateError(RepositoryError):
    """Порушено унікальність code або назви категорії (-> HTTP 409)."""


class CategoryNotEmptyError(RepositoryError):
    """Категорія містить записи, її не можна видалити (-> HTTP 409)."""


# --- Спільні SQL-фрагменти ------------------------------------------------

# Базовий SELECT для записів. JOIN з'єднує запис із його категорією, щоб
# одразу повернути category_name. Псевдоніми r і c скорочують запит.
_RECORD_SELECT = """
    SELECT
        r.id,
        r.code,
        r.title,
        r.category_id,
        c.name AS category_name,
        r.value,
        r.status
    FROM records AS r
    JOIN categories AS c ON c.id = r.category_id
"""

# Порядок полів для INSERT/UPDATE запису.
_RECORD_FIELDS = ("code", "title", "category_id", "value", "status")


# --- Допоміжні функції ----------------------------------------------------


def _connect() -> sqlite3.Connection:
    """Відкрити з'єднання, у якому рядки читаються як словникоподібні.

    sqlite3.Row дозволяє звертатися до стовпців за назвою: row["code"].
    """
    connection = get_connection()
    connection.row_factory = sqlite3.Row
    return connection


def _category_exists(connection: sqlite3.Connection, category_id: int) -> bool:
    """Перевірити, чи існує категорія з таким id."""
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?",
        (category_id,),  # кома робить кортеж з одного елемента
    ).fetchone()
    return row is not None


def _code_exists(
    connection: sqlite3.Connection,
    code: str,
    exclude_record_id: int | None = None,
) -> bool:
    """Перевірити, чи зайнятий code іншим записом.

    exclude_record_id потрібен для PUT: запис може зберегти свій власний
    code, і це не вважається дублікатом.
    """
    if exclude_record_id is None:
        row = connection.execute(
            "SELECT 1 FROM records WHERE code = ?", (code,)
        ).fetchone()
    else:
        row = connection.execute(
            "SELECT 1 FROM records WHERE code = ? AND id <> ?",
            (code, exclude_record_id),
        ).fetchone()
    return row is not None


def _fetch_record(
    connection: sqlite3.Connection, record_id: int
) -> dict[str, Any] | None:
    """Прочитати один запис разом із category_name (або None)."""
    row = connection.execute(
        _RECORD_SELECT + " WHERE r.id = ?", (record_id,)
    ).fetchone()
    return dict(row) if row is not None else None


def _check_record_references(
    connection: sqlite3.Connection,
    record: dict[str, Any],
    exclude_record_id: int | None = None,
) -> None:
    """Перевірити категорію та унікальність code перед записом у БД.

    Ці перевірки дають клієнту зрозуміле повідомлення. Остаточну
    гарантію цілісності все одно дають обмеження FOREIGN KEY та UNIQUE
    у самій базі (див. _translate_integrity_error).
    """
    if not _category_exists(connection, record["category_id"]):
        raise CategoryNotFoundError(
            f"Категорію з id={record['category_id']} не знайдено"
        )
    if _code_exists(connection, record["code"], exclude_record_id):
        raise DuplicateError(f"Запис з code='{record['code']}' вже існує")


def _translate_integrity_error(error: sqlite3.IntegrityError) -> Exception:
    """Перетворити IntegrityError SQLite на зрозумілий виняток шару.

    Спрацьовує, якщо обмеження бази порушено попри попередні перевірки
    (наприклад, два одночасні запити з однаковим code).
    """
    message = str(error)
    if "UNIQUE" in message:
        return DuplicateError("Порушено унікальність даних (дублікат)")
    if "FOREIGN KEY" in message:
        return CategoryNotFoundError("Вказана категорія не існує")
    # Інші порушення (CHECK, NOT NULL) не мали б пройти Pydantic —
    # повертаємо оригінальний виняток, його обробить main.py як 500.
    return error


def _insert_record(
    connection: sqlite3.Connection, record: dict[str, Any]
) -> int:
    """Вставити один запис у ВЖЕ відкриту транзакцію; повернути його id.
    """
    _check_record_references(connection, record)
    cursor = connection.execute(
        "INSERT INTO records (code, title, category_id, value, status) "
        "VALUES (?, ?, ?, ?, ?)",
        tuple(record[field] for field in _RECORD_FIELDS),
    )
    return cursor.lastrowid


# --- Категорії ------------------------------------------------------------


def list_categories() -> list[dict[str, Any]]:
    """Повернути всі категорії за зростанням id."""
    with closing(_connect()) as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id ASC"
        ).fetchall()
    return [dict(row) for row in rows]


def create_category(name: str) -> dict[str, Any]:
    """Створити категорію; DuplicateError, якщо назва вже існує."""
    with closing(_connect()) as connection:
        try:
            # with connection: -> commit за успіху, rollback за винятку.
            with connection:
                cursor = connection.execute(
                    "INSERT INTO categories (name) VALUES (?)", (name,)
                )
        except sqlite3.IntegrityError as error:
            if "UNIQUE" in str(error):
                raise DuplicateError(
                    f"Категорія з назвою '{name}' вже існує"
                ) from error
            raise
        return {"id": cursor.lastrowid, "name": name}


def delete_category(category_id: int) -> None:
    """Видалити ПОРОЖНЮ категорію.

    CategoryNotFoundError — категорії немає;
    CategoryNotEmptyError — у категорії є записи.
    """
    with closing(_connect()) as connection:
        try:
            with connection:
                if not _category_exists(connection, category_id):
                    raise CategoryNotFoundError(
                        f"Категорію з id={category_id} не знайдено"
                    )
                has_records = connection.execute(
                    "SELECT 1 FROM records WHERE category_id = ? LIMIT 1",
                    (category_id,),
                ).fetchone()
                if has_records is not None:
                    raise CategoryNotEmptyError(
                        f"Категорія з id={category_id} містить записи, "
                        "тому її не можна видалити"
                    )
                connection.execute(
                    "DELETE FROM categories WHERE id = ?", (category_id,)
                )
        except sqlite3.IntegrityError as error:
            # Запасний варіант: ON DELETE RESTRICT у схемі заборонив
            # видалення, бо записи з'явилися між перевіркою і DELETE.
            raise CategoryNotEmptyError(
                f"Категорія з id={category_id} містить записи"
            ) from error


# --- Записи: читання ------------------------------------------------------


def get_record(record_id: int) -> dict[str, Any]:
    """Повернути запис за id; RecordNotFoundError, якщо його немає."""
    with closing(_connect()) as connection:
        record = _fetch_record(connection, record_id)
    if record is None:
        raise RecordNotFoundError(f"Запис з id={record_id} не знайдено")
    return record


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Повернути список записів із фільтрами та поділом на сторінки.

    Умови WHERE збираються динамічно, але кожен SQL-фрагмент — це
    ЗАЗДАЛЕГІДЬ записаний у коді рядок. Значення від користувача
    потрапляють лише в список params і підставляються замість "?".
    """
    conditions: list[str] = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        # instr() шукає БУКВАЛЬНИЙ підрядок з урахуванням регістру,
        # тому % і _ тут не є шаблонами (на відміну від LIKE).
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    sql = _RECORD_SELECT
    if conditions:
        # Кілька фільтрів об'єднуються через AND.
        sql += " WHERE " + " AND ".join(conditions)
    # Стабільний порядок за id потрібен, щоб limit/offset давали
    # передбачувані сторінки.
    sql += " ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with closing(_connect()) as connection:
        rows = connection.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


# --- Записи: зміна даних --------------------------------------------------


def create_record(record: dict[str, Any]) -> dict[str, Any]:
    """Створити один запис і повернути його разом із category_name."""
    with closing(_connect()) as connection:
        try:
            with connection:
                record_id = _insert_record(connection, record)
        except sqlite3.IntegrityError as error:
            raise _translate_integrity_error(error) from error
        return _fetch_record(connection, record_id)


def replace_record(record_id: int, record: dict[str, Any]) -> dict[str, Any]:
    """Повністю замінити змінювані поля запису (PUT). id не змінюється."""
    with closing(_connect()) as connection:
        try:
            with connection:
                # Спочатку явно перевіряємо, що запис існує, а не
                # покладаємося лише на «успішний» UPDATE (він не дає
                # помилки, навіть якщо не змінив жодного рядка).
                if _fetch_record(connection, record_id) is None:
                    raise RecordNotFoundError(
                        f"Запис з id={record_id} не знайдено"
                    )
                _check_record_references(
                    connection, record, exclude_record_id=record_id
                )
                connection.execute(
                    "UPDATE records "
                    "SET code = ?, title = ?, category_id = ?, "
                    "value = ?, status = ? "
                    "WHERE id = ?",
                    (*(record[field] for field in _RECORD_FIELDS), record_id),
                )
        except sqlite3.IntegrityError as error:
            raise _translate_integrity_error(error) from error
        return _fetch_record(connection, record_id)


def delete_record(record_id: int) -> None:
    """Видалити запис; RecordNotFoundError, якщо його немає."""
    with closing(_connect()) as connection:
        with connection:
            cursor = connection.execute(
                "DELETE FROM records WHERE id = ?", (record_id,)
            )
        # rowcount — кількість реально видалених рядків. 0 означає, що
        # запису з таким id не було.
        if cursor.rowcount == 0:
            raise RecordNotFoundError(f"Запис з id={record_id} не знайдено")


def create_records_bulk(
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Пакетно створити записи в ОДНІЙ транзакції (усе або нічого).

    Якщо будь-який елемент має дублікат code (у базі або всередині
    пакета), посилається на неіснуючу категорію чи порушує обмеження —
    виняток виходить із блоку "with connection", і SQLite скасовує
    (rollback) ВСІ вставки цього пакета. Окремого commit() після
    кожного елемента немає.
    """
    # Дублікати всередині самого пакета перевіряємо ще до бази.
    seen_codes: set[str] = set()
    for record in records:
        if record["code"] in seen_codes:
            raise DuplicateError(
                f"code='{record['code']}' повторюється всередині пакета"
            )
        seen_codes.add(record["code"])

    with closing(_connect()) as connection:
        try:
            with connection:  # одна транзакція на весь пакет
                created_ids = [
                    _insert_record(connection, record) for record in records
                ]
        except sqlite3.IntegrityError as error:
            raise _translate_integrity_error(error) from error
        # Сюди доходимо лише після успішного commit.
        return [_fetch_record(connection, rid) for rid in created_ids]


# --- Початкове заповнення (для seed.py) ----------------------------------


def is_database_empty() -> bool:
    """True, якщо в обох таблицях немає жодного рядка."""
    with closing(_connect()) as connection:
        row = connection.execute(
            "SELECT "
            "(SELECT COUNT(*) FROM categories) AS categories_count, "
            "(SELECT COUNT(*) FROM records) AS records_count"
        ).fetchone()
    return row["categories_count"] == 0 and row["records_count"] == 0


def insert_seed_data(
    categories: Iterable[dict[str, Any]],
    records: Iterable[dict[str, Any]],
) -> None:
    """Додати початкові категорії (з id із JSON) та записи однією
    транзакцією. Будь-яка помилка скасовує весь пакет.

    INSERT OR IGNORE свідомо НЕ використовується: він приховав би
    помилки в початкових даних.
    """
    with closing(_connect()) as connection:
        with connection:
            connection.executemany(
                "INSERT INTO categories (id, name) VALUES (?, ?)",
                [(item["id"], item["name"]) for item in categories],
            )
            connection.executemany(
                "INSERT INTO records "
                "(code, title, category_id, value, status) "
                "VALUES (?, ?, ?, ?, ?)",
                [
                    tuple(item[field] for field in _RECORD_FIELDS)
                    for item in records
                ],
            )
