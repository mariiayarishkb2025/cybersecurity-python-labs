"""Парсинг HTML-сторінок у первинні записи (ЛР №5, завдання 1).

Модуль відповідає лише за перетворення HTML на таблицю рядків:
* parse_page()      — розбирає ТЕКСТ однієї сторінки (файлів не читає);
* load_raw_table()  — читає page_1.html і page_2.html у UTF-8, викликає
                      parse_page() для кожної та збирає один DataFrame.

Числа тут НЕ перетворюються: x і y залишаються рядками з десятковими
комами та позначками пропусків. Очищення й аналіз виконує analysis.py.
Імпорт модуля нічого не читає і не записує.
"""

from pathlib import Path

import pandas as pd
from bs4 import BeautifulSoup

# Контейнер із картками та селектор карток усередині нього.
# Шукаємо картки ЛИШЕ в межах main#measurements, тому службовий текст
# і числа поза контейнером не потрапляють до записів.
CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "article.measurement"

# Сторінки варіанта, які читаємо саме в такому порядку. Порядок важливий:
# під час видалення дублікатів залишаємо першу появу.
PAGE_FILES = ("page_1.html", "page_2.html")

# Стовпці первинної таблиці (розділ 3.2 методички).
RAW_COLUMNS = [
    "source_file",  # ім'я файла: page_1.html або page_2.html
    "card_index",  # позиція картки у файлі, починаючи з 1
    "record_id",  # атрибут data-id
    "observed_at",  # атрибут datetime елемента <time>
    "group",  # текст .group
    "x",  # текст .x (рядок, без перетворення на число)
    "y",  # текст .y (рядок, без перетворення на число)
]


class PageStructureError(ValueError):
    """Сторінка не має контейнера main#measurements або карток у ньому."""


def _field_text(card, selector: str) -> str:
    """Повертає текст елемента всередині картки або "", якщо його немає.

    select_one() повертає None, коли збігу немає, тому перевіряємо це
    перед get_text(). strip=True прибирає пробіли на початку й у кінці.
    """
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def _attribute(element, name: str) -> str:
    """Повертає значення атрибута без крайніх пробілів або ""."""
    if element is None:
        return ""
    value = element.get(name)
    return value.strip() if isinstance(value, str) else ""


def parse_page(html: str, source_file: str) -> list[dict]:
    """Розбирає текст однієї HTML-сторінки та повертає первинні записи.

    Кожна картка article.measurement усередині main#measurements стає
    одним словником зі стовпцями RAW_COLUMNS. Усі поля збираються в
    межах ОДНІЄЇ картки, тому пропущений елемент в одній картці не
    зсуває значення інших карток. Відсутнє поле зберігається як "".

    Raises:
        PageStructureError: немає контейнера або в ньому немає карток.
    """
    # html.parser — вбудований аналізатор Python, окремих пакетів
    # для нього встановлювати не потрібно.
    soup = BeautifulSoup(html, "html.parser")

    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(
            f"{source_file}: не знайдено контейнер {CONTAINER_SELECTOR}"
        )

    # select() повертає СПИСОК усіх збігів (можливо, порожній).
    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток {CARD_SELECTOR}"
        )

    records = []
    # enumerate(..., start=1) нумерує картки з 1, як вимагає card_index.
    for card_index, card in enumerate(cards, start=1):
        records.append(
            {
                "source_file": source_file,
                "card_index": card_index,
                "record_id": _attribute(card, "data-id"),
                # Дату беремо з атрибута datetime, а не з видимого
                # підпису "Date: ...".
                "observed_at": _attribute(card.select_one("time"), "datetime"),
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records


def load_raw_table(input_dir: Path) -> pd.DataFrame:
    """Читає page_1.html і page_2.html та повертає первинну таблицю.

    Файли читаються в кодуванні UTF-8 у порядку PAGE_FILES. Записи
    обох сторінок об'єднуються в один DataFrame: кожен словник стає
    рядком, ключі — назвами стовпців.

    Raises:
        FileNotFoundError / OSError: файла немає або його не прочитати.
        UnicodeDecodeError: файл не в кодуванні UTF-8.
        PageStructureError: неправильна структура сторінки.
    """
    records = []
    for name in PAGE_FILES:
        path = Path(input_dir) / name
        html = path.read_text(encoding="utf-8")
        records.extend(parse_page(html, name))
    return pd.DataFrame(records, columns=RAW_COLUMNS)
