"""Створення файлу бази SQLite та виконання готового SQL-скрипту.

Код функцій узято з методички ЛР №3; додано лише
коментарі. Модуль не залежить від FastAPI: його використовують і
seed.py (консольне заповнення), і main.py (запуск API).

Запуск із кореня репозиторію:
    python -m labs.lab03.database
"""

import sqlite3
from contextlib import closing
from pathlib import Path

# Шляхи будуються відносно розташування ЦЬОГО файлу, а не поточної
# робочої директорії. Тому база завжди створюється в labs/lab03/data/,
# незалежно від того, з якої папки запущено програму.
BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "data" / "lab3.sqlite3"
SCHEMA_PATH = BASE_DIR / "schema.sql"


def get_connection() -> sqlite3.Connection:
    """Відкрити з'єднання з перевіркою зовнішніх ключів."""
    # Якщо папки data/ ще немає (наприклад, після клонування), створюємо.
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    # sqlite3.connect сам створює файл бази, якщо його ще немає:
    # окремої команди CREATE DATABASE у SQLite не існує.
    connection = sqlite3.connect(DATABASE_PATH)
    try:
        # У SQLite перевірка FOREIGN KEY вимкнена за замовчуванням і
        # діє лише в межах одного з'єднання, тому вмикаємо її для
        # КОЖНОГО нового з'єднання ще до початку будь-якої транзакції.
        connection.execute("PRAGMA foreign_keys = ON")
        return connection
    except sqlite3.Error:
        # Якщо налаштування не вдалося — не залишаємо відкрите з'єднання.
        connection.close()
        raise


def initialize_database() -> None:
    """Створити таблиці за готовим SQL-скриптом."""
    script = SCHEMA_PATH.read_text(encoding="utf-8")
    # closing() гарантує виклик connection.close() після блоку,
    # навіть якщо всередині сталася помилка.
    with closing(get_connection()) as connection:
        try:
            # executescript виконує весь файл schema.sql (кілька команд).
            # Завдяки CREATE TABLE IF NOT EXISTS повторний запуск не
            # видаляє і не перезаписує наявні таблиці та дані.
            connection.executescript(script)
        except sqlite3.Error:
            # Скасовуємо незавершену транзакцію і передаємо помилку далі.
            connection.rollback()
            raise


if __name__ == "__main__":
    initialize_database()
