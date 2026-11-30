"""Завдання 3: хешування, CSV-база та JSON-логування (варіант 14)."""

import csv
import functools
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime
from pathlib import Path

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__),
                                             '../../cybersecurity-python-labs/')))
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

# Параметри варіанту 14
HASH_ALGORITHM = "sha512"
MIN_PASSWORD_LENGTH = 16

# Шляхи до файлів
DATA_DIR = Path(__file__).resolve().parent / "data"
USERS_FILE = DATA_DIR / "users.csv"
LOG_FILE = DATA_DIR / "log.json"

DEFAULT_SALT = "00000"
# Персональна сіль: номер варіанту, доповнений зліва нулями до 5 символів
PERSONAL_SALT = str(VARIANT_NUMBER).zfill(5)  # -> "00014"

# Кортеж users_to_register: 10 записів (логін, пароль).
USERS_TO_REGISTER = (
    ("blockchain_dev", "Bl0ckch@in-Dev#2026!"),
    ("smart_auditor", "Sm@rtContr4ct-Audit99"),
    ("crypto_trader", "Tr4der$Crypto_Market1"),
    ("wallet_user", "W@llet-Us3r-Secret42"),
    ("validator01", "V@lidat0r-Node-Key#01"),
    ("defi_analyst", "DeF1-An@lyst-Pass2026"),
    ("mining_pool", "M1ning-P00l-Access#7"),
    ("node_operator", "N0de_Oper@tor-Str0ng!"),
    ("key_manager", "K3y-Manag3r-Vault#2026"),
    ("community_mod", "C0mmunity-M0d@Forum88"),
    ("", "C0mmunity-M0d@Forum88"),
    ("community_mod", ""),
)


class ValidationError(Exception):
    """Пароль не проходить перевірку політики."""


def generate_hash(password: str, salt: str = DEFAULT_SALT) -> str:
    """Повертає шістнадцятковий хеш від конкатенації пароля та солі."""
    if not password or not salt:
        raise ValueError("Пароль і сіль не можуть бути порожніми")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Пароль має містити щонайменше {MIN_PASSWORD_LENGTH} символів"
        )
    data = (password + salt).encode("utf-8")
    return hashlib.new(HASH_ALGORITHM, data).hexdigest()


def _mask_arguments(args, kwargs):
    """Ховає пароль в аргументах, щоб він не потрапив у лог відкритим."""
    masked_args = list(args[:1]) + ["***"] * max(len(args) - 1, 0)
    masked_kwargs = {
        key: "***" if key == "password" else value
        for key, value in kwargs.items()
    }
    return masked_args, masked_kwargs


def append_log(entry):
    """Додає запис до log.json (файл містить список подій)."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        with open(LOG_FILE, encoding="utf-8") as file:
            events = json.load(file)
    except (FileNotFoundError, json.JSONDecodeError):
        events = []  # файлу ще немає або він пошкоджений - починаємо заново
    events.append(entry)
    with open(LOG_FILE, "w", encoding="utf-8") as file:
        json.dump(events, file, ensure_ascii=False, indent=2)


def log_event(func):
    """Декоратор: записує кожну спробу виклику функції у log.json."""

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        success = False
        try:
            result = func(*args, **kwargs)
            success = bool(result)
            return result
        finally:
            # finally виконується і при помилці - невдалі спроби теж
            # потрапляють у журнал, а виняток піднімається далі
            username = args[0] if args else kwargs.get("username", "")
            masked_args, masked_kwargs = _mask_arguments(args, kwargs)
            entry = {
                "event": func.__name__,
                "user": username,
                "result": "success" if success else "failure",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "args": masked_args,
                "kwargs": masked_kwargs,
            }
            try:
                append_log(entry)
            except OSError as error:
                print(f"Не вдалося записати лог: {error}", file=sys.stderr)

    return wrapper


def create_user(username, password):
    """Реєструє користувача: перетворює пароль на хеш.

    Повертає кортеж із двох елементів (логін, хеш).
    """
    if not username or not username.strip():
        raise ValueError("Помилка! Логін не може бути порожнім")
    if not password or not password.strip():
        raise ValueError("Помилка! Пароль не може бути порожнім")
    hash_value = generate_hash(password, PERSONAL_SALT)
    return username, hash_value
def create_users(users_list):
    """Хешує всіх користувачів і записує їх у users.csv.

    Некоректні записи (порожній логін або пароль) пропускаються з
    повідомленням про помилку, решта користувачів реєструється далі.
    """
    records = []
    for username, password in users_list:
        try:
            records.append(create_user(username, password))
        except (ValueError, ValidationError) as error:
            print(f"[Пропущено] {username!r}: {error}")

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with open(USERS_FILE, "w", newline="", encoding="utf-8") as file:
        csv.writer(file).writerows(records)
    return records

def read_users_db():
    """Читає users.csv у список кортежів (логін, хеш)."""
    with open(USERS_FILE, newline="", encoding="utf-8") as file:
        return [tuple(row) for row in csv.reader(file) if row]


def print_users_table(users_db):
    """Виводить базу користувачів у вигляді таблиці."""
    line = "-" * 70
    print(line)
    print(f"{'№':<4}{'Логін':<18}Хеш пароля (перші 40 із 128 символів)")
    print(line)
    for number, (username, hash_value) in enumerate(users_db, start=1):
        print(f"{number:<4}{username:<18}{hash_value[:40]}...")
    print(line)


@log_event
def login(username: str, password: str) -> bool:
    """Перевіряє логін і пароль за базою users.csv."""
    if not username or not password:
        raise ValueError("Логін і пароль не можуть бути порожніми")
    users_db = dict(read_users_db())
    stored_hash = users_db.get(username)
    if stored_hash is None:
        return False
    candidate_hash = generate_hash(password, PERSONAL_SALT)
    # compare_digest порівнює за сталий час (захист від timing-атак)
    return hmac.compare_digest(candidate_hash, stored_hash)


def try_login(username, password):
    """Викликає login() і безпечно обробляє всі можливі винятки."""
    try:
        success = login(username, password)
    except ValidationError as error:
        print(f"[ValidationError] {username!r}: {error}")
    except ValueError as error:
        print(f"[ValueError] {error}")
    except FileNotFoundError:
        print("[FileNotFoundError] База користувачів не знайдена")
    except PermissionError:
        print("[PermissionError] Немає доступу до файлу")
    except IOError as error:  # IOError - синонім OSError
        print(f"[IOError] Помилка вводу-виводу: {error}")
    else:
        result = "УСПІХ" if success else "ВІДМОВА"
        print(f"login({username!r}) -> {result}")


def demonstrate_exceptions():
    """Показує роботу generate_hash() у правильних і хибних випадках."""
    print("Перевірка generate_hash():")
    print("  сіль:", PERSONAL_SALT)
    cases = (
        ("Bl0ckch@in-Dev#2026!", PERSONAL_SALT),
        ("", PERSONAL_SALT),
        ("Bl0ckch@in-Dev#2026!", ""),
        ("short", PERSONAL_SALT),
    )
    for password, salt in cases:
        try:
            hash_value = generate_hash(password, salt)
            print(f"  OK: {hash_value[:32]}...")
        except ValidationError as error:
            print(f"  ValidationError: {error}")
        except ValueError as error:
            print(f"  ValueError: {error}")
    print()


def print_log_tail(count=5):
    """Виводить останні події з log.json."""
    try:
        with open(LOG_FILE, encoding="utf-8") as file:
            events = json.load(file)
    except (FileNotFoundError, PermissionError, json.JSONDecodeError) as err:
        print(f"Не вдалося прочитати лог: {err}")
        return
    print(f"Останні події журналу (усього записів: {len(events)}):")
    for event in events[-count:]:
        print(json.dumps(event, ensure_ascii=False))


def run_task3():
    """Запускає завдання 3."""
    print("=== ЗАВДАННЯ 3: Хешування, CSV-база та JSON-логування ===")
    print(f"Студент: {STUDENT_NAME} | Варіант: {VARIANT_NUMBER}"
          f" | Група: {GROUP_NAME}")
    print(f"Алгоритм: {HASH_ALGORITHM}, мін. довжина: {MIN_PASSWORD_LENGTH}")
    demonstrate_exceptions()

    try:
        records = create_users(USERS_TO_REGISTER)
        print(f"Створено {len(records)} користувачів -> {USERS_FILE.name}\n")
        users_db = read_users_db()
    except ValidationError as error:
        print(f"[ValidationError] Реєстрацію скасовано: {error}")
        return
    except ValueError as error:
        print(f"[ValueError] {error}")
        return
    except FileNotFoundError:
        print("[FileNotFoundError] Файл або папку не знайдено")
        return
    except PermissionError:
        print("[PermissionError] Немає прав для запису у папку data")
        return
    except IOError as error:
        print(f"[IOError] Помилка вводу-виводу: {error}")
        return

    print_users_table(users_db)
    print("\nСпроби входу:")
    try_login("blockchain_dev", "Bl0ckch@in-Dev#2026!")  # правильний
    try_login("blockchain_dev", "Wr0ng-Passw0rd-Attempt!")  # хибний пароль
    try_login("ghost_user", "Bl0ckch@in-Dev#2026!")  # немає користувача
    try_login("", "Bl0ckch@in-Dev#2026!")  # порожній логін
    try_login("wallet_user", "short")  # занадто короткий пароль
    try_login("blockchain_dev", "") # порожній пароль
    print()
    print_log_tail()


if __name__ == "__main__":

    run_task3()
