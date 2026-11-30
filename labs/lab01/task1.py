"""Завдання 1: комплексний аналізатор надійності паролів (варіант 14)."""

import os
import random
import string
import sys
from collections import Counter

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__),
                                             '../../cybersecurity-python-labs/')))
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

# Вхідні дані варіанту 14
PASSWORDS = [
    "C2@Command", "plain123", "Backdoor@D3tect", "public123",
    "Rootkti@Hunt", "access123", "Exploit@An4lysis", "basic",
    "Payload@D3code", "default123", "123456789012", "dmcamc;l777",
]
CRITERIA = {
    "min_length": 10,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
FORBIDDEN_PASSWORDS = {
    "plain123", "public123", "access123", "basic", "default123", "user",
}

# Назви категорій надійності
FORBIDDEN = "Forbidden"
WEAK = "Weak"
MEDIUM = "Medium"
STRONG = "Strong"
VERY_STRONG = "Very strong"

# Які групи символів вимагає кожен прапорець із CRITERIA
REQUIRED_GROUPS = {
    "require_digits": "digit",
    "require_upper": "upper",
    "require_special": "special",
}
# На скільки символів довший пароль має бути для категорії "Very strong"
EXTRA_LENGTH_FOR_VERY_STRONG = 4


def add_duplicates(passwords, count=3, seed=None):
    """Додає в кінець списку дублікати `count` випадкових паролів.

    Повертає новий список та індекси, що були обрані (початковий
    список не змінюється). Параметр seed потрібен лише для тестів.
    """
    rng = random.Random(seed)
    indices = rng.sample(range(len(passwords)), count)
    result = list(passwords)
    for index in indices:
        result.append(passwords[index])
    return result, indices


def get_char_groups(password):
    """Визначає, які групи символів є в паролі."""
    return {
        "digit": any(ch.isdigit() for ch in password),
        "upper": any(ch.isupper() for ch in password),
        "lower": any(ch.islower() for ch in password),
        "special": any(ch in string.punctuation for ch in password),
    }


def evaluate_password(password, criteria, forbidden, counts):
    """Повертає категорію надійності пароля.

    counts - Counter, що показує, скільки разів кожен пароль
    зустрічається у (вже доповненому дублікатами) списку.
    """
    min_length = criteria["min_length"]

    # 1. Заборонений: у чорному списку або занадто короткий
    if password in forbidden or len(password) < min_length:
        return FORBIDDEN

    groups = get_char_groups(password)
    required = [
        group for flag, group in REQUIRED_GROUPS.items()
        if criteria.get(flag)
    ]
    meets_all = all(groups[group] for group in required)

    # 2. Сильний / Дуже сильний: виконано всі критерії
    if meets_all:
        long_enough = (
            len(password) >= min_length + EXTRA_LENGTH_FOR_VERY_STRONG
        )
        if long_enough and counts[password] == 1:
            return VERY_STRONG
        return STRONG

    # 3. Середній / Слабкий: виконано лише частину критеріїв
    groups_met = sum(groups.values())
    if groups_met >= 2:
        return MEDIUM
    if groups_met == 1:
        return WEAK
    return FORBIDDEN  # не виконано жодного критерію


def print_table(passwords, criteria, forbidden):
    """Виводить результати аналізу у вигляді таблиці."""
    counts = Counter(passwords)
    line = "-" * 70
    print(line)
    print(f"{'№':<4}{'Пароль':<22}{'Довжина':<9}{'Повторів':<10}Категорія")
    print(line)
    for number, password in enumerate(passwords, start=1):
        category = evaluate_password(password, criteria, forbidden, counts)
        print(
            f"{number:<4}{password:<22}{len(password):<9}"
            f"{counts[password]:<10}{category}"
        )
    print(line)

    summary = Counter(
        evaluate_password(pwd, criteria, forbidden, counts)
        for pwd in passwords
    )
    print("Підсумок:", dict(summary))


def run_task1(seed=None):
    """Запускає завдання 1."""
    print(f"Студент: {STUDENT_NAME} | Варіант: {VARIANT_NUMBER}"
          f" | Група: {GROUP_NAME}")
    print("=== ЗАВДАННЯ 1: Аналізатор надійності паролів ===")

    passwords, indices = add_duplicates(PASSWORDS, count=3, seed=seed)
    print("Випадкові індекси для дублювання:", sorted(indices))
    print("Продубльовані паролі:", [PASSWORDS[i] for i in indices], "\n")

    print_table(passwords, CRITERIA, FORBIDDEN_PASSWORDS)


if __name__ == "__main__":

    run_task1()
