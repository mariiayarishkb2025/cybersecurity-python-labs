"""Завдання 2: багаторівнева система контролю доступу (варіант 14)."""

import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__),
                                             '../../cybersecurity-python-labs/')))
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

# Вхідні дані варіанту 14
# словник
USERS = {
    "blockchain_dev": {
        "role": "blockchain_developer", "clearance": 3,
        "department": "Blockchain", "active": True,
    },
    "smart_contract_auditor": {
        "role": "contract_auditor", "clearance": 3,
        "department": "Audit", "active": True,
    },
    "crypto_trader": {
        "role": "trader", "clearance": 2,
        "department": "Trading", "active": True,
    },
    "wallet_user": {
        "role": "wallet_user", "clearance": 1,
        "department": "Users", "active": True,
    },
    "mining_pool": {
        "role": "miner", "clearance": 1,
        "department": "Mining", "active": False,
    },
}
# список
RESOURCES = [
    ("smart_contracts", 3), ("audit_reports", 3),
    ("trading_algorithms", 2), ("wallet_interface", 1),
    ("private_keys", 3), ("public_blockchain", 1),
    ("defi_protocols", 3), ("validator_nodes", 3),
    ("market_data", 2), ("community_forum", 1),
]
# кортеж
SECURITY_LEVELS = (
    "Public Blockchain", "Permissioned", "Private Network", "Institutional",
)
# множина
BLOCKED_USERS = {"mining_pool", "flash_loan_attack", "rug_pull_scam"}


def get_level_name(level, security_levels):
    """Перетворює числовий рівень (1-4) на текстову назву."""
    return security_levels[level - 1]  # нумерація рівнів з 1, індекс з 0


def print_resources(resources, security_levels):
    """Виводить список ресурсів із текстовими назвами рівнів."""
    print("Ресурси системи:")
    for name, level in resources:
        level_name = get_level_name(level, security_levels)
        print(f"  {name:<22} рівень {level} -> {level_name}")
    print()


def check_access(username, resource_level, users, blocked_users):
    """Перевіряє доступ користувача до ресурсу.

    Повертає кортеж (дозволено: bool, причина: str). Порядок перевірок
    важливий: спочатку існування, потім блокування, потім активність
    і лише наприкінці рівень допуску.
    """
    user = users.get(username)
    if user is None:
        return False, "User not found"
    if username in blocked_users:
        return False, "User is blocked"
    if not user["active"]:
        return False, "Account inactive"
    if user["clearance"] >= resource_level:
        return True, ""
    return False, "Insufficient clearance"


def format_result(username, resource_name, allowed, reason):
    """Формує рядок результату."""
    verdict = "ALLOW" if allowed else f"DENY ({reason})"
    return f"user={username} resource={resource_name} -> {verdict}"


def run_task2():
    """Запускає завдання 2."""
    print(f"Студент: {STUDENT_NAME} | Варіант: {VARIANT_NUMBER}"
          f" | Група: {GROUP_NAME}")
    print("=== ЗАВДАННЯ 2: Багаторівнева система контролю доступу ===\n")
    print_resources(RESOURCES, SECURITY_LEVELS)

    print("Результати перевірки доступу:")
    for username in USERS:
        for resource_name, level in RESOURCES:
            allowed, reason = check_access(
                username, level, USERS, BLOCKED_USERS
            )
            print(format_result(username, resource_name, allowed, reason))
        print()


if __name__ == "__main__":

    run_task2()
