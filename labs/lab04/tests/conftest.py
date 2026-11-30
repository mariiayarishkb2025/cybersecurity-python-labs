"""Спільні фікстури pytest для тестів ЛР №4.

conftest.py pytest підхоплює автоматично — імпортувати його не треба.
"""

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Ізолює КОЖЕН тест (autouse=True — без явного підключення).

    1. Видаляє успадкований NVD_API_KEY: тест не повинен залежати від
       того, чи задано ключ у середовищі розробника.
    2. Видаляє Session.request: будь-який справжній запит через
       Requests (requests.get теж іде через нього) завершиться
       AttributeError. Двійник requests.get, підставлений через
       monkeypatch, працює, бо справжню функцію не викликає.
    Після тесту monkeypatch автоматично все відновлює.
    """
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")
