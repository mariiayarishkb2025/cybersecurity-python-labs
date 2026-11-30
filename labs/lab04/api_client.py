"""HTTP-клієнт NVD CVE API 2.0 (ЛР №4).

Модуль відповідає ЛИШЕ за мережеву частину:
* build_headers() — формує HTTP-заголовки (Accept і, за наявності, apiKey);
* fetch_response() — виконує один GET-запит і повертає декодований JSON.

Семантичну перевірку даних (чи є запис, чи коректна оцінка CVSS тощо)
виконує модуль analysis.py. Під час імпорту цей модуль нічого не читає
і не виконує жодних запитів — лише оголошує константи та функції.
"""

import os

# Імпортуємо модуль requests цілком (а не "from requests import get"),
# тому в тестах підміняємо саме api_client.requests.get — там, де код
# шукає це ім'я під час виклику.
import requests

# Фіксована адреса NVD CVE API 2.0. Довільну адресу з командного рядка
# програма не приймає, щоб не можна було спрямувати запит (і ключ!)
# на сторонній сервер.
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Таймаут (з'єднання, читання) у секундах:
#   3.05 — скільки чекати на встановлення TCP-з'єднання;
#   10   — скільки чекати МІЖ отриманням порцій даних від сервера.
# Це НЕ загальний ліміт тривалості всього запиту.
REQUEST_TIMEOUT = (3.05, 10)

# Ім'я змінної середовища з необов'язковим ключем доступу NVD.
API_KEY_ENV = "NVD_API_KEY"

# Єдиний статус, який вважаємо успішною відповіддю.
EXPECTED_STATUS = 200


class UnexpectedStatusError(Exception):
    """Сервер повернув статус, відмінний від 200, але не 4xx/5xx.

    raise_for_status() піднімає виняток лише для 4xx і 5xx. Статуси
    на кшталт 204 або 301 (перенаправлення вимкнені, тому 3xx не
    виконується автоматично) він пропускає, тож їх перевіряємо окремо.
    """

    def __init__(self, status_code: int) -> None:
        super().__init__(f"Неочікуваний HTTP-статус {status_code}")
        # Зберігаємо код окремим атрибутом, щоб main.py міг вивести
        # його у власному повідомленні.
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Повертає HTTP-заголовки для запиту до NVD.

    Завжди є "Accept: application/json". Ключ читається зі змінної
    середовища NVD_API_KEY САМЕ під час виклику функції (а не при
    імпорті модуля), тому тест може задати його через monkeypatch.
    Відсутнє, порожнє або пробільне значення означає запуск без ключа;
    непорожнє очищується від крайніх пробілів і передається в
    заголовку apiKey (не в URL і не за схемою Bearer).
    """
    headers = {"Accept": "application/json"}

    # os.getenv повертає None, якщо змінної немає; "or ''" дозволяє
    # одразу викликати .strip() без окремої перевірки на None.
    api_key = (os.getenv(API_KEY_ENV) or "").strip()
    if api_key:
        headers["apiKey"] = api_key
    return headers


def fetch_response(cve_id: str) -> object:
    """Виконує ОДИН GET-запит до NVD і повертає декодований JSON.

    Ідентифікатор передається через params, тому Requests сам формує
    рядок запиту ?cveId=... з правильним кодуванням. Перенаправлення
    вимкнені, перевірка TLS-сертифіката залишається ввімкненою
    (параметр verify не змінюємо).

    Винятки (обробляються в main.py):
    * requests.exceptions.Timeout / ConnectionError — мережеві помилки;
    * requests.exceptions.HTTPError — статус 4xx або 5xx;
    * UnexpectedStatusError — будь-який інший статус, крім 200;
    * requests.exceptions.JSONDecodeError — тіло не є JSON.

    Повертається "сирий" об'єкт JSON: його структуру перевіряє
    analysis.extract_record().
    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )

    # 1) 4xx/5xx -> HTTPError (наприклад, 403 за обмеження частоти,
    #    404 для неправильного шляху, 503 за недоступності сервісу).
    response.raise_for_status()

    # 2) Усе інше, крім 200 (зокрема 3xx, бо перенаправлення ми не
    #    виконуємо), теж не є придатною відповіддю.
    if response.status_code != EXPECTED_STATUS:
        raise UnexpectedStatusError(response.status_code)

    # 3) Декодування тіла. Помилковий JSON -> JSONDecodeError.
    return response.json()
