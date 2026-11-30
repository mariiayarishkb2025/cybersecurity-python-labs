"""Тести HTTP-клієнта api_client.py без справжньої мережі.

Підміняємо НИЖЧУ залежність — requests.get у модулі api_client — і
викликаємо СПРАВЖНЮ fetch_response(). Так перевіряються адреса,
параметри, заголовки, таймаут і обробка відповіді.
"""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ID = "CVE-2099-10001"
EMPTY_PAYLOAD = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}


def make_response(status_code=200, payload=None) -> Mock:
    """Створює двійник requests.Response з потрібним статусом і JSON.

    spec=requests.Response забороняє звертатися до атрибутів, яких
    у справжньої відповіді немає (захист від помилок у тесті).
    """
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload
    return response


def install_fake_get(monkeypatch, response=None, side_effect=None) -> Mock:
    """Підміняє api_client.requests.get і повертає двійник."""
    fake_get = Mock(return_value=response, side_effect=side_effect)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    return fake_get


# --- build_headers ---------------------------------------------------------


def test_headers_without_key():
    """Фікстура isolated_environment уже видалила NVD_API_KEY."""
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_fake_key_are_stripped(monkeypatch):
    """Вигаданий ключ очищається від крайніх пробілів."""
    monkeypatch.setenv("NVD_API_KEY", "  test-key-123  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "test-key-123",
    }


@pytest.mark.parametrize("blank", ["", "   ", "\t\n"])
def test_blank_key_means_no_key(monkeypatch, blank):
    monkeypatch.setenv("NVD_API_KEY", blank)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_key_is_read_at_call_time(monkeypatch):
    """Ключ, заданий ПІСЛЯ імпорту модуля, усе одно враховується."""
    assert "apiKey" not in api_client.build_headers()
    monkeypatch.setenv("NVD_API_KEY", "later-key")
    assert api_client.build_headers()["apiKey"] == "later-key"


# --- fetch_response: успіх -------------------------------------------------


def test_fetch_uses_expected_request(monkeypatch):
    """Приклад із методички: один GET з cveId, таймаутом і без redirect."""
    response = make_response(200, EMPTY_PAYLOAD)
    fake_get = install_fake_get(monkeypatch, response)

    assert api_client.fetch_response(CVE_ID) == EMPTY_PAYLOAD
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_sends_key_in_header_not_in_url(monkeypatch):
    """Ключ іде в заголовок apiKey, а не в URL чи params."""
    monkeypatch.setenv("NVD_API_KEY", "fake-secret")
    fake_get = install_fake_get(monkeypatch, make_response(200, {}))

    api_client.fetch_response(CVE_ID)

    args, kwargs = fake_get.call_args
    assert args == (URL,)
    assert kwargs["headers"] == {
        "Accept": "application/json",
        "apiKey": "fake-secret",
    }
    assert kwargs["params"] == {"cveId": CVE_ID}
    assert "fake-secret" not in args[0]
    # verify не передаємо -> перевірка TLS-сертифіката ввімкнена.
    assert "verify" not in kwargs


# --- fetch_response: помилки -----------------------------------------------


@pytest.mark.parametrize("status", [403, 404, 500, 503])
def test_http_error_is_raised(monkeypatch, status):
    """HTTPError імітуємо через side_effect у raise_for_status().

    Просто status_code=500 у Mock не досить: raise_for_status() — теж
    двійник і сам нічого не піднімає.
    """
    response = make_response(status)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        f"{status} Error", response=response
    )
    install_fake_get(monkeypatch, response)

    with pytest.raises(requests.exceptions.HTTPError) as error_info:
        api_client.fetch_response(CVE_ID)
    assert error_info.value.response.status_code == status
    # Після HTTP-помилки тіло не декодується.
    response.json.assert_not_called()


@pytest.mark.parametrize("status", [204, 301, 302])
def test_unexpected_status_is_rejected(monkeypatch, status):
    """raise_for_status() пропускає 2xx/3xx, але нам потрібен саме 200."""
    install_fake_get(monkeypatch, make_response(status, {}))
    with pytest.raises(api_client.UnexpectedStatusError) as error_info:
        api_client.fetch_response(CVE_ID)
    assert error_info.value.status_code == status


@pytest.mark.parametrize(
    "exception",
    [
        requests.exceptions.ConnectionError("network is down"),
        requests.exceptions.ConnectTimeout("connect timeout"),
        requests.exceptions.ReadTimeout("read timeout"),
    ],
)
def test_network_errors_are_propagated(monkeypatch, exception):
    """Мережеві винятки передаються далі — їх обробляє main.py."""
    fake_get = install_fake_get(monkeypatch, side_effect=exception)
    with pytest.raises(type(exception)):
        api_client.fetch_response(CVE_ID)
    # Жодних автоматичних повторів: рівно одна спроба.
    assert fake_get.call_count == 1


def test_invalid_json_is_raised(monkeypatch):
    response = make_response(200)
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    install_fake_get(monkeypatch, response)
    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE_ID)


def test_real_network_is_blocked():
    """Перевірка самої ізоляції: справжній запит неможливий."""
    with pytest.raises(AttributeError):
        api_client.fetch_response(CVE_ID)
