"""Тести командного інтерфейсу main.py (інтеграційні, без мережі).

capsys перехоплює stdout і stderr, tmp_path дає тимчасову директорію
для власних JSON-файлів. Для мережевого режиму підміняємо
api_client.fetch_response (взаємодія модулів) або requests.get
(повний ланцюжок main -> api_client).
"""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main
from labs.lab04.tests.payloads import (
    CVE_ID,
    make_empty_payload,
    make_metric,
    make_payload,
)

SAMPLE_PATH = Path(main.__file__).parent / "data" / "nvd_sample.json"


def write_json(tmp_path: Path, payload: object) -> Path:
    """Записує payload у тимчасовий UTF-8 JSON-файл і повертає шлях."""
    path = tmp_path / "response.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def forbid_fetch(monkeypatch) -> Mock:
    """Підміняє fetch_response двійником, який не має бути викликаний."""
    fake_fetch = Mock(side_effect=AssertionError("мережа заборонена"))
    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)
    return fake_fetch


# --- Локальний режим --------------------------------------------------------


def test_local_sample_produces_report(monkeypatch, capsys):
    """Синтетичний файл: для варіанта 14 очікується other (A:H)."""
    fake_fetch = forbid_fetch(monkeypatch)

    code = main.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)])

    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    # stdout містить РІВНО один JSON-об'єкт — json.loads його розбере.
    assert json.loads(captured.out) == {
        "cve_id": "CVE-2099-10001",
        "variant": 14,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 6.0,
            "field": "availabilityImpact",
            "expected": "LOW",
        },
        "observed": "HIGH",
        "decision": "other",
    }
    fake_fetch.assert_not_called()


@pytest.mark.parametrize(
    "score, expected_decision",
    [(5.9, "other"), (6.0, "review"), (6.1, "review")],
)
def test_local_file_threshold(tmp_path, capsys, score, expected_decision):
    """Межа порога через увесь CLI: файл -> аналіз -> JSON у stdout."""
    path = write_json(tmp_path, make_payload([make_metric(score, "LOW")]))
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == (
        expected_decision
    )


@pytest.mark.parametrize(
    "payload, expected_decision",
    [
        (make_empty_payload(), "not_found"),
        (make_payload(status="Rejected"), "rejected"),
        (make_payload(status=None), "insufficient_data"),
        (make_payload(metrics=[]), "insufficient_data"),
    ],
)
def test_special_states_exit_with_zero(
    tmp_path, capsys, payload, expected_decision
):
    """not_found / rejected / insufficient_data — це звіт, тобто код 0."""
    path = write_json(tmp_path, payload)
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == (
        expected_decision
    )


def test_non_ascii_output_is_not_escaped(tmp_path, capsys):
    """ensure_ascii=False: кирилиця виводиться як є, а не \\uXXXX."""
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "en", "value": "Опис із кирилицею"}
    ]
    path = write_json(tmp_path, payload)
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert "Опис із кирилицею" in capsys.readouterr().out


# --- Помилки читання та даних (код 1) ---------------------------------------


def test_missing_file(tmp_path, capsys):
    missing = tmp_path / "missing.json"
    assert main.main(["--cve", CVE_ID, "--input", str(missing)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "файл не знайдено" in captured.err
    assert "Traceback" not in captured.err


def test_invalid_json_file(tmp_path, capsys):
    path = tmp_path / "broken.json"
    path.write_text('{"vulnerabilities": [', encoding="utf-8")
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "некоректний JSON" in captured.err


def test_non_utf8_file(tmp_path, capsys):
    path = tmp_path / "cp1251.json"
    path.write_bytes('{"x": "Привіт"}'.encode("cp1251"))
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    assert "UTF-8" in capsys.readouterr().err


def test_directory_instead_of_file(tmp_path, capsys):
    assert main.main(["--cve", CVE_ID, "--input", str(tmp_path)]) == 1
    assert capsys.readouterr().err.startswith("Помилка:")


@pytest.mark.parametrize(
    "payload",
    [
        None,  # JSON null
        make_payload([make_metric(score="9.8")]),  # рядок замість числа
        make_payload([make_metric(availability="MEDIUM")]),
        make_payload(cve_id="CVE-2099-99999"),  # чужий ідентифікатор
    ],
)
def test_invalid_data_exit_with_one(tmp_path, capsys, payload):
    path = write_json(tmp_path, payload)
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "некоректні дані NVD" in captured.err


# --- Аргументи та варіант (код 2) -------------------------------------------


@pytest.mark.parametrize(
    "cve",
    [
        "cve-2021-44228",  # регістр має значення
        "CVE-2021-123",  # номер коротший за 4 цифри
        "CVE-21-44228",  # рік не з 4 цифр
        " CVE-2021-44228",  # зайвий пробіл (потрібен ПОВНИЙ збіг)
        "CVE-2021-44228x",
        "CVE-2021-٤٤٢٢٨",  # арабські цифри: \d пропустив би їх
    ],
)
def test_invalid_cve_argument(capsys, cve):
    with pytest.raises(SystemExit) as exit_info:
        main.main(["--cve", cve])
    assert exit_info.value.code == 2
    assert "CVE" in capsys.readouterr().err


def test_missing_cve_argument(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main.main([])
    assert exit_info.value.code == 2
    assert "--cve" in capsys.readouterr().err


@pytest.mark.parametrize("variant", [0, 16, -3, True, "14", 14.0, None])
def test_invalid_variant_number(monkeypatch, capsys, variant):
    """Підміняємо імпортоване ім'я VARIANT_NUMBER саме в модулі main."""
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    code = main.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "VARIANT_NUMBER" in captured.err


# --- Мережевий режим (без справжньої мережі) --------------------------------


def test_network_mode_calls_fetch_with_cve(monkeypatch, capsys):
    """Без --input main викликає fetch_response з ідентифікатором."""
    fake_fetch = Mock(return_value=make_payload())
    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)

    assert main.main(["--cve", CVE_ID]) == 0
    fake_fetch.assert_called_once_with(CVE_ID)
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


def http_error(status: int) -> requests.exceptions.HTTPError:
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError(f"{status} Error", response=response)


@pytest.mark.parametrize(
    "exception, expected_text",
    [
        (requests.exceptions.ConnectTimeout(), "таймаут"),
        (requests.exceptions.ReadTimeout(), "таймаут"),
        (requests.exceptions.ConnectionError(), "з'єднатися"),
        (http_error(404), "статус 404"),
        (http_error(503), "статус 503"),
        (api_client.UnexpectedStatusError(301), "статус 301"),
        (
            requests.exceptions.JSONDecodeError("Invalid JSON", "{", 1),
            "не є коректним JSON",
        ),
        (requests.exceptions.TooManyRedirects(), "запит до NVD"),
    ],
)
def test_network_errors_exit_with_one(
    monkeypatch, capsys, exception, expected_text
):
    monkeypatch.setattr(
        main.api_client, "fetch_response", Mock(side_effect=exception)
    )
    assert main.main(["--cve", CVE_ID]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert expected_text in captured.err
    assert "Traceback" not in captured.err


def test_http_404_is_not_reported_as_not_found(monkeypatch, capsys):
    """HTTP 404 — помилка (код 1), а НЕ порожній результат not_found."""
    monkeypatch.setattr(
        main.api_client, "fetch_response", Mock(side_effect=http_error(404))
    )
    assert main.main(["--cve", CVE_ID]) == 1
    captured = capsys.readouterr()
    assert "not_found" not in captured.out + captured.err


def test_secret_key_is_never_printed(monkeypatch, capsys):
    """Повний ланцюжок main -> api_client -> двійник requests.get.

    Навіть якщо текст мережевого винятку містить ключ, він не потрапляє
    ні в stdout, ні в stderr.
    """
    secret = "fake-secret-key-0000"
    monkeypatch.setenv("NVD_API_KEY", secret)
    fake_get = Mock(
        side_effect=requests.exceptions.ConnectionError(f"apiKey={secret}")
    )
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert main.main(["--cve", CVE_ID]) == 1
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err
    # Ключ усе ж передано, але в заголовку.
    assert fake_get.call_args.kwargs["headers"]["apiKey"] == secret
