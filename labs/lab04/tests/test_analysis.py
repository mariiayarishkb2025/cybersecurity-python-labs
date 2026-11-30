"""Модульні тести analysis.py: перевірка даних і правило варіанта 14.

Правило варіанта 14: baseScore >= 6.0 і availabilityImpact == "LOW".
Очікувані значення задано ЯВНО (літералами), а не обчислено тією
самою функцією, щоб тест не повторював можливу помилку реалізації.
"""

import copy

import pytest

from labs.lab04 import analysis
from labs.lab04.tests.payloads import (
    CVE_ID,
    DESCRIPTION,
    cve_of,
    make_empty_payload,
    make_metric,
    make_payload,
)

VARIANT = 14
RULE_14 = {
    "threshold": 6.0,
    "field": "availabilityImpact",
    "expected": "LOW",
}


def analyze(payload: dict, variant: int = VARIANT) -> dict:
    """Повний ланцюжок аналізу: extract_record -> build_report."""
    record = analysis.extract_record(payload, CVE_ID)
    return analysis.build_report(record, CVE_ID, variant)


# --- Поріг і ознака варіанта ---------------------------------------------


@pytest.mark.parametrize(
    "score, expected_decision",
    [
        (5.9, "other"),  # нижче порога
        (6.0, "review"),  # РІВНО на порозі: ">=" має пропустити
        (6.1, "review"),  # вище порога
        (10.0, "review"),  # верхня межа шкали
        (0.0, "other"),  # нижня межа шкали
    ],
)
def test_threshold_with_low_availability(score, expected_decision):
    """Змінюється ЛИШЕ baseScore — це тест порівняння, а не CVSS."""
    payload = make_payload([make_metric(score=score, availability="LOW")])
    report = analyze(payload)
    assert report["decision"] == expected_decision
    assert report["score"] == score
    assert report["observed"] == "LOW"


@pytest.mark.parametrize("availability", ["HIGH", "NONE"])
def test_other_availability_with_high_score_gives_other(availability):
    """Висока оцінка без потрібної ознаки -> other, а не review."""
    payload = make_payload([make_metric(score=9.8, availability=availability)])
    report = analyze(payload)
    assert report["decision"] == "other"
    assert report["observed"] == availability


def test_full_review_report_has_all_fields():
    """Звіт містить усі ключі з очікуваними значеннями."""
    report = analyze(make_payload())
    assert report == {
        "cve_id": "CVE-2099-10001",
        "variant": 14,
        "description": DESCRIPTION,
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "rule": RULE_14,
        "observed": "LOW",
        "decision": "review",
    }


# --- Стани not_found, rejected, insufficient_data ------------------------


def test_empty_result_is_not_found():
    """Порожній vulnerabilities -> None -> not_found з null-полями."""
    record = analysis.extract_record(make_empty_payload(), CVE_ID)
    assert record is None
    report = analysis.build_report(record, CVE_ID, VARIANT)
    assert report == {
        "cve_id": "CVE-2099-10001",
        "variant": 14,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": RULE_14,
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_even_matching_score():
    """Rejected -> rejected навіть за оцінки, що підходить під правило."""
    payload = make_payload([make_metric(9.8, "LOW")], status="Rejected")
    report = analyze(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == DESCRIPTION
    assert report["score"] is None
    assert report["score_source"] is None
    assert report["observed"] is None


def test_rejected_does_not_validate_metrics():
    """Для Rejected оцінки не аналізуються, тож їхній зміст не важить."""
    payload = make_payload(status="Rejected")
    cve_of(payload)["metrics"] = None
    assert analyze(payload)["decision"] == "rejected"


def test_missing_status_gives_insufficient_data():
    """Немає vulnStatus -> insufficient_data, оцінки не аналізуються."""
    payload = make_payload([make_metric(9.8, "LOW")], status=None)
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == DESCRIPTION
    assert report["score"] is None
    assert report["observed"] is None


@pytest.mark.parametrize(
    "metrics_value",
    [
        "remove_metrics",  # немає ключа metrics
        {},  # metrics без cvssMetricV31
        {"cvssMetricV31": []},  # порожній список оцінок
        {"cvssMetricV2": [{"source": "x"}]},  # лише інша версія CVSS
    ],
)
def test_missing_score_gives_insufficient_data(metrics_value):
    """Брак оцінки v3.1 за статусу Analyzed -> insufficient_data."""
    payload = make_payload()
    if metrics_value == "remove_metrics":
        del cve_of(payload)["metrics"]
    else:
        cve_of(payload)["metrics"] = metrics_value
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_variant_field_gives_insufficient_data():
    """Немає availabilityImpact -> insufficient_data, оцінка лишається."""
    payload = make_payload()
    del cve_of(payload)["metrics"]["cvssMetricV31"][0]["cvssData"][
        "availabilityImpact"
    ]
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


# --- Вибір оцінки: Primary має пріоритет ----------------------------------


def test_primary_has_priority_over_earlier_secondary():
    """Secondary стоїть першою і підходить під правило, але береться
    Primary (5.0 < 6.0) -> other. Число й ознака — з ОДНІЄЇ оцінки."""
    payload = make_payload(
        [
            make_metric(9.0, "LOW", "cna@example.org", "Secondary"),
            make_metric(5.0, "LOW", "nvd@nist.gov", "Primary"),
        ]
    )
    report = analyze(payload)
    assert report["score"] == 5.0
    assert report["score_source"] == "nvd@nist.gov"
    assert report["decision"] == "other"


def test_score_and_field_come_from_same_metric():
    """Не можна брати score з Primary, а ознаку LOW — із Secondary."""
    payload = make_payload(
        [
            make_metric(4.0, "LOW", "cna@example.org", "Secondary"),
            make_metric(9.8, "HIGH", "nvd@nist.gov", "Primary"),
        ]
    )
    report = analyze(payload)
    assert report["score"] == 9.8
    assert report["observed"] == "HIGH"
    assert report["decision"] == "other"


def test_without_primary_first_metric_is_selected():
    """Немає Primary -> вибирається перший елемент списку."""
    payload = make_payload(
        [
            make_metric(7.5, "LOW", "first@example.org", "Secondary"),
            make_metric(3.0, "HIGH", "second@example.org", "Secondary"),
        ]
    )
    report = analyze(payload)
    assert report["score"] == 7.5
    assert report["score_source"] == "first@example.org"
    assert report["decision"] == "review"


# --- Необов'язкові поля -------------------------------------------------


def test_first_nonempty_english_description_is_selected():
    payload = make_payload()
    cve_of(payload)["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "First English text."},
        {"lang": "en", "value": "Second English text."},
    ]
    assert analyze(payload)["description"] == "First English text."


def test_missing_descriptions_gives_null():
    payload = make_payload()
    del cve_of(payload)["descriptions"]
    assert analyze(payload)["description"] is None


def test_missing_optional_metric_fields_give_null():
    """Відсутні version, vectorString і source -> null, а не помилка."""
    payload = make_payload()
    metric = cve_of(payload)["metrics"]["cvssMetricV31"][0]
    del metric["source"]
    del metric["cvssData"]["version"]
    del metric["cvssData"]["vectorString"]
    report = analyze(payload)
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["score_source"] is None
    assert report["decision"] == "review"


# --- Помилки даних -> ValueError ------------------------------------------


@pytest.mark.parametrize(
    "bad_value",
    [None, "low", "MEDIUM", "", 1, True, ["LOW"]],
)
def test_invalid_variant_field_raises(bad_value):
    """null або недопустиме значення поля варіанта -> ValueError."""
    payload = make_payload([make_metric(9.8, bad_value)])
    with pytest.raises(ValueError):
        analyze(payload)


@pytest.mark.parametrize(
    "bad_score",
    [
        "9.8",  # рядок не є JSON-числом
        True,  # bool — підклас int, але не оцінка
        None,
        float("nan"),
        float("inf"),
        -0.1,
        10.1,
    ],
)
def test_invalid_base_score_raises(bad_score):
    payload = make_payload([make_metric(score=bad_score)])
    with pytest.raises(ValueError):
        analyze(payload)


def _set_metrics(value):
    def change(payload):
        cve_of(payload)["metrics"] = value

    return change


def _set_list(value):
    def change(payload):
        cve_of(payload)["metrics"]["cvssMetricV31"] = value

    return change


def _set_cvss(key, value):
    def change(payload):
        metric = cve_of(payload)["metrics"]["cvssMetricV31"][0]
        metric["cvssData"][key] = value

    return change


def _delete_cvss(key):
    def change(payload):
        metric = cve_of(payload)["metrics"]["cvssMetricV31"][0]
        del metric["cvssData"][key]

    return change


def _set_metric_key(key, value):
    def change(payload):
        cve_of(payload)["metrics"]["cvssMetricV31"][0][key] = value

    return change


def _set_cve(key, value):
    def change(payload):
        cve_of(payload)[key] = value

    return change


@pytest.mark.parametrize(
    "change",
    [
        _set_metrics(None),  # metrics: null
        _set_metrics([]),  # metrics не словник
        _set_list(None),  # cvssMetricV31: null
        _set_list({"source": "x"}),  # cvssMetricV31 не список
        _set_list(["text"]),  # елемент списку не словник
        _set_metric_key("cvssData", None),
        _set_metric_key("cvssData", "text"),
        _set_metric_key("source", ""),
        _set_metric_key("source", 123),
        _delete_cvss("baseScore"),
        _set_cvss("version", "3.0"),
        _set_cvss("version", ""),
        _set_cvss("vectorString", 42),
        _set_cve("vulnStatus", ""),
        _set_cve("vulnStatus", None),
        _set_cve("vulnStatus", 5),
        _set_cve("descriptions", "text"),
        _set_cve("descriptions", [{"lang": "en"}]),
        _set_cve("descriptions", ["text"]),
    ],
    ids=[
        "metrics-null",
        "metrics-list",
        "v31-null",
        "v31-dict",
        "v31-item-str",
        "cvssData-null",
        "cvssData-str",
        "source-empty",
        "source-int",
        "baseScore-missing",
        "version-3.0",
        "version-empty",
        "vector-int",
        "status-empty",
        "status-null",
        "status-int",
        "descriptions-str",
        "description-no-value",
        "description-item-str",
    ],
)
def test_invalid_structure_raises(change):
    """Некоректне НАЯВНЕ поле не підмінюється відсутнім -> ValueError."""
    payload = make_payload()
    change(payload)
    with pytest.raises(ValueError):
        analyze(payload)


@pytest.mark.parametrize(
    "payload",
    [
        [],  # не словник
        {},  # немає vulnerabilities
        {"vulnerabilities": None},
        {"vulnerabilities": {}},
        {"vulnerabilities": ["text"]},
        {"vulnerabilities": [{}]},  # немає cve
        {"vulnerabilities": [{"cve": None}]},
        {"vulnerabilities": [{"cve": {}}, {"cve": {}}]},  # два записи
    ],
)
def test_invalid_wrapper_raises(payload):
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE_ID)


def test_mismatched_cve_id_raises():
    payload = make_payload(cve_id="CVE-2099-99999")
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE_ID)


@pytest.mark.parametrize("variant", [0, 16, -1, True, "14", 14.0, None])
def test_invalid_variant_number_raises(variant):
    record = analysis.extract_record(make_payload(), CVE_ID)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, variant)


# --- Чистота функцій ------------------------------------------------------


def test_payload_is_not_modified():
    """extract_record і build_report не змінюють вхідний payload."""
    payload = make_payload(
        [
            make_metric(9.0, "LOW", "cna@example.org", "Secondary"),
            make_metric(6.0, "LOW"),
        ]
    )
    original = copy.deepcopy(payload)
    analyze(payload)
    assert payload == original


@pytest.mark.parametrize(
    "variant, expected_decision",
    [(1, "review"), (7, "review"), (8, "other"), (14, "other")],
)
def test_sample_like_record_for_other_variants(variant, expected_decision):
    """Вектор синтетичного файла (A:H, 9.8): 1–7 -> review, 8–15 -> other."""
    payload = make_payload([make_metric(9.8, "HIGH")])
    assert analyze(payload, variant)["decision"] == expected_decision
