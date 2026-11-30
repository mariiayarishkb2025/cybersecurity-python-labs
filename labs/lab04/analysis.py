"""Перевірка відповіді NVD і правило аналізу за варіантом (ЛР №4).

Функції цього модуля — "чисті": працюють лише з переданими
аргументами, не читають файлів і змінних середовища, не виконують
HTTP-запитів, нічого не друкують і НЕ змінюють отриманий payload.
За порушення контракту даних піднімається ValueError.

Варіант 14: score >= 6.0 і cvssData.availabilityImpact == "LOW"
(низький вплив на доступність) в одній і тій самій вибраній оцінці.
"""

import copy
import math

# --- Константи -----------------------------------------------------------

# Статус NVD для відхилених (скасованих) записів CVE.
REJECTED_STATUS = "Rejected"

# Аналізуємо ЛИШЕ CVSS v3.1.
CVSS_VERSION = "3.1"

# Межі базової оцінки CVSS.
MIN_SCORE = 0.0
MAX_SCORE = 10.0

# Допустимі значення полів cvssData (таблиця розділу 2.2 методички).
ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset(
        {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}
    ),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

# Правила всіх 15 варіантів: номер -> (поріг T, поле field, expected).
# Умова кожного варіанта: score >= T і cvssData[field] == expected.
VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),  # <- мій варіант
    15: (8.0, "attackComplexity", "HIGH"),
}

# Можливі значення поля decision у звіті.
DECISION_NOT_FOUND = "not_found"
DECISION_REJECTED = "rejected"
DECISION_INSUFFICIENT = "insufficient_data"
DECISION_REVIEW = "review"
DECISION_OTHER = "other"


# --- Допоміжні перевірки --------------------------------------------------


def _optional_text(container: dict, key: str, where: str) -> str | None:
    """Повертає необов'язковий рядок або None, якщо ключа немає.

    "Відсутнє" і "некоректне" поле — РІЗНІ ситуації: відсутній ключ
    дає None, а наявний ключ зі значенням null, числом чи порожнім
    рядком — ValueError (некоректне поле не підмінюємо відсутнім).
    """
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}.{key} має бути непорожнім рядком")
    return value


def _validate_score(value: object) -> float:
    """Перевіряє baseScore: скінченне число 0–10, не bool і не рядок.

    bool у Python — підклас int (True == 1), тому його відкидаємо
    окремо ДО перевірки isinstance(value, (int, float)). Рядок "9.8"
    не є JSON-числом. NaN та нескінченність відкидає math.isfinite.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("baseScore має бути числом (не рядком і не bool)")
    if not math.isfinite(value):
        raise ValueError("baseScore має бути скінченним числом")
    if not MIN_SCORE <= value <= MAX_SCORE:
        raise ValueError("baseScore має бути в межах від 0 до 10")
    return value


def _select_description(cve: dict) -> str | None:
    """Повертає перший непорожній англійський опис або None.

    descriptions — необов'язкове поле; якщо воно є, це має бути список
    об'єктів, у кожного з яких рядкові lang і value.
    """
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("cve.descriptions має бути списком")

    selected = None
    for item in descriptions:
        # Перевіряємо ВСІ елементи, а не лише до першого англійського:
        # некоректна структура — помилка даних незалежно від позиції.
        if not isinstance(item, dict):
            raise ValueError("Елемент cve.descriptions має бути об'єктом")
        lang = item.get("lang")
        value = item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError(
                "Елемент cve.descriptions має містити рядки lang і value"
            )
        if selected is None and lang == "en" and value.strip():
            selected = value
    return selected


def _select_metric(cve: dict) -> dict | None:
    """Вибирає одну оцінку CVSS v3.1 або повертає None за її браку.

    Відсутні metrics / cvssMetricV31 або порожній список -> None
    (брак даних). Наявні, але неправильного типу (зокрема null) ->
    ValueError. Правило вибору: перший елемент із type == "Primary",
    а якщо такого немає — перший елемент списку.
    """
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("cve.metrics має бути об'єктом")

    if "cvssMetricV31" not in metrics:
        return None
    candidates = metrics["cvssMetricV31"]
    if not isinstance(candidates, list):
        raise ValueError("metrics.cvssMetricV31 має бути списком")
    if not candidates:
        return None

    # Усі елементи непорожнього списку мають бути словниками.
    for item in candidates:
        if not isinstance(item, dict):
            raise ValueError("Елемент cvssMetricV31 має бути об'єктом")

    # next(...) повертає перший Primary або None, якщо Primary немає.
    primary = next(
        (item for item in candidates if item.get("type") == "Primary"),
        None,
    )
    return primary if primary is not None else candidates[0]


def _parse_metric(metric: dict) -> dict:
    """Перевіряє вибрану оцінку й повертає потрібні для звіту поля."""
    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("cvssMetricV31[].cvssData має бути об'єктом")
    if "baseScore" not in cvss_data:
        # Оцінку вибрано, але в ній немає самого числа — це
        # пошкоджена структура наявної оцінки, а не брак оцінки.
        raise ValueError("У вибраній оцінці відсутній cvssData.baseScore")

    score = _validate_score(cvss_data["baseScore"])
    version = _optional_text(cvss_data, "version", "cvssData")
    if version is not None and version != CVSS_VERSION:
        raise ValueError('cvssData.version має дорівнювати "3.1"')

    return {
        "score": score,
        "source": _optional_text(metric, "source", "cvssMetricV31[]"),
        "version": version,
        "vector": _optional_text(cvss_data, "vectorString", "cvssData"),
        # Глибока копія: запис не ділить змінювані об'єкти з payload,
        # тож подальша робота з ним не змінить вхідні дані.
        "cvss_data": copy.deepcopy(cvss_data),
    }


# --- Публічні функції -----------------------------------------------------


def extract_record(payload: object, cve_id: str) -> dict | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    None означає, що пошук повернув порожній список vulnerabilities
    (запис не знайдено). Для знайденого запису повертається словник:

        {
            "vuln_status": str | None,  # vulnStatus або None
            "description": str | None,  # перший непорожній опис "en"
            "metric": dict | None,      # вибрана оцінка CVSS v3.1
        }

    де metric (якщо є) має вигляд:

        {
            "score": float,          # cvssData.baseScore (0–10)
            "source": str | None,    # source вибраної оцінки
            "version": str | None,   # cvssData.version ("3.1")
            "vector": str | None,    # cvssData.vectorString
            "cvss_data": dict,       # копія cvssData для поля варіанта
        }

    metric дорівнює None, якщо оцінки v3.1 немає, а також для статусу
    Rejected і відсутнього статусу (для них оцінки не аналізуються).
    Поле конкретного варіанта тут НЕ перевіряється — це робить
    build_report(), яка знає номер варіанта.

    Raises:
        ValueError: структура відповіді порушує контракт.
    """
    if not isinstance(payload, dict):
        raise ValueError("Відповідь має бути JSON-об'єктом")
    if "vulnerabilities" not in payload:
        raise ValueError("У відповіді відсутнє поле vulnerabilities")
    vulnerabilities = payload["vulnerabilities"]
    if not isinstance(vulnerabilities, list):
        raise ValueError("vulnerabilities має бути списком")

    # Для точного cveId очікуємо нуль або один елемент.
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError("Для одного cveId очікується не більше 1 запису")

    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("Елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("cve.id не збігається із запитаним ідентифікатором")

    status = _optional_text(cve, "vulnStatus", "cve")
    record = {
        "vuln_status": status,
        "description": _select_description(cve),
        "metric": None,
    }

    # Для Rejected і відсутнього статусу оцінки НЕ аналізуємо взагалі
    # (навіть не перевіряємо їхню структуру).
    if status is None or status == REJECTED_STATUS:
        return record

    metric = _select_metric(cve)
    if metric is not None:
        record["metric"] = _parse_metric(metric)
    return record


def build_report(record: dict | None, cve_id: str, variant: int) -> dict:
    """Застосовує правило варіанта до запису й повертає словник звіту.

    Стани decision перевіряються в чіткому порядку:
    not_found -> rejected -> insufficient_data -> review / other.

    Raises:
        ValueError: невідомий варіант або null / недопустиме значення
            поля варіанта у вибраній оцінці.
    """
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise ValueError("Номер варіанта має бути цілим числом від 1 до 15")
    threshold, field, expected = VARIANT_RULES[variant]

    # Шаблон звіту: усі ключі присутні завжди, відсутні дані -> None
    # (у JSON це буде null).
    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": None,
    }

    # 1. Запис не знайдено: дані запису залишаються null.
    if record is None:
        report["decision"] = DECISION_NOT_FOUND
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]

    # 2. Відхилений запис: оцінки не аналізуємо, навіть якщо вони є.
    if record["vuln_status"] == REJECTED_STATUS:
        report["decision"] = DECISION_REJECTED
        return report

    # 3a. Статус відсутній або немає оцінки v3.1 -> брак даних.
    metric = record["metric"]
    if record["vuln_status"] is None or metric is None:
        report["decision"] = DECISION_INSUFFICIENT
        return report

    report["cvss_version"] = metric["version"]
    report["score"] = metric["score"]
    report["score_source"] = metric["source"]
    report["vector"] = metric["vector"]

    # 3b. Потрібного поля варіанта немає -> брак даних.
    cvss_data = metric["cvss_data"]
    if field not in cvss_data:
        report["decision"] = DECISION_INSUFFICIENT
        return report

    # Поле є, але null або недопустиме значення -> помилка даних.
    observed = cvss_data[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"cvssData.{field} має недопустиме значення")
    report["observed"] = observed

    # 4–5. Правило варіанта. ">=": оцінка, що ДОРІВНЮЄ порогу, проходить.
    # Обидва значення беремо з ОДНІЄЇ вибраної оцінки.
    if metric["score"] >= threshold and observed == expected:
        report["decision"] = DECISION_REVIEW
    else:
        report["decision"] = DECISION_OTHER
    return report
