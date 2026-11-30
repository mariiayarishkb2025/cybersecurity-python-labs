"""Генератори синтетичних відповідей NVD для тестів (варіант 14).

Кожен виклик створює НОВИЙ словник, тож зміни в одному тесті не
впливають на інші. Значення за замовчуванням дають запис, для якого
правило варіанта 14 виконується: score 9.8, availabilityImpact LOW.
"""

CVE_ID = "CVE-2099-10001"
DESCRIPTION = "Synthetic vulnerability for offline API testing."
VECTOR_LOW = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L"


def make_cvss_data(score=9.8, availability="LOW", **overrides) -> dict:
    """Створює cvssData. overrides змінюють або додають поля."""
    data = {
        "version": "3.1",
        "vectorString": VECTOR_LOW,
        "baseScore": score,
        "baseSeverity": "CRITICAL",
        "attackVector": "NETWORK",
        "attackComplexity": "LOW",
        "privilegesRequired": "NONE",
        "userInteraction": "NONE",
        "scope": "UNCHANGED",
        "confidentialityImpact": "HIGH",
        "integrityImpact": "HIGH",
        "availabilityImpact": availability,
    }
    data.update(overrides)
    return data


def make_metric(
    score=9.8,
    availability="LOW",
    source="nvd@nist.gov",
    metric_type="Primary",
) -> dict:
    """Створює один елемент списку cvssMetricV31."""
    return {
        "source": source,
        "type": metric_type,
        "cvssData": make_cvss_data(score, availability),
    }


def make_payload(metrics=None, status="Analyzed", cve_id=CVE_ID) -> dict:
    """Створює повну відповідь NVD з одним записом.

    metrics=None -> один Primary-елемент за замовчуванням.
    status=None -> поле vulnStatus відсутнє.
    """
    if metrics is None:
        metrics = [make_metric()]
    cve = {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": DESCRIPTION}],
        "metrics": {"cvssMetricV31": metrics},
    }
    if status is not None:
        cve["vulnStatus"] = status
    return {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "format": "NVD_CVE",
        "version": "2.0",
        "vulnerabilities": [{"cve": cve}],
    }


def make_empty_payload() -> dict:
    """Відповідь пошуку без результатів (запис не знайдено)."""
    return {
        "resultsPerPage": 0,
        "startIndex": 0,
        "totalResults": 0,
        "format": "NVD_CVE",
        "version": "2.0",
        "vulnerabilities": [],
    }


def cve_of(payload: dict) -> dict:
    """Повертає вкладений об'єкт cve для зручної зміни в тестах."""
    return payload["vulnerabilities"][0]["cve"]
