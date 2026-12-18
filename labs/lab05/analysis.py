"""Очищення, зведення та обчислення (ЛР №5, завдання 2–4).

Функції працюють лише з переданими таблицями й числами: не читають
файлів, нічого не друкують і не змінюють вхідний DataFrame (працюють
з копіями). Помилки обчислень повідомляються винятком AnalysisError.

Варіант 14: обслуговування, погодинне спостереження центру.
    x — кількість відвідувачів;
    y — середній час очікування, хв;
    поріг T = 30 хв (відбираємо y >= 30).
"""

import math
import re

import numpy as np
import pandas as pd
from scipy import stats

from labs.lab05.parsing import RAW_COLUMNS

# --- Константи -----------------------------------------------------------

# Допустимі позначення груп.
VALID_GROUPS = ("group-1", "group-2", "group-3", "group-4")

# Дозволені позначення пропуску y: порожній рядок (зокрема відсутній
# елемент) і довге тире. Інший нечисловий текст — помилка даних.
MISSING_Y_MARKERS = ("", "—")

# Дата точно у форматі YYYY-MM-DD. Регулярний вираз тут перевіряє вже
# виділений ТЕКСТ, а не структуру HTML. [0-9] — лише ASCII-цифри.
DATE_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

# Порядок стовпців у clean.csv.
CLEAN_COLUMNS = RAW_COLUMNS
# rejected.csv: первинні поля + причина відхилення.
REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]
# Стовпці group_summary.csv у порядку з методички.
SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]

# Мінімальна кількість повних пар для кореляції (навчальне правило).
MIN_PAIRS = 3

# Статуси результату кореляції.
STATUS_OK = "ok"
STATUS_INSUFFICIENT = "insufficient_data"
STATUS_CONSTANT = "constant_input"


class AnalysisError(ValueError):
    """Немає придатних рядків або обчислення дало NaN/нескінченність."""


# --- Завдання 2. Очищення -------------------------------------------------


def _to_number(text: pd.Series) -> pd.Series:
    """Перетворює рядки на числа: strip, кома -> крапка, to_numeric.

    errors="coerce" перетворює текст, який не є числом, на NaN (пропуск).
    Тому ДО цього перетворення треба окремо зафіксувати, де пропуск
    дозволений, — це робить clean_table() за первинним текстом.
    """
    prepared = text.str.strip().str.replace(",", ".", regex=False)
    return pd.to_numeric(prepared, errors="coerce").astype(float)


def _valid_number(values: pd.Series) -> pd.Series:
    """True там, де число відоме, скінченне й невід'ємне (0 дозволено).

    np.isfinite відкидає NaN та ±нескінченність ("inf" to_numeric
    перетворює саме на нескінченність).
    """
    return values.notna() & np.isfinite(values) & (values >= 0)


def clean_table(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    """Застосовує правила розділу 3.3 і повертає (clean, rejected, quality).

    Порядок правил:
    1. обов'язкові поля record_id, observed_at, group;
    2. x та відомий y — скінченні невід'ємні числа (кома або крапка);
       для y пропуск ("" або "—") дозволений, рядок зберігається;
    3. непридатні рядки -> rejected з колонкою reason;
    4. серед придатних — видалення дублікатів record_id (перша поява).

    Raises:
        AnalysisError: після очищення не залишилося жодного рядка або
            порушено рівність показників якості.
    """
    # Працюємо з копією, щоб не змінити вхідну таблицю.
    raw = raw.copy()
    text = {
        column: raw[column].astype(str).str.strip()
        for column in ("record_id", "observed_at", "group", "x", "y")
    }

    # 1) Обов'язкові поля.
    id_ok = text["record_id"] != ""
    # format + errors="coerce": неіснуюча дата (2026-02-30) стає NaT.
    parsed_dates = pd.to_datetime(
        text["observed_at"], format="%Y-%m-%d", errors="coerce"
    )
    date_ok = (
        text["observed_at"].map(
            lambda value: DATE_PATTERN.fullmatch(value) is not None
        )
        & parsed_dates.notna()
    )
    group_ok = text["group"].isin(VALID_GROUPS)

    # 2) Числа. Пропуск y визначаємо за ПЕРВИННИМ текстом.
    x_values = _to_number(text["x"])
    y_values = _to_number(text["y"])
    x_ok = _valid_number(x_values)
    y_missing = text["y"].isin(MISSING_Y_MARKERS)
    y_ok = y_missing | _valid_number(y_values)

    # Перша конкретна причина для кожного рядка (порядок — як у правилах).
    # np.select бере перше істинне умовою значення зі списку.
    reason = np.select(
        [~id_ok, ~date_ok, ~group_ok, ~x_ok, ~y_ok],
        [
            "порожній record_id",
            "observed_at не є реальною датою у форматі YYYY-MM-DD",
            "group не входить до group-1 – group-4",
            "x не є скінченним невід'ємним числом",
            "y не є скінченним невід'ємним числом і не є пропуском",
        ],
        default="",
    )
    rejected_mask = reason != ""

    # 3) Відхилені рядки: первинні поля (як у HTML) + причина.
    rejected = raw.loc[rejected_mask, RAW_COLUMNS].copy()
    rejected["reason"] = reason[rejected_mask]
    rejected = rejected.reset_index(drop=True)

    # Придатні рядки з уже перетвореними типами.
    valid = pd.DataFrame(
        {
            "source_file": raw["source_file"],
            "card_index": raw["card_index"].astype(int),
            "record_id": text["record_id"],
            "observed_at": parsed_dates,
            "group": text["group"],
            "x": x_values,
            # Пропущений y залишається NaN — НЕ заповнюємо нулем.
            "y": y_values.where(~y_missing),
        }
    )[~rejected_mask]

    # 4) Дублікати за record_id: keep="first" залишає першу появу в
    # порядку page_1.html -> page_2.html (так зібрано первинну таблицю).
    clean = valid.drop_duplicates(subset="record_id", keep="first")
    clean = clean.reset_index(drop=True)

    if clean.empty:
        raise AnalysisError("після очищення не залишилося придатних рядків")

    quality = {
        "raw_count": int(len(raw)),
        "rejected_count": int(len(rejected)),
        "duplicate_count": int(len(valid) - len(clean)),
        "clean_count": int(len(clean)),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    # Контроль: кожна картка або відхилена, або дублікат, або в clean.
    total = (
        quality["rejected_count"]
        + quality["duplicate_count"]
        + quality["clean_count"]
    )
    if quality["raw_count"] != total:
        raise AnalysisError("порушено рівність показників якості")

    return clean, rejected, quality


# --- Завдання 3. Зведення pandas і обчислення NumPy -----------------------


def group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Повертає зведення по групах (group_summary.csv), сортоване за group.

    size() рахує всі рядки групи, count() — лише відомі y. Пропуски y
    не входять до середнього, медіани й above_count (NaN >= T дає False).
    Якщо в групі немає відомих y, mean_y і median_y залишаються NaN
    (у CSV — порожня комірка), а above_count дорівнює 0.
    """
    grouped = clean.groupby("group", sort=True)["y"]
    summary = grouped.agg(
        rows="size",
        known_y="count",
        mean_y="mean",
        median_y="median",
        above_count=lambda y: int((y >= threshold).sum()),
    ).reset_index()
    summary["missing_y"] = summary["rows"] - summary["known_y"]
    return summary[SUMMARY_COLUMNS].sort_values("group").reset_index(drop=True)


def numpy_summary(clean: pd.DataFrame) -> dict:
    """Середнє та стандартне відхилення (ddof=0) усіх відомих y.

    Якщо відомих y немає, обидва значення — None (у JSON null).

    Raises:
        AnalysisError: результат — NaN або нескінченність.
    """
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    if not np.all(np.isfinite(values)):
        raise AnalysisError("масив y містить нескінченні значення")

    mean_y = float(np.mean(values))
    # ddof=0: ділимо на N — описуємо розкид саме наявного набору.
    std_y = float(np.std(values, ddof=0))
    if not (math.isfinite(mean_y) and math.isfinite(std_y)):
        raise AnalysisError("середнє або стандартне відхилення не скінченні")
    return {"mean_y": mean_y, "std_y": std_y}


# --- Завдання 4. Кореляція ------------------------------------------------


def pearson_result(x: pd.Series, y: pd.Series) -> dict:
    """Кореляція Пірсона для повних пар (x, y) зі статусом.

    Повні пари відбираються ОДНІЄЮ маскою, тож обидва числа пари
    походять з одного рядка. Порядок перевірок: спочатку кількість
    пар (менше 3 -> insufficient_data), потім сталість стовпців
    (constant_input). r для цих статусів — None.

    Raises:
        AnalysisError: бібліотека повернула NaN або нескінченність.
    """
    complete = x.notna() & y.notna()
    x_pairs = x[complete].to_numpy(dtype=float)
    y_pairs = y[complete].to_numpy(dtype=float)
    pairs = int(complete.sum())

    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": STATUS_INSUFFICIENT}
    # Сталий стовпець: усі значення однакові -> r не визначений.
    if np.all(x_pairs == x_pairs[0]) or np.all(y_pairs == y_pairs[0]):
        return {"pairs": pairs, "r": None, "status": STATUS_CONSTANT}

    r = float(stats.pearsonr(x_pairs, y_pairs).statistic)
    if not math.isfinite(r):
        raise AnalysisError("коефіцієнт кореляції не є скінченним числом")
    return {"pairs": pairs, "r": r, "status": STATUS_OK}


def correlations(clean: pd.DataFrame) -> dict:
    """Кореляція для всього набору та окремо для кожної групи."""
    by_group = {
        group: pearson_result(part["x"], part["y"])
        for group, part in clean.groupby("group", sort=True)
    }
    return {
        "overall": pearson_result(clean["x"], clean["y"]),
        "by_group": by_group,
    }


# --- Підсумок ---------------------------------------------------------------


def build_summary(
    variant: int,
    threshold: float,
    quality: dict,
    numbers: dict,
    correlation: dict,
) -> dict:
    """Збирає вміст summary.json за зразком розділу 6.2."""
    return {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numbers,
        "correlation": correlation,
    }


def run_analysis(raw: pd.DataFrame, variant: int, threshold: float) -> dict:
    """Повний ланцюжок аналізу без запису файлів.

    Повертає словник із таблицями clean, rejected, group_summary та
    словником summary для summary.json.
    """
    clean, rejected, quality = clean_table(raw)
    summary_table = group_summary(clean, threshold)
    summary = build_summary(
        variant,
        threshold,
        quality,
        numpy_summary(clean),
        correlations(clean),
    )
    return {
        "clean": clean,
        "rejected": rejected,
        "group_summary": summary_table,
        "summary": summary,
    }


def top_groups(summary_table: pd.DataFrame) -> list[str]:
    """Групи з найбільшою кількістю записів, що досягли порога."""
    best = summary_table["above_count"].max()
    return summary_table.loc[
        summary_table["above_count"] == best, "group"
    ].tolist()
