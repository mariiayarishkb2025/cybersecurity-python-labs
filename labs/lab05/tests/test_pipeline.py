"""Автоматизовані перевірки ЛР №5 (розділ 6.3 методички).

Усі дані тут синтетичні й короткі: HTML збирається функцією
make_page(), тож тести не звертаються до мережі й не залежать від
архіву інших варіантів. Очікувані результати задано ЯВНО.
"""

import json

import numpy as np
import pandas as pd
import pytest

from labs.lab05 import analysis, main
from labs.lab05.parsing import (
    RAW_COLUMNS,
    PageStructureError,
    load_raw_table,
    parse_page,
)

# --- Допоміжні функції ----------------------------------------------------


def make_card(
    record_id="T-001",
    date="2026-10-19",
    group="group-1",
    x="1",
    y="10",
) -> str:
    """HTML однієї картки. None для поля означає «елемента немає»."""
    parts = [f'<article class="measurement" data-id="{record_id}">']
    parts.append(f"<h2>Card <span>{record_id}</span></h2>")
    if date is not None:
        parts.append(f'<time datetime="{date}">Date: {date}</time>')
    for name, value in (("group", group), ("x", x), ("y", y)):
        if value is not None:
            parts.append(f'<span class="{name}"> {value} </span>')
    parts.append("</article>")
    return "".join(parts)


def make_page(*cards: str, outside: str = "") -> str:
    """Сторінка з контейнером main#measurements і службовим текстом."""
    return (
        "<html><body><h1>Test</h1>"
        f"{outside}"
        f'<main id="measurements">{"".join(cards)}</main>'
        "</body></html>"
    )


def raw_from(records: list[dict]) -> pd.DataFrame:
    """Первинна таблиця з повним набором стовпців."""
    rows = []
    for index, record in enumerate(records, start=1):
        row = {
            "source_file": "page_1.html",
            "card_index": index,
            "record_id": f"T-{index:03d}",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "1",
            "y": "10",
        }
        row.update(record)
        rows.append(row)
    return pd.DataFrame(rows, columns=RAW_COLUMNS)


def control_raw() -> pd.DataFrame:
    """Контрольний приклад 6.2: x = [1, 2, 3], y = [10, None, 30]."""
    return raw_from(
        [
            {"x": "1", "y": "10"},
            {"x": "2", "y": ""},
            {"x": "3", "y": "30"},
        ]
    )


# --- Розбір HTML -----------------------------------------------------------


def test_card_in_container_is_parsed_and_outside_is_skipped():
    """Картка в контейнері -> запис; <span class="y"> поза ним — ні."""
    html = make_page(
        make_card("A-1", x="5", y=" 12,5 "),
        outside='<aside><span class="y">999999</span>Не запис</aside>',
    )
    records = parse_page(html, "page_1.html")

    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "A-1",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "5",
            # Рядок без перетворення, але без крайніх пробілів.
            "y": "12,5",
        }
    ]


def test_card_outside_container_is_ignored():
    html = (
        "<html><body>"
        + make_card("OUT-1")
        + '<main id="measurements">'
        + make_card("IN-1")
        + "</main></body></html>"
    )
    records = parse_page(html, "page_1.html")
    assert [r["record_id"] for r in records] == ["IN-1"]


def test_missing_elements_become_empty_strings():
    html = make_page(make_card("A-1", date=None, y=None))
    record = parse_page(html, "page_2.html")[0]
    assert record["observed_at"] == ""
    assert record["y"] == ""
    assert record["source_file"] == "page_2.html"


def test_card_index_counts_from_one():
    html = make_page(make_card("A"), make_card("B"), make_card("C"))
    records = parse_page(html, "page_1.html")
    assert [r["card_index"] for r in records] == [1, 2, 3]


@pytest.mark.parametrize(
    "html",
    [
        "<html><body><p>Немає контейнера</p></body></html>",
        '<html><body><main id="measurements"></main></body></html>',
    ],
)
def test_wrong_page_structure_raises(html):
    with pytest.raises(PageStructureError):
        parse_page(html, "page_1.html")


# --- Очищення ----------------------------------------------------------------


def test_decimal_comma_is_converted():
    clean, rejected, _ = analysis.clean_table(
        raw_from([{"x": "1,5", "y": " 12,50 "}])
    )
    assert clean.loc[0, "x"] == pytest.approx(1.5)
    assert clean.loc[0, "y"] == pytest.approx(12.5)
    assert rejected.empty


@pytest.mark.parametrize("missing", ["", "—"])
def test_missing_y_row_is_kept(missing):
    clean, rejected, quality = analysis.clean_table(raw_from([{"y": missing}]))
    assert len(clean) == 1
    assert pd.isna(clean.loc[0, "y"])
    assert quality["missing_y_count"] == 1
    assert rejected.empty


def test_wrong_y_text_is_rejected():
    clean, rejected, quality = analysis.clean_table(
        raw_from([{"y": "abc"}, {"y": "20"}])
    )
    assert list(clean["record_id"]) == ["T-002"]
    assert list(rejected["record_id"]) == ["T-001"]
    assert rejected.loc[0, "y"] == "abc"  # первинне значення збережено
    assert rejected.loc[0, "reason"] != ""
    assert quality["rejected_count"] == 1


@pytest.mark.parametrize(
    "field, value",
    [
        ("record_id", "   "),
        ("observed_at", "2026-02-30"),  # неіснуюча дата
        ("observed_at", "2026/10/19"),  # не той формат
        ("observed_at", "2026-1-5"),  # не точно YYYY-MM-DD
        ("group", "group-5"),
        ("x", ""),  # x обов'язковий
        ("x", "-1"),
        ("x", "nan"),
        ("y", "inf"),
        ("y", "-0,5"),
    ],
)
def test_invalid_rows_are_rejected(field, value):
    clean, rejected, _ = analysis.clean_table(raw_from([{field: value}, {}]))
    assert len(rejected) == 1
    assert len(clean) == 1
    assert rejected.columns.tolist() == [*RAW_COLUMNS, "reason"]


def test_zero_is_a_known_value():
    clean, _, quality = analysis.clean_table(raw_from([{"x": "0", "y": "0"}]))
    assert clean.loc[0, "y"] == 0
    assert quality["missing_y_count"] == 0


def test_clean_types():
    clean, _, _ = analysis.clean_table(raw_from([{}]))
    assert pd.api.types.is_float_dtype(clean["x"])
    assert pd.api.types.is_float_dtype(clean["y"])
    assert pd.api.types.is_datetime64_any_dtype(clean["observed_at"])


def test_no_valid_rows_raises():
    with pytest.raises(analysis.AnalysisError):
        analysis.clean_table(raw_from([{"y": "abc"}]))


# --- Повторення ID -----------------------------------------------------------


def test_first_valid_duplicate_is_kept():
    raw = raw_from(
        [
            {"record_id": "D-1", "y": "10"},
            {"record_id": "D-2", "y": "20"},
            {"record_id": "D-1", "y": "99", "source_file": "page_2.html"},
        ]
    )
    clean, _, quality = analysis.clean_table(raw)
    first = clean[clean["record_id"] == "D-1"].iloc[0]
    assert first["y"] == 10
    assert first["source_file"] == "page_1.html"
    assert quality["duplicate_count"] == 1
    assert quality["clean_count"] == 2


def test_rejected_first_appearance_does_not_hide_valid_one():
    """Непридатна перша поява відхиляється, а не рахується дублікатом."""
    raw = raw_from(
        [
            {"record_id": "D-1", "y": "abc"},
            {"record_id": "D-1", "y": "15"},
        ]
    )
    clean, rejected, quality = analysis.clean_table(raw)
    assert clean.loc[0, "y"] == 15
    assert len(rejected) == 1
    assert quality["duplicate_count"] == 0


def test_quality_balance():
    raw = raw_from(
        [
            {"record_id": "A"},
            {"record_id": "A"},
            {"record_id": "B", "y": "bad"},
            {"record_id": "C", "y": ""},
        ]
    )
    _, _, quality = analysis.clean_table(raw)
    assert quality == {
        "raw_count": 4,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 2,
        "missing_y_count": 1,
    }


# --- Контрольний приклад розділу 6.2 -----------------------------------------


def test_control_example_group_summary():
    clean, _, _ = analysis.clean_table(control_raw())
    summary = analysis.group_summary(clean, threshold=30)
    assert summary.to_dict("records") == [
        {
            "group": "group-1",
            "rows": 3,
            "known_y": 2,
            "missing_y": 1,
            "mean_y": 20.0,
            "median_y": 20.0,
            "above_count": 1,  # лише y = 30: межа порога включно
        }
    ]


def test_control_example_numpy_and_correlation():
    clean, _, _ = analysis.clean_table(control_raw())
    numbers = analysis.numpy_summary(clean)
    assert numbers["mean_y"] == pytest.approx(20.0)
    assert numbers["std_y"] == pytest.approx(10.0)
    assert analysis.correlations(clean)["overall"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }


def test_control_example_full_summary():
    """Повний summary.json зі зразка розділу 6.2 (варіант 1, T = 30)."""
    result = analysis.run_analysis(control_raw(), variant=1, threshold=30)
    text = json.dumps(result["summary"], allow_nan=False)
    assert json.loads(text) == {
        "variant": 1,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {"mean_y": 20.0, "std_y": 10.0},
        "correlation": {
            "overall": {"pairs": 2, "r": None, "status": "insufficient_data"},
            "by_group": {
                "group-1": {
                    "pairs": 2,
                    "r": None,
                    "status": "insufficient_data",
                }
            },
        },
    }


def test_group_without_known_y():
    clean, _, _ = analysis.clean_table(raw_from([{"y": ""}, {"y": "—"}]))
    row = analysis.group_summary(clean, threshold=30).iloc[0]
    assert pd.isna(row["mean_y"])
    assert pd.isna(row["median_y"])
    assert row["above_count"] == 0
    assert analysis.numpy_summary(clean) == {"mean_y": None, "std_y": None}


# --- Кореляція ---------------------------------------------------------------


def test_negative_correlation():
    """x = [1, 2, 3], y = [3, 2, 1] -> r приблизно дорівнює -1."""
    result = analysis.pearson_result(
        pd.Series([1.0, 2.0, 3.0]), pd.Series([3.0, 2.0, 1.0])
    )
    assert result["status"] == "ok"
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1.0)


def test_constant_input():
    result = analysis.pearson_result(
        pd.Series([100.0, 100.0, 100.0]), pd.Series([6.0, 12.0, 18.0])
    )
    assert result == {"pairs": 3, "r": None, "status": "constant_input"}


def test_pairs_come_from_same_rows():
    """Пропуск y виключає з пари саме свій рядок, а не зсуває стовпці."""
    x = pd.Series([1.0, 2.0, 3.0, 4.0])
    y = pd.Series([2.0, np.nan, 6.0, 8.0])
    result = analysis.pearson_result(x, y)
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(1.0)


# --- Повний запуск через CLI ------------------------------------------------


def write_pages(directory, page_1: str, page_2: str):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "page_1.html").write_text(page_1, encoding="utf-8")
    (directory / "page_2.html").write_text(page_2, encoding="utf-8")
    return directory


@pytest.fixture
def input_dir(tmp_path):
    """Дві маленькі сторінки: 4 картки, 1 відхилення, 1 повтор."""
    page_1 = make_page(
        make_card("A", x="1", y="10"),
        make_card("B", x="2", y="40"),
    )
    page_2 = make_page(
        make_card("C", group="group-2", x="3", y="35,5"),
        make_card("A", x="1", y="10"),  # повтор
        make_card("E", x="5", y="abc"),  # відхилення
    )
    return write_pages(tmp_path / "in", page_1, page_2)


def test_cli_writes_four_files(input_dir, tmp_path, capsys):
    output_dir = tmp_path / "out"
    code = main.main(
        ["--input-dir", str(input_dir), "--output-dir", str(output_dir)]
    )
    assert code == 0
    assert sorted(p.name for p in output_dir.iterdir()) == [
        "clean.csv",
        "group_summary.csv",
        "rejected.csv",
        "summary.json",
    ]
    summary = json.loads((output_dir / "summary.json").read_text("utf-8"))
    assert summary["variant"] == 14
    assert summary["threshold"] == 30
    assert summary["quality"] == {
        "raw_count": 5,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 3,
        "missing_y_count": 0,
    }
    assert "Готово" in capsys.readouterr().out


def test_cli_rejects_non_empty_output_dir(input_dir, tmp_path, capsys):
    output_dir = tmp_path / "out"
    output_dir.mkdir()
    (output_dir / "old.txt").write_text("старий результат", encoding="utf-8")
    code = main.main(
        ["--input-dir", str(input_dir), "--output-dir", str(output_dir)]
    )
    assert code != 0
    assert "непорожній" in capsys.readouterr().err
    assert [p.name for p in output_dir.iterdir()] == ["old.txt"]


def test_cli_missing_file(tmp_path, capsys):
    code = main.main(
        [
            "--input-dir",
            str(tmp_path / "nope"),
            "--output-dir",
            str(tmp_path / "out"),
        ]
    )
    captured = capsys.readouterr()
    assert code != 0
    assert "page_1.html" in captured.err
    assert "Traceback" not in captured.err
    assert not (tmp_path / "out").exists()


def test_cli_wrong_utf8(tmp_path, capsys):
    directory = tmp_path / "in"
    directory.mkdir()
    (directory / "page_1.html").write_bytes("Привіт".encode("cp1251"))
    (directory / "page_2.html").write_text(make_page(make_card()), "utf-8")
    code = main.main(
        ["--input-dir", str(directory), "--output-dir", str(tmp_path / "o")]
    )
    assert code != 0
    assert "UTF-8" in capsys.readouterr().err


def test_cli_wrong_structure(tmp_path, capsys):
    directory = write_pages(
        tmp_path / "in", "<html><body>порожньо</body></html>", make_page()
    )
    code = main.main(
        ["--input-dir", str(directory), "--output-dir", str(tmp_path / "o")]
    )
    assert code != 0
    assert "структура" in capsys.readouterr().err


def test_cli_all_y_missing(tmp_path):
    directory = write_pages(
        tmp_path / "in",
        make_page(make_card("A", y="—"), make_card("B", x="2", y="")),
        make_page(make_card("C", x="3", y=None)),
    )
    output_dir = tmp_path / "out"
    code = main.main(
        ["--input-dir", str(directory), "--output-dir", str(output_dir)]
    )
    assert code == 0
    summary = json.loads((output_dir / "summary.json").read_text("utf-8"))
    assert summary["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert summary["correlation"]["overall"]["status"] == "insufficient_data"


def test_cli_nan_result_stops_before_writing(input_dir, tmp_path, monkeypatch):
    """NaN у середньому -> ненульовий код і ЖОДНОГО записаного файла."""
    monkeypatch.setattr(analysis.np, "mean", lambda values: float("nan"))
    output_dir = tmp_path / "out"
    code = main.main(
        ["--input-dir", str(input_dir), "--output-dir", str(output_dir)]
    )
    assert code != 0
    assert not output_dir.exists()


def test_load_raw_table_reads_pages_in_order(input_dir):
    raw = load_raw_table(input_dir)
    assert raw["source_file"].tolist() == [
        "page_1.html",
        "page_1.html",
        "page_2.html",
        "page_2.html",
        "page_2.html",
    ]
    assert raw.columns.tolist() == RAW_COLUMNS
