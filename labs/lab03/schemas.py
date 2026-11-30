"""Pydantic-моделі запитів і відповідей (Pydantic 2).

Модель ЗАПИТУ (…Create, …Replace) описує, що клієнт має право
надіслати, і перевіряє типи та межі ще ДО звернення до бази.
Модель ВІДПОВІДІ (…Read) описує, що сервер повертає клієнту; FastAPI
використовує її як response_model і показує у Swagger UI.

Перевірку існування категорії модель виконати не може (вона не знає
вмісту бази) — це робить шар repository.py.
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from labs.lab03 import config

# Тип статусу: дозволено лише одне з трьох значень. Literal автоматично
# дає 422 для будь-якого іншого рядка і показує enum у Swagger UI.
Status = Literal["new", "in_progress", "done"]


class StrictInputModel(BaseModel):
    """Базові налаштування для всіх моделей запитів.

    * str_strip_whitespace — пробіли на початку і в кінці рядків
      обрізаються ДО перевірки довжини, тому "   " вважається порожнім
      рядком і не проходить min_length.
    * extra="forbid" — невідоме поле в тілі запиту (наприклад, "id")
      дає помилку 422, а не мовчки ігнорується.
    """

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")


# --- Категорії ------------------------------------------------------------


class CategoryCreate(StrictInputModel):
    """Тіло запиту POST /categories."""

    name: str = Field(
        min_length=config.CATEGORY_NAME_MIN,
        max_length=config.CATEGORY_NAME_MAX,
        description="Унікальна назва напряму перевірки, 2–40 символів.",
        examples=["network_policy"],
    )


class CategoryRead(BaseModel):
    """Категорія у відповіді сервера."""

    id: int = Field(gt=0, description="Ідентифікатор категорії.")
    name: str = Field(description="Назва категорії.")


# --- Записи ---------------------------------------------------------------


class RecordCreate(StrictInputModel):
    """Тіло запиту POST /records (і один елемент POST /records/bulk).

    Поля id тут немає навмисно: ідентифікатор створює SQLite, а через
    extra="forbid" спроба передати id дає 422.
    """

    code: str = Field(
        min_length=config.CODE_MIN,
        max_length=config.CODE_MAX,
        description="Унікальний код знахідки, 3–40 символів.",
        examples=["V14-TEST"],
    )
    title: str = Field(
        min_length=config.TITLE_MIN,
        max_length=config.TITLE_MAX,
        description="Назва знахідки, 3–120 символів.",
        examples=["Навчальна знахідка контейнерного аудиту"],
    )
    # strict=True: приймаються лише справжні цілі числа JSON
    # (рядок "1", 1.5 чи true дадуть 422).
    category_id: int = Field(
        gt=0,
        strict=True,
        description="Ідентифікатор наявної категорії (ціле > 0).",
        examples=[1],
    )
    # strict=True: приймаються числа JSON (ціле або дробове), але не
    # рядки ("7.5") і не true/false. allow_inf_nan=False відхиляє
    # нескінченність і NaN. ge/le — межі варіанта 14 (0–10 включно).
    value: float = Field(
        ge=config.VALUE_MIN,
        le=config.VALUE_MAX,
        allow_inf_nan=False,
        strict=True,
        description=(
            f"Навчальна оцінка ризику, {config.VALUE_UNIT}, "
            f"від {config.VALUE_MIN} до {config.VALUE_MAX} включно."
        ),
        examples=[7.5],
    )
    status: Status = Field(
        description="Стан опрацювання знахідки.",
        examples=["new"],
    )


class RecordReplace(RecordCreate):
    """Тіло запиту PUT /records/{record_id}.

    Успадковує всі поля RecordCreate. PUT — це ПОВНА заміна, тому всі
    п'ять змінюваних полів обов'язкові (жодне не має значення за
    замовчуванням). id береться зі шляху і не змінюється.
    """


class RecordRead(BaseModel):
    """Запис у відповіді сервера: id + усі змінювані поля + category_name.

    category_name отримується через JOIN із таблицею categories.
    """

    id: int = Field(gt=0, description="Ідентифікатор запису (створює БД).")
    code: str
    title: str
    category_id: int
    category_name: str = Field(description="Назва категорії (через JOIN).")
    value: float = Field(description=f"Оцінка ризику, {config.VALUE_UNIT}.")
    status: Status


# --- Службові відповіді ---------------------------------------------------


class PingResponse(BaseModel):
    """Відповідь GET /ping."""

    status: Literal["ok"] = "ok"


class StudentRead(BaseModel):
    """Відповідь GET /student (дані з shared/student.py)."""

    student_name: str
    group_name: str
    variant_number: int


class ErrorResponse(BaseModel):
    """Формат помилки 404/409/500 для документації Swagger UI."""

    detail: str = Field(examples=["Запис з id=999 не знайдено"])
