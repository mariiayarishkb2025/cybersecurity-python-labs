"""Маршрути ресурсу /records (CRUD, фільтри, пакетне створення).

Маршрут лише приймає HTTP-запит, викликає функцію repository.py і
перетворює її винятки на HTTP-коди. SQL тут немає.
"""

from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, status

from labs.lab03 import config, repository
from labs.lab03.schemas import (
    ErrorResponse,
    RecordCreate,
    RecordRead,
    RecordReplace,
    Status,
)

router = APIRouter(prefix="/records", tags=["records"])

# Тип параметра шляху: ціле > 0. Для 0 або -1 FastAPI поверне 422.
RecordId = Annotated[
    int, Path(gt=0, description="Ідентифікатор запису (ціле > 0).")
]

# Тіло POST /records/bulk: JSON-масив RecordCreate від 1 до 100 елементів.
# Pydantic перевіряє ВЕСЬ масив до того, як буде виконано хоч один SQL.
RecordBatch = Annotated[
    list[RecordCreate],
    Body(
        min_length=config.BULK_MIN,
        max_length=config.BULK_MAX,
        description="JSON-масив нових записів (від 1 до 100 елементів).",
    ),
]

# Описи можливих помилок для Swagger UI.
NOT_FOUND = {
    "model": ErrorResponse,
    "description": "Запис або категорію не знайдено",
}
CONFLICT = {
    "model": ErrorResponse,
    "description": "Запис із таким code вже існує",
}


def _to_http_error(error: repository.RepositoryError) -> HTTPException:
    """Перетворити виняток шару даних на відповідну HTTP-помилку."""
    if isinstance(
        error,
        repository.RecordNotFoundError | repository.CategoryNotFoundError,
    ):
        code = status.HTTP_404_NOT_FOUND
    else:  # DuplicateError, CategoryNotEmptyError
        code = status.HTTP_409_CONFLICT
    return HTTPException(status_code=code, detail=str(error))


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Список записів із фільтрами",
    description=(
        "Усі фільтри необов'язкові та об'єднуються через AND. "
        "Результат відсортовано за id за зростанням. Якщо збігів "
        "немає (зокрема для неіснуючої category_id) — порожній список."
    ),
)
def read_records(
    category_id: Annotated[
        int | None,
        Query(gt=0, description="Лише записи цієї категорії."),
    ] = None,
    status_filter: Annotated[
        Status | None,
        Query(alias="status", description="Лише записи з цим статусом."),
    ] = None,
    min_value: Annotated[
        float | None,
        Query(
            ge=config.VALUE_MIN,
            le=config.VALUE_MAX,
            allow_inf_nan=False,
            description=(
                f"Лише записи з value >= min_value "
                f"({config.VALUE_MIN}–{config.VALUE_MAX} "
                f"{config.VALUE_UNIT}). Поріг варіанта: "
                f"{config.RISK_THRESHOLD}."
            ),
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=config.TITLE_MAX,
            description=(
                "Буквальний підрядок у title з урахуванням регістру "
                "(% і _ не є шаблонами)."
            ),
        ),
    ] = None,
    limit: Annotated[
        int,
        Query(ge=1, le=config.MAX_LIMIT, description="Максимум записів."),
    ] = config.DEFAULT_LIMIT,
    offset: Annotated[
        int, Query(ge=0, description="Скільки записів пропустити.")
    ] = 0,
) -> list[dict]:
    """GET /records.

    Параметр названо status_filter, щоб не перекрити модуль
    fastapi.status; у URL він все одно називається "status" (alias).
    """
    return repository.list_records(
        category_id=category_id,
        status=status_filter,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати один запис",
    responses={404: NOT_FOUND},
)
def read_record(record_id: RecordId) -> dict:
    """GET /records/{record_id}."""
    try:
        return repository.get_record(record_id)
    except repository.RepositoryError as error:
        raise _to_http_error(error) from error


@router.post(
    "",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити запис",
    responses={404: NOT_FOUND, 409: CONFLICT},
)
def create_record(payload: RecordCreate) -> dict:
    """POST /records: тіло перевіряє RecordCreate (id не приймається)."""
    try:
        return repository.create_record(payload.model_dump())
    except repository.RepositoryError as error:
        raise _to_http_error(error) from error


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю замінити змінювані поля запису",
    responses={404: NOT_FOUND, 409: CONFLICT},
)
def replace_record(record_id: RecordId, payload: RecordReplace) -> dict:
    """PUT /records/{record_id}: усі п'ять полів обов'язкові."""
    try:
        return repository.replace_record(record_id, payload.model_dump())
    except repository.RepositoryError as error:
        raise _to_http_error(error) from error


@router.delete(
    "/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити запис",
    responses={404: NOT_FOUND},
)
def delete_record(record_id: RecordId) -> None:
    """DELETE /records/{record_id}: 204 без тіла відповіді."""
    try:
        repository.delete_record(record_id)
    except repository.RepositoryError as error:
        raise _to_http_error(error) from error


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    summary="Пакетне створення записів (усе або нічого)",
    description=(
        "Усі записи пакета зберігаються в одній транзакції. Якщо хоча б "
        "один елемент має дублікат code (у базі або в пакеті) — 409, "
        "неіснуючу категорію — 404; у такому разі не зберігається "
        "жоден елемент пакета."
    ),
    responses={
        404: NOT_FOUND,
        409: {
            "model": ErrorResponse,
            "description": "Дублікат code у базі або всередині пакета",
        },
    },
)
def create_records_bulk(payload: RecordBatch) -> list[dict]:
    """POST /records/bulk."""
    try:
        return repository.create_records_bulk(
            [item.model_dump() for item in payload]
        )
    except repository.RepositoryError as error:
        raise _to_http_error(error) from error
