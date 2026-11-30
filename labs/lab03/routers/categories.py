"""Маршрути ресурсу /categories.

Маршрут лише приймає HTTP-запит, викликає функцію repository.py і
перетворює її винятки на HTTP-коди. SQL тут немає.
"""

from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, status

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead, ErrorResponse

# prefix додається до всіх шляхів цього модуля, tags групує їх у Swagger.
router = APIRouter(prefix="/categories", tags=["categories"])

# Тип параметра шляху: ціле > 0. Для 0 або -1 FastAPI поверне 422.
CategoryId = Annotated[
    int, Path(gt=0, description="Ідентифікатор категорії (ціле > 0).")
]


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="Список категорій",
    description="Повертає всі категорії за зростанням id.",
)
def read_categories() -> list[dict]:
    """GET /categories."""
    return repository.list_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити категорію",
    responses={
        409: {
            "model": ErrorResponse,
            "description": "Категорія з такою назвою вже існує",
        },
    },
)
def create_category(payload: CategoryCreate) -> dict:
    """POST /categories: тіло запиту перевіряє модель CategoryCreate."""
    try:
        return repository.create_category(payload.name)
    except repository.DuplicateError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=str(error)
        ) from error


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити порожню категорію",
    responses={
        404: {"model": ErrorResponse, "description": "Категорію не знайдено"},
        409: {
            "model": ErrorResponse,
            "description": "Категорія містить записи",
        },
    },
)
def delete_category(category_id: CategoryId) -> None:
    """DELETE /categories/{category_id}: 204 без тіла відповіді."""
    try:
        repository.delete_category(category_id)
    except repository.CategoryNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(error)
        ) from error
    except repository.CategoryNotEmptyError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=str(error)
        ) from error
