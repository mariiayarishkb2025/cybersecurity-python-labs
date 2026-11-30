"""FastAPI-застосунок ЛР №3 (варіант 14) і підключення маршрутів.

Запуск із кореня репозиторію:
    python -m labs.lab03.seed
    uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000

Документація: http://127.0.0.1:8000/docs (Swagger UI)
              http://127.0.0.1:8000/openapi.json (OpenAPI-схема)
"""

import logging
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from labs.lab03 import config
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import PingResponse, StudentRead
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Дії під час запуску та зупинки застосунку.

    Код до yield виконується ОДИН раз під час старту сервера: створюємо
    відсутні таблиці (CREATE TABLE IF NOT EXISTS не чіпає наявні дані).
    Базу тут НЕ заповнюємо — для цього є окремий seed.py.
    """
    initialize_database()
    logger.info("Базу даних перевірено, таблиці готові")
    yield


app = FastAPI(
    title=config.APP_TITLE,
    description=config.APP_DESCRIPTION,
    version="1.0.0",
    lifespan=lifespan,
    openapi_tags=[
        {"name": "service", "description": "Службові маршрути"},
        {"name": "categories", "description": "Напрями перевірки"},
        {"name": "records", "description": "Знахідки аудиту контейнерів"},
    ],
)

# Підключення маршрутів з окремих модулів через APIRouter.
app.include_router(categories.router)
app.include_router(records.router)


@app.exception_handler(sqlite3.Error)
async def handle_database_error(
    request: Request, error: sqlite3.Error
) -> JSONResponse:
    """Неочікувана помилка SQLite -> 500 без технічних подробиць.

    Повний текст помилки та трасування стека потрапляють лише в журнал
    (logging), а клієнт отримує зрозуміле повідомлення без SQL-команд,
    шляхів до файлів і стека викликів.
    """
    logger.error(
        "Помилка бази даних під час %s %s",
        request.method,
        request.url.path,
        exc_info=error,
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Внутрішня помилка сервера. Спробуйте пізніше."},
    )


@app.get(
    "/ping",
    response_model=PingResponse,
    tags=["service"],
    summary="Перевірка доступності API",
)
def ping() -> dict:
    """GET /ping -> {"status": "ok"}."""
    return {"status": "ok"}


@app.get(
    "/student",
    response_model=StudentRead,
    tags=["service"],
    summary="Дані студента",
)
def student() -> dict:
    """GET /student: ПІБ, група та варіант із shared/student.py."""
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }
