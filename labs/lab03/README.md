# Лабораторна робота №3, варіант 14

**Реєстр ризиків контейнерної конфігурації.** Web API на FastAPI з
базою SQLite для обліку результатів перевірки конфігурації
контейнерного середовища.

## Предметна область

| Поле          | Значення                                                       |
|---------------|----------------------------------------------------------------|
| `categories`  | Напрям перевірки: `image`, `runtime`, `secrets`               |
| `records`     | Одна знахідка аудиту контейнерного середовища                  |
| `code`        | Унікальний код знахідки, 3–40 символів (`V14-01` … `V14-08`)   |
| `title`       | Назва знахідки, 3–120 символів (`Знахідка контейнерного аудиту 01`) |
| `category_id` | Посилання на категорію (зовнішній ключ, ціле > 0)              |
| `value`       | Навчальна оцінка ризику, одиниця **`score`**, `float` від 0 до 10 включно |
| `status`      | Стан опрацювання: `new`, `in_progress`, `done`                 |

**Поріг: 6.0 score.** Знахідки з `value >= 6.0` вважаються
пріоритетними; їх можна вибрати запитом `GET /records?min_value=6.0`
(у початкових даних таких 5 із 8). Оцінки ризику навчальні й не
розраховані за окремою стандартизованою методикою.

## Структура

```
labs/lab03/
├── __init__.py
├── main.py          # FastAPI-застосунок, lifespan, /ping, /student
├── database.py      # З'єднання з SQLite та виконання schema.sql
├── schema.sql       # Готова схема таблиць categories і records
├── repository.py    # Усі параметризовані SQL-запити та транзакції
├── schemas.py       # Pydantic-моделі запитів і відповідей
├── config.py        # Одиниця, поріг і обмеження варіанта 14
├── seed.py          # Початкове заповнення бази з JSON
├── routers/
│   ├── __init__.py
│   ├── categories.py   # /categories
│   └── records.py      # /records
├── data/
│   ├── seed.json       # Навчальні дані варіанта (у Git)
│   └── lab3.sqlite3    # Створюється програмою (НЕ в Git)
└── README.md
```

## Встановлення

Усі команди виконуються **з кореня репозиторію** в активованому
віртуальному середовищі (Python 3.10+):

```bash
pip install -r requirements.txt
```

## Створення та заповнення бази

```bash
python -m labs.lab03.database   # створити таблиці (можна пропустити)
python -m labs.lab03.seed       # 3 категорії + 8 записів в одній транзакції
```

Повторний запуск `seed` нічого не змінює і виводить повідомлення
`База вже містить дані — повторне заповнення пропущено`. Щоб почати
спочатку, видаліть файл `labs/lab03/data/lab3.sqlite3` і знову
запустіть `seed`.

## Запуск API

```bash
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

* Swagger UI: <http://127.0.0.1:8000/docs>
* OpenAPI-схема: <http://127.0.0.1:8000/openapi.json>

Режим `--reload` призначений лише для розроблення.

## Маршрути

| Метод і маршрут                    | Успіх                         | Помилки        |
|------------------------------------|-------------------------------|----------------|
| `GET /ping`                        | 200 `{"status": "ok"}`        | —              |
| `GET /student`                     | 200 ПІБ, група, варіант       | —              |
| `GET /categories`                  | 200 список `CategoryRead`     | —              |
| `POST /categories`                 | 201 `CategoryRead`            | 409, 422       |
| `DELETE /categories/{category_id}` | 204 без тіла                  | 404, 409, 422  |
| `GET /records`                     | 200 список `RecordRead`       | 422            |
| `GET /records/{record_id}`         | 200 `RecordRead`              | 404, 422       |
| `POST /records`                    | 201 `RecordRead`              | 404, 409, 422  |
| `PUT /records/{record_id}`         | 200 `RecordRead`              | 404, 409, 422  |
| `DELETE /records/{record_id}`      | 204 без тіла                  | 404, 422       |
| `POST /records/bulk`               | 201 список `RecordRead`       | 404, 409, 422  |

Параметри `GET /records`: `category_id` (int > 0), `status`,
`min_value` (0–10), `q` (буквальний підрядок у `title`, 1–120
символів, з урахуванням регістру), `limit` (1–100, типово 20),
`offset` (≥ 0, типово 0). Фільтри об'єднуються через `AND`,
результат відсортовано за `id`.

## Приклади запитів (Bash)

У Windows ті самі запити зручно виконати через Swagger UI.

```bash
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/student"
curl -i "http://127.0.0.1:8000/categories"
curl -i "http://127.0.0.1:8000/records?category_id=2&status=new&limit=5&offset=0"
curl -i "http://127.0.0.1:8000/records?min_value=6.0"
```

Створення запису (очікувано `201 Created`, `category_name: "image"`):

```bash
curl -i -X POST "http://127.0.0.1:8000/records" \
  -H "Content-Type: application/json" \
  -d '{"code":"V14-TEST","title":"Навчальна знахідка контейнерного аудиту","category_id":1,"value":7.5,"status":"new"}'
```

Повна заміна (`PUT` — усі п'ять полів обов'язкові) і видалення:

```bash
curl -i -X PUT "http://127.0.0.1:8000/records/9" \
  -H "Content-Type: application/json" \
  -d '{"code":"V14-TEST","title":"Оновлена знахідка контейнерного аудиту","category_id":2,"value":8.5,"status":"in_progress"}'
curl -i -X DELETE "http://127.0.0.1:8000/records/9"
```

Скасування пакета, коли `V14-01` уже є в базі (очікувано
`409 Conflict`, запис `V14-ROLLBACK` не зберігається):

```bash
curl -i -X POST "http://127.0.0.1:8000/records/bulk" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V14-ROLLBACK","title":"Перший елемент","category_id":1,"value":4.0,"status":"new"},{"code":"V14-01","title":"Дублікат коду","category_id":2,"value":5.0,"status":"new"}]'
```

Спроба SQL-ін'єкції обробляється як звичайний текст (порожній список,
дані не змінюються):

```bash
curl -i "http://127.0.0.1:8000/records?q=%27%20OR%201%3D1%20--"
```

## Перевірка стилю

```bash
ruff check labs/lab03
ruff format --check labs/lab03
ruff check .
ruff format --check .
```
