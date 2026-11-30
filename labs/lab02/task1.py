"""Завдання 1: модель користувача, сесії та аудиту (ООП).

Демонструє інкапсуляцію (приватні атрибути пароля, @property для email),
наслідування (Admin успадковує User), композицію (UserAccount містить
User, Session та AuditLog) та спеціальні методи класів (__str__,
__getitem__, __setitem__)
Спроєктувати базову модель системи автентифікації користувачів
за всіма стандартами об'єктно-орієнтованого
програмування та кібербезпеки..
"""

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

# --- Константи ---

# Кількість ітерацій PBKDF2. Винесена в константу
# числом у коді та мати єдине місце для підняття рівня захисту пароля.
PBKDF2_ITERATIONS = 200_000
SALT_SIZE_BYTES = 16

# Таймаут сесії за умовою завдання: 900 секунд (15 хвилин бездіяльності).
SESSION_TIMEOUT_SEC = 900

# Проста перевірка формату email: локальна частина починається з
# латинської літери, 3-64 символи (літери/цифри/підкреслення)
# @ і домен, що містить щонайменше одну крапку.
EMAIL_PATTERN = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]{2,63}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$"
)


class User:
    """Базовий користувач системи.

    Пароль ніколи не зберігається у відкритому вигляді: замість нього
    зберігаються хеш і сіль (інкапсуляція через приватні атрибути
    з подвійним підкресленням - Python виконує тут name mangling,
    перетворюючи __password_hash на _User__password_hash, що ускладнює
    випадковий доступ іззовні).
    """

    def __init__(self, username: str, email: str, role: str = "user"):
        self.username = username
        self.email = email  # проходить через property-сеттер нижче
        self.role = role
        self.active = True
        self.__password_hash: bytes | None = None
        self.__password_salt: bytes | None = None

    @property
    def email(self) -> str:
        """Повертає email користувача."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        """Встановлює email лише після перевірки формату регулярним виразом."""
        if not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"Некоректний формат email: {value!r}")
        self._email = value

    def set_password(self, password: str) -> None:
        """Генерує нову випадкову сіль і зберігає PBKDF2-хеш пароля."""
        salt = os.urandom(SALT_SIZE_BYTES)
        self.__password_salt = salt
        self.__password_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        )

    def check_password(self, password: str) -> bool:
        if self.__password_hash is None or self.__password_salt is None:
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )
        return hmac.compare_digest(candidate, self.__password_hash)
    def deactivate(self) -> None:
        """Деактивує обліковий запис (наприклад, звільнення співробітника)."""
        self.active = False

    def __str__(self) -> str:
        status = "active" if self.active else "inactive"
        return f"User({self.username}, role={self.role}, {status})"


class Admin(User):
    """Адміністратор: User + набір дозволів (permissions).

    Успадковує User за принципом "Is-A" (адміністратор - це користувач
    із розширеними правами), тому успадкування тут природне.
    """

    def __init__(self, username: str, email: str, permissions=None):
        # super() викликає конструктор батьківського класу: не дублюємо
        # логіку встановлення username/email/role/active.
        super().__init__(username, email, role="admin")
        # Важливо не використовувати змінний список/множину як типовий
        # аргумент (мутабельний default) - кожен Admin повинен отримати
        # свою власну колекцію permissions, а не спільну для всіх.
        self.permissions = set(permissions) if permissions else set()

    def grant_permission(self, permission: str) -> None:
        """Надає дозвіл адміністратору."""
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        """Забирає дозвіл в адміністратора (якщо він був)."""
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Перевіряє, чи має адміністратор вказаний дозвіл."""
        return permission in self.permissions

    def __str__(self) -> str:
        base = super().__str__()
        perms = ", ".join(sorted(self.permissions)) or "none"
        return f"{base}, permissions=[{perms}]"


class Session:
    """Сесія входу: IP, час входу та час останньої активності (UTC)."""

    def __init__(self, ip: str):
        self.ip = ip
        now = datetime.now(timezone.utc)
        self.login_time = now
        self.last_activity = now

    def touch(self) -> None:
        """Оновлює час останньої активності до поточного моменту (UTC)."""
        self.last_activity = datetime.now(timezone.utc)

    def is_active(self, timeout_sec: int) -> bool:
        """Перевіряє, чи не минув таймаут бездіяльності сесії."""
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним числом")
        elapsed = datetime.now(timezone.utc) - self.last_activity
        return elapsed < timedelta(seconds=timeout_sec)


@dataclass
class AuditEntry:
    """Один запис журналу аудиту.

    @dataclass автоматично згенерує __init__, __repr__ та __eq__ для
    цього простого контейнера даних - писати їх вручну не потрібно.
    """

    timestamp: datetime
    username: str
    action: str


class AuditLog:
    """Журнал подій безпеки (успішні/невдалі входи, вихід).

    Паролі в журнал ніколи не записуються - лише ім'я користувача
    та назва дії.
    """

    def __init__(self):
        self._entries: list[AuditEntry] = []

    def add_log(self, username: str, action: str) -> None:
        """Додає новий запис із поточним часом UTC."""
        entry = AuditEntry(datetime.now(timezone.utc), username, action)
        self._entries.append(entry)

    def show_all(self) -> None:
        """Друкує всі записи журналу в хронологічному порядку."""
        for entry in self._entries:
            ts = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
            print(f"  [{ts}] {entry.username}: {entry.action}")


class UserAccount:
    """Обліковий запис: об'єднує User, Session та AuditLog (композиція).

    Тут застосовано принцип "Has-A": обліковий запис МАЄ користувача,
    МАЄ (тимчасову) сесію і МАЄ журнал аудиту, але не Є жодним із них -
    тому це композиція, а не наслідування.
    """

    def __init__(self, user: User, audit_log: AuditLog | None = None):
        self.user = user
        self.session: Session | None = None
        self.audit_log = audit_log if audit_log is not None else AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        """Намагається увійти в систему; створює сесію лише після успіху."""
        if username != self.user.username or not self.user.active:
            self.audit_log.add_log(username, "login_failure")
            return False
        if not self.user.check_password(password):
            self.audit_log.add_log(username, "login_failure")
            return False

        self.session = Session(ip)
        self.session.touch()
        self.audit_log.add_log(username, "login_success")
        return True

    def is_authenticated(self) -> bool:
        """Перевіряє, чи є активна (не прострочена) сесія.

        Невдала перевірка НЕ продовжує сесію - ми лише читаємо стан,
        не викликаючи touch().
        """
        if self.session is None:
            return False
        return self.session.is_active(SESSION_TIMEOUT_SEC)

    def logout(self) -> None:
        """Завершує сесію та фіксує подію виходу в журналі аудиту."""
        self.audit_log.add_log(self.user.username, "logout")
        self.session = None

    # --- Спеціальні методи: account["user"] / account["user"] = ... ---

    # Дозволені ключі та очікуваний тип значення для __setitem__.
    _ALLOWED_FIELDS = {
        "user": User,
        "email": str,
        "role": str,
        "active": bool,
    }

    def __getitem__(self, key: str):
        """Дозволяє читати дозволені атрибути через account[key]."""
        if key not in self._ALLOWED_FIELDS:
            raise KeyError(f"Недозволений ключ: {key!r}")
        if key == "user":
            return self.user
        return getattr(self.user, key)

    def __setitem__(self, key: str, value) -> None:
        """Дозволяє записувати дозволені атрибути через account[key]=value."""
        if key not in self._ALLOWED_FIELDS:
            raise KeyError(f"Недозволений ключ: {key!r}")
        expected_type = self._ALLOWED_FIELDS[key]
        if not isinstance(value, expected_type):
            raise TypeError(
                f"Для {key!r} очікується тип {expected_type.__name__}, "
                f"отримано {type(value).__name__}"
            )
        if key == "user":
            self.user = value
        else:
            setattr(self.user, key, value)


def run_demo() -> None:
    """Демонстрація роботи всіх класів Завдання 1."""
    print("=== ЗАВДАННЯ 1: Модель користувача, сесії та аудиту ===\n")

    # 1. Звичайний користувач і успішний/невдалий вхід.
    user = User("blockchain_dev", "blockchain_dev@company.com")
    user.set_password("Str0ngP@ssword!")
    account = UserAccount(user)

    # # Створюємо новий екземпляр класу User
    # new_user = User("cyber_analyst", "analyst@protect.ua", role="analyst")
    # new_user.set_password("SecurePass#2026")
    #
    # # Присвоюємо його через __setitem__ облікового запису:
    # account["user"] = new_user
    #
    # # Викликає __getitem__, який повертає об'єкт User, а print викликає його __str__()
    # print(f"Поточний користувач акаунту: {account['user']}")

    # out = Path("labs/lab02/data/users.csv")
    # with out.open("a", encoding="utf-8") as f:
    #     f.write(f"{new_u.username},{new_u.email},{new_u.role},{new_u.active}\n")

    print("-- Спроби входу --")
    ok = account.login("blockchain_dev", "WrongPassword", "203.0.113.5")
    print(f"Вхід з неправильним паролем -> {ok}")
    ok = account.login("blockchain_dev", "Str0ngP@ssword!", "203.0.113.5")
    print(f"Вхід з правильним паролем   -> {ok}")
    print(f"is_authenticated() -> {account.is_authenticated()}\n\n")

    # ok = account.login("cyber_analyst", "WrongPassword", "203.0.113.5")
    # print(f"Вхід з неправильним паролем -> {ok}")
    # ok = account.login("cyber_analyst", "SecurePass#2026", "203.0.113.5")
    # print(f"Вхід з правильним паролем   -> {ok}")
    # print(f"is_authenticated() -> {account.is_authenticated()}\n")

    # 2. Зміна email із валідацією через @property.
    print("-- Зміна email --")
    try:
        account["email"] = "not-an-email"
    except (TypeError, ValueError) as error:
        print(
            f"account['email'] = 'not-an-email' -> "
            f"{type(error).__name__}: {error}"
        )
    try:
        user.email = "not-an-email"
    except ValueError as error:
        print(f"user.email = 'not-an-email' -> ValueError: {error}")
    user.email = "new_address@company.com"
    print(f"Новий email користувача: {user.email}\n")

    print("-- __getitem__ / __setitem__: недозволені ключі й типи --")
    try:
        account["password_hash"]
    except KeyError as error:
        print(f"account['password_hash'] -> KeyError: {error}")
    try:
        account["active"] = "yes"  # рядок замість bool
    except TypeError as error:
        print(f"account['active'] = 'yes' -> TypeError: {error}")
    account["active"] = True
    print(f"account['active'] -> {account['active']}\n")

    # 3. Адміністратори і права доступу.
    print("-- Адміністратори і права --")

    admin = Admin("sysadmin", "sysadmin@company.com")

    admin.set_password("Adm1n#SuperSecret!")
    admin.grant_permission("manage_users")
    admin.grant_permission("view_audit_log")
    print(admin)
    print(
        f"has_permission('manage_users') -> "
        f"{admin.has_permission('manage_users')}"
    )
    admin.revoke_permission("manage_users")
    print(f"Після revoke: {admin}\n")

    # Новий адмін
    new_admin = Admin(
        username="soc_lead",
        email="soc_lead@protect.ua",
        permissions=["view_audit_log"]
    )
    new_admin.set_password("AdminSecure#2026!")
    new_admin.grant_permission("add_user")
    new_admin.grant_permission("export_reports")
    print(new_admin)

    if new_admin.has_permission("add_user"):
        print("Адміністратор має правило на додавання облікових записів.\n")

    # 2. Вхід нового адміна в систему
    print("-- Вхід нового адміністратора в систему --")
    admin_account = UserAccount(new_admin, audit_log=account.audit_log)
    admin_ok = admin_account.login("soc_lead", "AdminSecure#2026!", "192.168.1.50")
    print(f"Вхід адміна в систему -> {admin_ok}")
    print(f"admin_account.is_authenticated() -> {admin_account.is_authenticated()}\n")


    # # 1. Створення об'єкта Admin
    # # Можна передати початкові дозволи списком або множиною
    # new_admin = Admin(
    #     username="soc_lead",
    #     email="soc_lead@protect.ua",
    #     permissions=["view_audit_log"]
    # )
    #
    # # 2. Встановлення надійного пароля (генерується сіль + PBKDF2-хеш)
    # new_admin.set_password("AdminSecure#2026!")
    # # Додаємо нове правило/дозвіл на генерацію звітів або блокування:
    # new_admin.grant_permission("block_user")
    # new_admin.grant_permission("export_reports")
    # print(new_admin)
    # # Перевіряємо наявність нового правила:
    # if new_admin.has_permission("block_user"):
    #     print("Адміністратор має правило на блокування облікових записів.\n")

    # 4. Завершення сеансу за таймаутом (штучно "стара" активність).
    print("-- Таймаут сесії --")
    account.session.last_activity -= timedelta(seconds=SESSION_TIMEOUT_SEC + 1)
    print(f"is_authenticated() після імітації бездіяльності -> "
          f"{account.is_authenticated()}\n")

    # 5. Вихід із системи.
    print("-- Вихід --")
    account.logout()
    print(
        f"is_authenticated() після logout() -> "
        f"{account.is_authenticated()}\n"
    )

    # 6. Журнал аудиту.
    print("-- Журнал аудиту (AuditLog) --")
    account.audit_log.show_all()


if __name__ == "__main__":
    # Демонстрація запускається тільки при прямому запуску файлу,
    # а не при імпорті task1.py з main.py чи тестів.
    run_demo()
