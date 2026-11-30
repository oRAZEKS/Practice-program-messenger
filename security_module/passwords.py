"""Хеширование и проверка паролей, генерация инвайт-кодов."""

import base64
import os
import secrets
import string

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

# Argon2id — рекомендуемый алгоритм хеширования паролей (устойчив к перебору на GPU).
# Параметры соответствуют рекомендациям OWASP: 3 прохода, 64 МиБ памяти, 4 потока.
ITERATIONS, LANES, MEMORY_KIB, HASH_LEN = 3, 4, 64 * 1024, 32

# Распространённые пароли, которые запрещено использовать
WEAK_PASSWORDS = {
    "password",
    "password1",
    "qwerty123",
    "12345678",
    "123456789",
    "1q2w3e4r",
    "qwertyui",
    "11111111",
    "abc12345",
    "admin123",
    "пароль123",
}


def _kdf(salt: bytes, iterations: int, lanes: int, memory: int) -> Argon2id:
    return Argon2id(salt=salt, length=HASH_LEN, iterations=iterations, lanes=lanes, memory_cost=memory)


def hash_password(password: str) -> str:
    """Возвращает строку вида argon2id$итерации$потоки$память$соль$хеш (base64).

    Для каждого пароля генерируется своя случайная соль, поэтому одинаковые пароли дают разные хеши.
    """
    salt = os.urandom(16)
    digest = _kdf(salt, ITERATIONS, LANES, MEMORY_KIB).derive(password.encode())
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return f"argon2id${ITERATIONS}${LANES}${MEMORY_KIB}${b64(salt)}${b64(digest)}"


def verify_password(password_hash: str, password: str) -> bool:
    """Проверяет пароль по сохранённому хешу (сравнение выполняется за постоянное время)."""
    try:
        algo, it, lanes, mem, salt, digest = password_hash.split("$")
        if algo != "argon2id":
            return False
        _kdf(base64.b64decode(salt), int(it), int(lanes), int(mem)).verify(password.encode(), base64.b64decode(digest))
        return True
    except (InvalidKey, ValueError):
        return False


def password_problem(password: str, min_length: int = 8) -> str | None:
    """Проверяет пароль на соответствие политике. Возвращает текст ошибки или None."""
    if len(password) < min_length:
        return f"Пароль должен содержать не менее {min_length} символов"
    if not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        return "Пароль должен содержать и буквы, и цифры"
    if password.lower() in WEAK_PASSWORDS:
        return "Этот пароль слишком распространён, придумайте другой"
    if len(set(password)) < 4:
        return "Пароль слишком простой: используйте больше разных символов"
    return None


def new_invite_code() -> str:
    """Одноразовый код из 10 символов без похожих символов (0/O, 1/I)."""
    alphabet = "".join(c for c in string.ascii_uppercase + string.digits if c not in "0O1I")
    return "".join(secrets.choice(alphabet) for _ in range(10))
