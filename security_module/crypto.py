"""Криптографическая защита хранимых данных.

Текст сообщений и содержимое файлов шифруются алгоритмом AES-256 в режиме GCM.
Режим GCM одновременно обеспечивает конфиденциальность и контроль целостности:
любое изменение шифртекста в БД приводит к ошибке при расшифровании.
Ключ хранится вне БД — в переменной окружения ENCRYPTION_KEY (файл .env).
"""

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12  # 96 бит — рекомендуемый размер одноразового числа для GCM


class IntegrityError(Exception):
    """Шифртекст был изменён или использован неверный ключ."""


class Cipher:
    """Обёртка над AES-GCM с ключом, загруженным из конфигурации."""

    def __init__(self, key_b64: str):
        # Ключ передаётся в base64 и должен иметь длину ровно 32 байта (256 бит)
        key = base64.b64decode(key_b64)
        if len(key) != 32:
            raise ValueError("ENCRYPTION_KEY должен содержать 32 байта в кодировке base64")
        self._aes = AESGCM(key)

    def encrypt(self, data: bytes, context: bytes = b"") -> tuple[bytes, bytes]:
        """Шифрует данные. Возвращает пару (шифртекст, nonce).

        context — дополнительные аутентифицируемые данные (AAD): тип объекта,
        чтобы шифртекст сообщения нельзя было подставить вместо файла.
        """
        nonce = os.urandom(NONCE_SIZE)  # новое случайное значение для каждой записи
        return self._aes.encrypt(nonce, data, context), nonce

    def decrypt(self, ciphertext: bytes, nonce: bytes, context: bytes = b"") -> bytes:
        """Расшифровывает данные и проверяет их целостность."""
        try:
            return self._aes.decrypt(nonce, ciphertext, context)
        except InvalidTag as exc:
            raise IntegrityError("Нарушена целостность зашифрованных данных") from exc

    def encrypt_text(self, text: str) -> tuple[bytes, bytes]:
        return self.encrypt(text.encode("utf-8"), b"message")

    def decrypt_text(self, ciphertext: bytes, nonce: bytes) -> str:
        return self.decrypt(ciphertext, nonce, b"message").decode("utf-8")


def generate_key() -> str:
    """Генерирует новый ключ для файла .env."""
    return base64.b64encode(AESGCM.generate_key(bit_length=256)).decode()
