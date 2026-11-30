"""Загрузка конфигурации из переменных окружения (файл .env)."""

import os
import sys
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


@dataclass
class Config:
    database_url: str
    encryption_key: str
    test_passwords: dict[str, str]  # пароли тестовых пользователей для команды --init-db


def app_dir() -> Path:
    """Папка приложения: рядом с main.py, а для собранного .exe — рядом с исполняемым файлом."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def load_config() -> Config:
    # Сначала .env из текущей папки, затем — из папки приложения
    load_dotenv(Path.cwd() / ".env")
    load_dotenv(app_dir() / ".env")
    missing = [k for k in ("DATABASE_URL", "ENCRYPTION_KEY") if not os.getenv(k)]
    if missing:
        raise SystemExit(f"Не заданы параметры в файле .env: {', '.join(missing)}. Образец — .env.example")
    return Config(
        database_url=os.environ["DATABASE_URL"],
        encryption_key=os.environ["ENCRYPTION_KEY"],
        test_passwords={
            "admin_test": os.getenv("ADMIN_TEST_PASSWORD", ""),
            "security_test": os.getenv("SECURITY_TEST_PASSWORD", ""),
            "employee_test": os.getenv("EMPLOYEE_TEST_PASSWORD", ""),
            "employee2_test": os.getenv("EMPLOYEE2_TEST_PASSWORD", ""),
        },
    )
