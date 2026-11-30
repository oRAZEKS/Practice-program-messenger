"""Точка входа: защищённый корпоративный мессенджер со встроенным модулем безопасности.

Запуск приложения:      python main.py
Создание БД:            python main.py --init-db
Новый ключ шифрования:  python main.py --gen-key
Версия программы:       python main.py --version
Автор: Лукашов Владислав Васильевич
"""

import argparse
import faulthandler
import logging
import os
import sys
from logging.handlers import RotatingFileHandler

from security_module.config import app_dir, load_config
from security_module.crypto import Cipher, generate_key


_crash_file = None


def setup_logging() -> None:
    """Журнал работы приложения (технические ошибки) — файл logs/app.log рядом с программой."""
    log_dir = app_dir() / "logs"
    log_dir.mkdir(exist_ok=True)
    handler = RotatingFileHandler(log_dir / "app.log", maxBytes=5_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler, logging.StreamHandler(sys.stdout)])
    logging.getLogger("matplotlib").setLevel(logging.WARNING)  # без служебных сообщений библиотеки графиков
    # Аварийное завершение внутри Qt (без исключения Python) — стек вызовов в logs/crash.log
    global _crash_file
    _crash_file = open(log_dir / "crash.log", "a", encoding="utf-8")
    faulthandler.enable(_crash_file)


def main() -> int:
    parser = argparse.ArgumentParser(description="Защищённый корпоративный мессенджер")
    parser.add_argument(
        "--init-db", action="store_true", help="создать таблицы, начальные данные и тестовых пользователей"
    )
    parser.add_argument("--version", action="store_true", help="показать версию программы")
    parser.add_argument("--gen-key", action="store_true", help="сгенерировать ключ шифрования для .env")
    args = parser.parse_args()
    if args.version:
        from security_module.constants import APP_NAME, APP_VERSION

        print(f"{APP_NAME} {APP_VERSION}")
        return 0
    if args.gen_key:
        print(generate_key())
        return 0

    setup_logging()
    cfg = load_config()
    from security_module.db import Database, DatabaseError
    from security_module.module import SecurityModule
    from security_module.repo import Repo

    try:
        db = Database(cfg.database_url)
    except DatabaseError as exc:
        if args.init_db:
            print(exc)
            return 1
        from PySide6.QtWidgets import QApplication, QMessageBox

        app = QApplication([])  # noqa: F841 — приложение Qt должно существовать для показа окна
        QMessageBox.critical(None, "Сервер БД недоступен", f"{exc}\n\nПроверьте DATABASE_URL в файле .env.")
        return 1
    repo = Repo(db, Cipher(cfg.encryption_key))
    if args.init_db:
        created = repo.init_db(cfg.test_passwords)
        print("База данных готова. Созданы тестовые пользователи:", ", ".join(created) or "нет (уже существуют)")
        return 0

    from messenger.app import run

    try:
        code = run(SecurityModule(repo))
    finally:
        db.close()
    # Окна закрыты, сессия завершена, БД закрыта. Завершаем процесс сразу, минуя уничтожение объектов Qt
    # интерпретатором Python: на macOS оно иногда заканчивается Segmentation fault уже после работы программы.
    logging.shutdown()
    sys.stdout.flush()
    os._exit(code)


if __name__ == "__main__":
    sys.exit(main())
