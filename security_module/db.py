"""Подключение к PostgreSQL.

Обёртка над драйвером psycopg 3. В SQL-запросах приложения параметры записываются как $1, $2 ...;
перед выполнением они заменяются на параметры драйвера, а значения передаются отдельно от текста
запроса. Подстановка значений в текст SQL не выполняется нигде — это исключает SQL-инъекции.
"""

import re
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

_PARAM = re.compile(r"\$(\d+)")


class DatabaseError(Exception):
    """Ошибка работы с БД, понятная пользователю."""


class Database:
    def __init__(self, dsn: str):
        self.dsn = dsn
        self.conn: psycopg.Connection | None = None
        self.connect()

    def connect(self) -> None:
        try:
            self.conn = psycopg.connect(self.dsn, autocommit=True, row_factory=dict_row, connect_timeout=5)
        except psycopg.OperationalError as exc:
            raise DatabaseError(f"Не удалось подключиться к серверу БД: {exc}") from exc

    @staticmethod
    def _prepare(sql: str, args: tuple) -> tuple[str, list]:
        """Заменяет $N на %s и выстраивает значения в порядке их появления в запросе."""
        order: list[int] = []

        def repl(m: re.Match) -> str:
            order.append(int(m.group(1)) - 1)
            return "%s"

        text = _PARAM.sub(repl, sql.replace("%", "%%"))
        return text, [args[i] for i in order]

    def _execute(self, sql: str, args: tuple):
        if self.conn is None or self.conn.closed:
            self.connect()  # переподключение после обрыва связи с сервером
        text, params = self._prepare(sql, args)
        try:
            return self.conn.execute(text, params)
        except psycopg.OperationalError as exc:
            self.conn = None
            raise DatabaseError("Связь с сервером БД потеряна. Повторите действие.") from exc

    def fetch(self, sql: str, *args) -> list[dict]:
        return self._execute(sql, args).fetchall()

    def fetchrow(self, sql: str, *args) -> dict | None:
        return self._execute(sql, args).fetchone()

    def fetchval(self, sql: str, *args):
        row = self.fetchrow(sql, *args)
        return next(iter(row.values())) if row else None

    def execute(self, sql: str, *args) -> int:
        """Выполняет запрос и возвращает число затронутых строк."""
        return self._execute(sql, args).rowcount

    def script(self, sql: str) -> None:
        """Выполняет SQL-скрипт из нескольких команд (создание таблиц)."""
        if self.conn is None or self.conn.closed:
            self.connect()
        self.conn.execute(sql)

    @contextmanager
    def transaction(self):
        with self.conn.transaction():
            yield self

    def close(self) -> None:
        if self.conn and not self.conn.closed:
            self.conn.close()
