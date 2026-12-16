"""Тесты безопасности модуля: доступ к чужим данным, SQL-инъекции, внедрение разметки,
загрузка опасных файлов, подбор пароля, неизменяемость журнала, шифрование хранимых данных.

Часть тестов (проверка файлов) работает без БД. Остальные создают отдельную временную базу
на сервере из DATABASE_URL (.env), заполняют её схемой и тестовыми пользователями и удаляют
после прогона; рабочая база не затрагивается. Если сервер БД недоступен, эти тесты пропускаются.
"""

import io
import os
import uuid
import zipfile
from pathlib import Path

import pytest

from security_module import dlp, extract

ROOT = Path(__file__).parent.parent
FORBIDDEN = [".exe", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".scr", ".msi", ".jar"]


# ====================================================================== файлы (без БД)
def fake_pe() -> bytes:
    """Минимальный заголовок исполняемого файла Windows: «MZ» и ссылка на заголовок «PE»."""
    head = bytearray(b"MZ" + b"\0" * 62)
    head[0x3C:0x40] = (64).to_bytes(4, "little")
    return bytes(head) + b"PE\0\0" + b"\0" * 64


def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_renamed_executable_blocked():
    """Программа, переименованная в картинку или документ, распознаётся по сигнатуре."""
    for name in ("отчёт.png", "smeta.pdf", "notes.txt", "noext"):
        assert not extract.check_file(name, fake_pe(), 20, FORBIDDEN).allowed, name
    assert not extract.check_file("photo.jpg", b"\x7fELF" + b"\0" * 60, 20, FORBIDDEN).allowed
    assert not extract.check_file("run.txt", b"#!/bin/sh\nrm -rf ~\n", 20, FORBIDDEN).allowed
    # обычный текст, случайно начинающийся с «MZ», не блокируется
    assert extract.check_file("a.txt", "MZ-500 — модель принтера".encode(), 20, FORBIDDEN).allowed


def test_zip_contents_checked():
    assert not extract.check_file("docs.zip", make_zip({"setup.exe": b"x"}), 20, FORBIDDEN).allowed
    assert not extract.check_file("docs.zip", make_zip({"readme.txt": fake_pe()}), 20, FORBIDDEN).allowed
    inner = make_zip({"a.txt": b"hi"})
    assert not extract.check_file("docs.zip", make_zip({"inner.zip": inner}), 20, FORBIDDEN).allowed
    bomb = make_zip({"zeros.txt": b"0" * (20 * 1024 * 1024)})  # 20 МБ нулей сжимаются в десятки КБ
    assert not extract.check_file("docs.zip", bomb, 20, FORBIDDEN).allowed
    ok = extract.check_file("docs.zip", make_zip({"list.txt": "СНИЛС 112-233-445 95".encode()}), 20, FORBIDDEN)
    assert ok.allowed and "112-233-445 95" in ok.text  # текст из архива уходит на DLP-проверку


# ====================================================================== интеграционные (временная БД)

PASSWORDS = {  # пароли пользователей временной базы (не совпадают с рабочими)
    "admin_test": "Tq7!mLx9#Vb",
    "security_test": "Rw4$kPz8@Nc",
    "employee_test": "Hy6%dGs2&Jf",
    "employee2_test": "Ub5^wEm3*Kt",
}


@pytest.fixture(scope="module")
def env():
    psycopg = pytest.importorskip("psycopg")
    from dotenv import load_dotenv
    from psycopg.conninfo import conninfo_to_dict, make_conninfo

    from security_module.crypto import Cipher, generate_key
    from security_module.db import Database, DatabaseError
    from security_module.repo import Repo

    load_dotenv(ROOT / ".env")
    url = os.getenv("DATABASE_URL")
    if not url:
        pytest.skip("DATABASE_URL не задан — интеграционные тесты пропущены")
    params = conninfo_to_dict(url)
    name = f"sm_test_{uuid.uuid4().hex[:8]}"
    admin_dsn = make_conninfo(**{**params, "dbname": "postgres"})
    try:
        with psycopg.connect(admin_dsn, autocommit=True, connect_timeout=5) as c:
            c.execute(f'CREATE DATABASE "{name}"')
    except psycopg.Error as exc:
        pytest.skip(f"Сервер БД недоступен: {exc}")
    db = Database(make_conninfo(**{**params, "dbname": name}))
    repo = Repo(db, Cipher(generate_key()))
    repo.init_db(PASSWORDS)
    yield repo
    db.close()
    with psycopg.connect(admin_dsn, autocommit=True) as c:
        c.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


def session(repo, login):
    from security_module.module import SecurityModule

    m = SecurityModule(repo)
    m.login(login, PASSWORDS[login])
    return m


def uid(repo, login) -> int:
    return repo.user_by_login(login)["id"]


def test_foreign_conversation_not_visible(env):
    """Специалист ИБ и администратор не видят чужую личную переписку (аналог IDOR)."""
    emp = session(env, "employee_test")
    secret = f"рабочее сообщение {uuid.uuid4().hex}"
    assert emp.send_text("u", uid(env, "employee2_test"), secret).status == "sent"
    for outsider in ("security_test", "admin_test"):
        m = session(env, outsider)
        # «переписка с employee_test» для постороннего содержит только его собственные сообщения
        assert all(secret not in r["text"] for r in m.conversation("u", uid(env, "employee_test")))
        assert all(secret not in r["text"] for r in m.conversation("u", uid(env, "employee2_test")))


def test_foreign_file_denied(env, tmp_path):
    """Файл из чужой переписки нельзя скачать, даже зная его номер."""
    from security_module.module import AccessDenied

    f = tmp_path / "plan.txt"
    f.write_text("план работ на неделю", encoding="utf-8")
    emp = session(env, "employee_test")
    res = emp.send_file("u", uid(env, "employee2_test"), str(f))
    assert res.status == "sent"
    file_id = env.db.fetchval("SELECT id FROM files WHERE message_id = $1", res.message_id)
    assert session(env, "employee2_test").download_file(file_id)[1] == "план работ на неделю".encode()
    with pytest.raises(AccessDenied):
        session(env, "security_test").download_file(file_id)
    with pytest.raises(AccessDenied):
        session(env, "admin_test").download_file(file_id)


def test_group_requires_membership(env):
    from security_module.module import AccessDenied

    gid = session(env, "admin_test").create_group(f"Закрытая {uuid.uuid4().hex[:6]}")
    emp = session(env, "employee_test")
    with pytest.raises(AccessDenied):
        emp.conversation("g", gid)
    with pytest.raises(AccessDenied):
        emp.send_text("g", gid, "привет")


def test_sql_injection(env):
    """Строки с SQL-кодом обрабатываются как данные: вход не выполняется, таблицы целы."""
    from security_module.module import AuthError, SecurityModule

    m = SecurityModule(env)
    for payload in ("admin_test' OR '1'='1", "admin_test'; DROP TABLE users; --", "' OR 1=1 --"):
        with pytest.raises(AuthError):
            m.login(payload, "x' OR '1'='1")
    assert env.db.fetchval("SELECT count(*) FROM users") >= 4
    sec = session(env, "security_test")
    assert sec.search_violations(who="' OR 1=1 --") == []
    rows, _ = sec.audit_page("x' OR '1'='1", None, None, 0)
    assert rows == []


def test_markup_injection(env):
    """Разметка в названиях отклоняется; в сообщениях хранится и показывается как обычный текст."""
    from security_module.module import ValidationError

    with pytest.raises(ValidationError):
        session(env, "admin_test").create_group('<img src="x">Бухгалтерия')
    with pytest.raises(ValidationError):
        session(env, "security_test").add_rule("<b>Паспорт</b>", "ПДн", "паспорт", False, "warn")
    emp = session(env, "employee_test")
    html = '<a href="https://evil.example">Нажми</a>'
    assert emp.send_text("u", uid(env, "employee2_test"), html).status == "sent"
    texts = [r["text"] for r in session(env, "employee2_test").conversation("u", uid(env, "employee_test"))]
    assert html in texts  # текст не изменён и не исполнен: окна выводят его как обычный текст


def test_dangerous_upload_blocked(env, tmp_path):
    emp = session(env, "employee_test")
    to = uid(env, "employee2_test")
    cases = {
        "invoice.png": fake_pe(),  # переименованная программа
        "docs.zip": make_zip({"setup.exe": b"x"}),
        "list.zip": make_zip({"list.txt": "Паспорт 4512 345678".encode()}),  # ПДн внутри архива
        "virus.exe": b"x",
    }
    for name, data in cases.items():
        p = tmp_path / name
        p.write_bytes(data)
        assert emp.send_file("u", to, str(p)).status == "blocked", name


def test_access_denied_logged(env):
    from security_module.module import AccessDenied

    emp = session(env, "employee_test")
    for call in (emp.users, emp.rules, lambda: emp.audit_page(None, None, None, 0)):
        with pytest.raises(AccessDenied):
            call()
    n = env.db.fetchval(
        "SELECT count(*) FROM audit_log WHERE event_type = 'access_denied' AND user_id = $1",
        uid(env, "employee_test"),
    )
    assert n >= 3


def test_audit_log_immutable(env):
    with pytest.raises(Exception):
        env.db.execute("UPDATE audit_log SET event_type = 'x'")
    with pytest.raises(Exception):
        env.db.execute("DELETE FROM audit_log")


def test_bruteforce_lockout(env):
    from security_module.module import AuthError, SecurityModule

    m = SecurityModule(env)
    for _ in range(5):
        with pytest.raises(AuthError):
            m.login("employee2_test", "Wrong!pass9")
    with pytest.raises(AuthError, match="заблокирован"):
        m.login("employee2_test", PASSWORDS["employee2_test"])  # верный пароль во время блокировки не принят
    env.db.execute("UPDATE users SET locked_until = NULL, failed_attempts = 0 WHERE login = 'employee2_test'")


def test_messages_encrypted_at_rest(env):
    emp = session(env, "employee_test")
    marker = f"маркер{uuid.uuid4().hex[:6]}"
    emp.send_text("u", uid(env, "employee2_test"), marker)
    blobs = env.db.fetch("SELECT ciphertext FROM messages")
    assert blobs and all(marker.encode() not in bytes(b["ciphertext"]) for b in blobs)


def test_blocked_user_loses_session(env):
    from security_module.module import SessionExpired

    emp = session(env, "employee_test")
    session(env, "admin_test").block_user(uid(env, "employee_test"), "тест блокировки")
    with pytest.raises(SessionExpired):
        emp.contacts()
    session(env, "admin_test").unblock_user(uid(env, "employee_test"))
