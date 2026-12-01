"""Слой доступа к данным.

Единственное место, где выполняются SQL-запросы. Все запросы параметризованы.
Шифрование и расшифрование сообщений и файлов выполняется здесь же,
поэтому остальной код никогда не работает с открытым текстом, хранящимся в БД.
"""

import hashlib
import json
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from security_module.auditfmt import describe, event_name
from security_module.crypto import Cipher
from security_module.db import Database
from security_module.dlp import Rule
from security_module.passwords import hash_password, new_invite_code, verify_password

# Папка со скриптами БД; в собранном .exe файлы распаковываются во временную папку sys._MEIPASS
DB_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent)) / "db"
PAGE = 20  # размер страницы в списках журнала и инцидентов

# Пользователь вместе с ролью и списком прав
USER_SQL = """
    SELECT u.*, r.code AS role, r.name AS role_name,
           COALESCE(array_agg(p.code) FILTER (WHERE p.code IS NOT NULL), '{{}}') AS perms
    FROM users u
    JOIN roles r ON r.id = u.role_id
    LEFT JOIN role_permissions rp ON rp.role_id = r.id
    LEFT JOIN permissions p ON p.id = rp.permission_id
    WHERE {where}
    GROUP BY u.id, r.code, r.name
"""


def now() -> datetime:
    return datetime.now(timezone.utc)


def day_bounds(start: date, end: date) -> tuple[datetime, datetime]:
    """Границы периода в виде моментов времени (конец — начало следующего дня)."""
    s = datetime.combine(start, datetime.min.time()).astimezone()
    e = datetime.combine(end + timedelta(days=1), datetime.min.time()).astimezone()
    return s, e


class Repo:
    def __init__(self, db: Database, cipher: Cipher):
        self.db = db
        self.cipher = cipher

    # ------------------------------------------------------------ инициализация
    def init_db(self, test_passwords: dict[str, str]) -> list[str]:
        """Создаёт таблицы, начальные данные и тестовых пользователей.

        Повторный запуск безопасен: данные сохраняются, а пароли тестовых пользователей
        приводятся к значениям из .env.
        """
        self.db.script((DB_DIR / "schema.sql").read_text(encoding="utf-8"))
        self.db.script((DB_DIR / "seed.sql").read_text(encoding="utf-8"))
        created = []
        test_users = [
            ("admin_test", "Тестовый Администратор", "admin"),
            ("security_test", "Тестовый Специалист ИБ", "security"),
            ("employee_test", "Тестовый Сотрудник", "employee"),
            ("employee2_test", "Второй Тестовый Сотрудник", "employee"),
        ]
        for login, name, role in test_users:
            password = test_passwords.get(login)
            if not password:
                continue
            existing = self.user_by_login(login)
            if existing:
                # пароль тестового пользователя приводится к значению из .env (например, после смены политики)
                if not verify_password(existing["password_hash"], password):
                    self.set_password(existing["id"], hash_password(password))
                    created.append(f"{login} (пароль обновлён)")
                continue
            uid = self.create_user(login, name, role, hash_password(password))
            self.db.execute(
                "INSERT INTO chat_members (chat_id, user_id) SELECT id, $1 FROM chats "
                "WHERE title = 'Общий' ON CONFLICT DO NOTHING",
                uid,
            )
            created.append(login)
        return created

    # ------------------------------------------------------------ аудит
    def audit(self, user_id: int | None, event: str, **details) -> None:
        """Запись события безопасности в журнал (только добавление)."""
        self.db.execute(
            "INSERT INTO audit_log (user_id, event_type, details) VALUES ($1, $2, $3::jsonb)",
            user_id,
            event,
            json.dumps(details, ensure_ascii=False, default=str),
        )

    # ------------------------------------------------------------ настройки
    def settings(self) -> dict[str, str]:
        return {r["key"]: r["value"] for r in self.db.fetch("SELECT key, value FROM security_settings")}

    def setting_int(self, key: str, default: int) -> int:
        try:
            return int(self.db.fetchval("SELECT value FROM security_settings WHERE key = $1", key))
        except (TypeError, ValueError):
            return default

    def settings_full(self) -> list[dict]:
        return self.db.fetch("SELECT * FROM security_settings ORDER BY key")

    def set_setting(self, key: str, value: str, by: int) -> None:
        self.db.execute(
            "UPDATE security_settings SET value = $2, updated_by = $3, updated_at = now() WHERE key = $1",
            key,
            value,
            by,
        )

    # ------------------------------------------------------------ пользователи
    def user_by_login(self, login: str) -> dict | None:
        return self.db.fetchrow(USER_SQL.format(where="lower(u.login) = lower($1)"), login)

    def user_by_id(self, user_id: int) -> dict | None:
        return self.db.fetchrow(USER_SQL.format(where="u.id = $1"), user_id)

    def roles(self) -> list[dict]:
        return self.db.fetch("SELECT * FROM roles ORDER BY id")

    def create_user(self, login: str, full_name: str, role_code: str, password_hash: str) -> int:
        return self.db.fetchval(
            "INSERT INTO users (login, full_name, role_id, password_hash) "
            "VALUES ($1, $2, (SELECT id FROM roles WHERE code = $3), $4) RETURNING id",
            login,
            full_name,
            role_code,
            password_hash,
        )

    def failed_login(self, user_id: int, max_attempts: int, lock_minutes: int) -> tuple[int, datetime | None]:
        """Увеличивает счётчик ошибок; при достижении лимита блокирует вход на время."""
        row = self.db.fetchrow(
            """UPDATE users SET failed_attempts = failed_attempts + 1,
                   locked_until = CASE WHEN failed_attempts + 1 >= $2
                                       THEN now() + make_interval(mins => $3) ELSE locked_until END
               WHERE id = $1 RETURNING failed_attempts, locked_until""",
            user_id,
            max_attempts,
            lock_minutes,
        )
        return row["failed_attempts"], row["locked_until"]

    def reset_attempts(self, user_id: int) -> None:
        self.db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = $1", user_id)

    def log_auth(self, login: str | None, workstation: str, success: bool) -> None:
        self.db.execute(
            "INSERT INTO auth_attempts (login, workstation, success) VALUES ($1, $2, $3)", login, workstation, success
        )

    def set_password(self, user_id: int, password_hash: str) -> None:
        self.db.execute("UPDATE users SET password_hash = $2 WHERE id = $1", user_id, password_hash)

    def set_blocked(self, user_id: int, blocked: bool, reason: str | None) -> None:
        self.db.execute("UPDATE users SET is_blocked = $2, block_reason = $3 WHERE id = $1", user_id, blocked, reason)
        if blocked:
            self.end_session(user_id, "blocked")

    def set_role(self, user_id: int, role_code: str) -> None:
        self.db.execute(
            "UPDATE users SET role_id = (SELECT id FROM roles WHERE code = $2) WHERE id = $1", user_id, role_code
        )

    def active_admins(self) -> int:
        return self.db.fetchval(
            "SELECT count(*) FROM users u JOIN roles r ON r.id = u.role_id WHERE r.code = 'admin' AND NOT u.is_blocked"
        )

    def users_list(self, search: str = "") -> list[dict]:
        """Список пользователей для панели администратора (с поиском по ФИО и логину)."""
        return self.db.fetch(
            """SELECT u.id, u.login, u.full_name, u.is_blocked, u.block_reason, u.created_at, r.code AS role,
                      r.name AS role_name, u.failed_attempts, u.locked_until,
                      COALESCE(u.locked_until > now(), false) AS temp_locked,
                      EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = u.id AND s.ended_at IS NULL) AS online
               FROM users u JOIN roles r ON r.id = u.role_id
               WHERE $1 = '' OR u.full_name ILIKE '%' || $1 || '%' OR u.login ILIKE '%' || $1 || '%'
               ORDER BY u.full_name""",
            search,
        )

    # ------------------------------------------------------------ сессии
    def start_session(self, user_id: int, workstation: str) -> int:
        self.end_session(user_id, "new_login")
        return self.db.fetchval(
            "INSERT INTO sessions (user_id, workstation) VALUES ($1, $2) RETURNING id", user_id, workstation
        )

    def end_session(self, user_id: int, reason: str) -> bool:
        return (
            self.db.execute(
                "UPDATE sessions SET ended_at = now(), end_reason = $2 WHERE user_id = $1 AND ended_at IS NULL",
                user_id,
                reason,
            )
            > 0
        )

    def check_session(self, session_id: int, timeout_min: int, touch: bool = True) -> str:
        """Возвращает 'active', 'expired' (закрыта по таймауту сейчас) или 'closed'.

        touch=False — проверка без продления сессии (фоновое обновление окна не считается активностью).
        """
        row = self.db.fetchrow("SELECT last_activity, ended_at FROM sessions WHERE id = $1", session_id)
        if not row or row["ended_at"] is not None:
            return "closed"
        if now() - row["last_activity"] > timedelta(minutes=timeout_min):
            self.db.execute("UPDATE sessions SET ended_at = now(), end_reason = 'timeout' WHERE id = $1", session_id)
            return "expired"
        if touch:
            self.db.execute("UPDATE sessions SET last_activity = now() WHERE id = $1", session_id)
        return "active"

    # ------------------------------------------------------------ инвайт-коды
    def create_invite(self, role_code: str, by: int, ttl_hours: int) -> str:
        code = new_invite_code()
        self.db.execute(
            "INSERT INTO invite_codes (code, role_id, created_by, expires_at) "
            "VALUES ($1, (SELECT id FROM roles WHERE code = $2), $3, now() + make_interval(hours => $4))",
            code,
            role_code,
            by,
            ttl_hours,
        )
        return code

    def valid_invite(self, code: str) -> dict | None:
        return self.db.fetchrow(
            "SELECT i.*, r.code AS role, r.name AS role_name FROM invite_codes i JOIN roles r ON r.id = i.role_id "
            "WHERE i.code = $1 AND i.used_by IS NULL AND i.expires_at > now()",
            code.strip().upper(),
        )

    def use_invite(self, code: str, user_id: int) -> bool:
        """Помечает код использованным. Условие в WHERE защищает от двойного использования."""
        return (
            self.db.execute(
                "UPDATE invite_codes SET used_by = $2, used_at = now() WHERE code = $1 AND used_by IS NULL",
                code,
                user_id,
            )
            == 1
        )

    def invites(self) -> list[dict]:
        return self.db.fetch(
            """SELECT i.code, r.name AS role_name, i.expires_at, i.used_at, u.full_name AS used_by_name
               FROM invite_codes i JOIN roles r ON r.id = i.role_id LEFT JOIN users u ON u.id = i.used_by
               ORDER BY i.id DESC LIMIT 50"""
        )

    # ------------------------------------------------------------ группы
    def groups(self) -> list[dict]:
        return self.db.fetch(
            "SELECT c.id, c.title, count(m.user_id) AS members FROM chats c "
            "LEFT JOIN chat_members m ON m.chat_id = c.id GROUP BY c.id ORDER BY c.title"
        )

    def group_by_title(self, title: str) -> dict | None:
        return self.db.fetchrow("SELECT * FROM chats WHERE lower(title) = lower($1)", title)

    def create_group(self, title: str, by: int) -> int:
        gid = self.db.fetchval("INSERT INTO chats (title, created_by) VALUES ($1, $2) RETURNING id", title, by)
        self.add_member(gid, by)
        return gid

    def add_member(self, chat_id: int, user_id: int) -> None:
        self.db.execute(
            "INSERT INTO chat_members (chat_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING", chat_id, user_id
        )

    def remove_member(self, chat_id: int, user_id: int) -> None:
        self.db.execute("DELETE FROM chat_members WHERE chat_id = $1 AND user_id = $2", chat_id, user_id)

    def is_member(self, chat_id: int, user_id: int) -> bool:
        return bool(
            self.db.fetchval("SELECT 1 FROM chat_members WHERE chat_id = $1 AND user_id = $2", chat_id, user_id)
        )

    def group_members(self, chat_id: int) -> list[dict]:
        return self.db.fetch(
            "SELECT u.id, u.login, u.full_name FROM chat_members m JOIN users u ON u.id = m.user_id "
            "WHERE m.chat_id = $1 ORDER BY u.full_name",
            chat_id,
        )

    # ------------------------------------------------------------ сообщения и файлы
    def contacts(self, user_id: int) -> list[dict]:
        """Собеседники и группы пользователя с числом непрочитанных сообщений (хранится в БД между сеансами)."""
        return self.db.fetch(
            """SELECT 'u' AS kind, u.id, u.full_name AS title, u.login,
                      (SELECT count(*) FROM messages m
                        WHERE m.sender_id = u.id AND m.recipient_id = $1 AND m.read_at IS NULL) AS unread
               FROM users u WHERE u.id <> $1 AND NOT u.is_blocked
               UNION ALL
               SELECT 'g', c.id, c.title, NULL,
                      (SELECT count(*) FROM messages m
                        WHERE m.chat_id = c.id AND m.sender_id <> $1 AND m.id > cm.last_read_id)
               FROM chats c JOIN chat_members cm ON cm.chat_id = c.id WHERE cm.user_id = $1
               ORDER BY 1 DESC, 3""", user_id)

    def mark_read(self, user_id: int, kind: str, target_id: int) -> None:
        """Отмечает переписку прочитанной: личные — по каждому сообщению, группы — номером последнего."""
        if kind == "u":
            self.db.execute("UPDATE messages SET read_at = now() "
                            "WHERE sender_id = $2 AND recipient_id = $1 AND read_at IS NULL", user_id, target_id)
        else:
            self.db.execute(
                """UPDATE chat_members SET last_read_id = COALESCE((SELECT max(id) FROM messages WHERE chat_id = $2), 0)
                   WHERE chat_id = $2 AND user_id = $1""", user_id, target_id)

    def save_message(
        self, sender_id: int, recipient_id: int | None, chat_id: int | None, text: str, dlp_status: str
    ) -> int:
        ct, nonce = self.cipher.encrypt_text(text)
        return self.db.fetchval(
            "INSERT INTO messages (sender_id, recipient_id, chat_id, ciphertext, nonce, dlp_status) "
            "VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
            sender_id,
            recipient_id,
            chat_id,
            ct,
            nonce,
            dlp_status,
        )

    def save_file(self, message_id: int, name: str, mime: str | None, data: bytes, checked: bool) -> int:
        ct, nonce = self.cipher.encrypt(data, b"file")
        return self.db.fetchval(
            "INSERT INTO files (message_id, file_name, mime_type, size_bytes, sha256, ciphertext, nonce, check_status) "
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
            message_id,
            name,
            mime,
            len(data),
            hashlib.sha256(data).hexdigest(),
            ct,
            nonce,
            "checked" if checked else "unchecked",
        )

    def conversation(self, user_id: int, kind: str, target_id: int, limit: int = 200) -> list[dict]:
        """Переписка с пользователем или в группе (последние limit сообщений по возрастанию времени)."""
        if kind == "u":
            where = "((m.sender_id = $1 AND m.recipient_id = $2) OR (m.sender_id = $2 AND m.recipient_id = $1))"
        else:
            where = "m.chat_id = $2 AND EXISTS (SELECT 1 FROM chat_members x WHERE x.chat_id = $2 AND x.user_id = $1)"
        rows = self.db.fetch(
            f"""SELECT * FROM (
                  SELECT m.id, m.sender_id, m.ciphertext, m.nonce, m.created_at, m.dlp_status, m.read_at,
                         u.full_name AS sender, f.id AS file_id, f.file_name, f.size_bytes, f.check_status
                  FROM messages m JOIN users u ON u.id = m.sender_id LEFT JOIN files f ON f.message_id = m.id
                  WHERE {where} ORDER BY m.id DESC LIMIT $3) t ORDER BY id""",
            user_id,
            target_id,
            limit,
        )
        for r in rows:
            r["text"] = self.cipher.decrypt_text(r.pop("ciphertext"), r.pop("nonce"))
        return rows

    def message_for_user(self, message_id: int, user_id: int) -> dict | None:
        """Сообщение, если у пользователя есть к нему доступ (участник переписки)."""
        return self.db.fetchrow(
            """SELECT m.id, m.sender_id, m.recipient_id, m.chat_id, u.login AS sender_login
               FROM messages m JOIN users u ON u.id = m.sender_id
               WHERE m.id = $1 AND (m.recipient_id = $2 OR m.sender_id = $2 OR
                     m.chat_id IN (SELECT chat_id FROM chat_members WHERE user_id = $2))""",
            message_id,
            user_id,
        )

    def file_data(self, file_id: int, user_id: int) -> tuple[str, bytes] | None:
        """Расшифровывает файл, если пользователь — участник переписки; проверяет SHA-256."""
        row = self.db.fetchrow(
            """SELECT f.* FROM files f JOIN messages m ON m.id = f.message_id
               WHERE f.id = $1 AND (m.recipient_id = $2 OR m.sender_id = $2 OR
                     m.chat_id IN (SELECT chat_id FROM chat_members WHERE user_id = $2))""",
            file_id,
            user_id,
        )
        if not row:
            return None
        data = self.cipher.decrypt(row["ciphertext"], row["nonce"], b"file")
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise ValueError("Контрольная сумма файла не совпадает")
        return row["file_name"], data

    def user_stats(self, user_id: int) -> dict:
        return self.db.fetchrow(
            """SELECT (SELECT count(*) FROM messages WHERE sender_id = $1) AS sent,
                      (SELECT count(*) FROM messages WHERE recipient_id = $1) AS received,
                      (SELECT count(*) FROM files f JOIN messages m ON m.id = f.message_id
                        WHERE m.sender_id = $1) AS files,
                      (SELECT count(*) FROM dlp_violations WHERE user_id = $1) AS violations,
                      (SELECT max(s.started_at) FROM sessions s WHERE s.user_id = $1) AS last_login""",
            user_id,
        )

    def user_sessions(self, user_id: int) -> list[dict]:
        return self.db.fetch(
            "SELECT workstation, started_at, ended_at, end_reason FROM sessions "
            "WHERE user_id = $1 ORDER BY id DESC LIMIT 10",
            user_id,
        )

    # ------------------------------------------------------------ DLP
    def active_rules(self) -> list[Rule]:
        return [
            Rule(r["id"], r["name"], r["category"], r["pattern"], r["is_regex"], r["validator"], r["action"])
            for r in self.db.fetch("SELECT * FROM dlp_rules WHERE is_active ORDER BY id")
        ]

    def rules(self) -> list[dict]:
        return self.db.fetch("SELECT * FROM dlp_rules ORDER BY id")

    def add_rule(self, name, category, pattern, is_regex, action, by) -> int:
        return self.db.fetchval(
            "INSERT INTO dlp_rules (name, category, pattern, is_regex, action, created_by) "
            "VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
            name,
            category,
            pattern,
            is_regex,
            action,
            by,
        )

    def set_rule_active(self, rule_id: int, active: bool) -> None:
        self.db.execute("UPDATE dlp_rules SET is_active = $2 WHERE id = $1", rule_id, active)

    def set_rule_action(self, rule_id: int, action: str) -> None:
        self.db.execute("UPDATE dlp_rules SET action = $2 WHERE id = $1", rule_id, action)

    def add_violation(self, user_id, rule_id, message_id, source, fragment_mask, action,
                      recipient_id=None, chat_id=None, reported_by=None) -> int:
        return self.db.fetchval(
            "INSERT INTO dlp_violations (user_id, rule_id, message_id, source, fragment_mask, action_taken, "
            "recipient_id, chat_id, reported_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
            user_id, rule_id, message_id, source, fragment_mask, action, recipient_id, chat_id, reported_by,
        )

    VIOLATION_SQL = """SELECT v.*, u.full_name, u.login, r.name AS rule_name, r.category,
                              COALESCE(ru.full_name, '#' || c.title) AS target, rp.login AS reporter,
                              i.id AS incident_id, i.status AS incident_status, ia.full_name AS incident_author
                       FROM dlp_violations v JOIN users u ON u.id = v.user_id
                       LEFT JOIN dlp_rules r ON r.id = v.rule_id
                       LEFT JOIN users ru ON ru.id = v.recipient_id
                       LEFT JOIN chats c ON c.id = v.chat_id
                       LEFT JOIN users rp ON rp.id = v.reported_by
                       LEFT JOIN incidents i ON i.violation_id = v.id
                       LEFT JOIN users ia ON ia.id = i.created_by"""

    def violations(self, since_id: int = 0, limit: int = 200) -> list[dict]:
        return self.db.fetch(self.VIOLATION_SQL + " WHERE v.id > $1 ORDER BY v.id DESC LIMIT $2", since_id, limit)

    def search_violations(self, who: str | None, start, end, category: str | None, action: str | None,
                          source: str | None, without_incident: bool, stage: str | None = None,
                          limit: int = 1000) -> list[dict]:
        """Нарушения с фильтрами: сотрудник (логин или часть ФИО), период, категория, действие, источник.

        stage — этап разбора: new — не разобраны (инцидента нет или он новый), in_work — инцидент в работе,
        closed — инцидент закрыт, None — все.
        """
        return self.db.fetch(
            self.VIOLATION_SQL + """
               WHERE ($1::text IS NULL OR u.login ILIKE $1 OR u.full_name ILIKE '%' || $1 || '%')
                 AND v.created_at >= $2::date AND v.created_at < $3::date + 1
                 AND ($4::text IS NULL OR r.category = $4)
                 AND ($5::text IS NULL OR v.action_taken = $5)
                 AND ($6::text IS NULL OR v.source = $6)
                 AND (NOT $7::boolean OR i.id IS NULL)
                 AND ($9::text IS NULL OR ($9 = 'new' AND (i.id IS NULL OR i.status = 'new')) OR i.status = $9)
               ORDER BY v.id DESC LIMIT $8""",
            who, start, end, category, action, source, without_incident, limit, stage,
        )

    def violation_counts(self) -> dict:
        """Сколько нарушений на каждом этапе разбора (для названий вкладок)."""
        return self.db.fetchrow(
            """SELECT count(*) FILTER (WHERE i.id IS NULL OR i.status = 'new') AS new,
                      count(*) FILTER (WHERE i.status = 'in_work') AS in_work,
                      count(*) FILTER (WHERE i.status = 'closed') AS closed
               FROM dlp_violations v LEFT JOIN incidents i ON i.violation_id = v.id""")

    def violators(self, start, end) -> list[dict]:
        """Сводка по сотрудникам за период: сколько нарушений, сколько заблокировано, когда последнее."""
        return self.db.fetch(
            """SELECT u.login, u.full_name, count(*) AS total,
                      count(*) FILTER (WHERE v.action_taken = 'block') AS blocked,
                      count(*) FILTER (WHERE v.source = 'complaint') AS complaints,
                      max(v.created_at) AS last_at
               FROM dlp_violations v JOIN users u ON u.id = v.user_id
               WHERE v.created_at >= $1::date AND v.created_at < $2::date + 1
               GROUP BY u.login, u.full_name ORDER BY total DESC, last_at DESC""",
            start, end,
        )

    def violation(self, violation_id: int) -> dict | None:
        return self.db.fetchrow(
            """SELECT v.*, u.full_name, u.login, r.name AS rule_name, r.category
               FROM dlp_violations v JOIN users u ON u.id = v.user_id LEFT JOIN dlp_rules r ON r.id = v.rule_id
               WHERE v.id = $1""",
            violation_id,
        )

    def max_violation_id(self) -> int:
        return self.db.fetchval("SELECT COALESCE(max(id), 0) FROM dlp_violations")

    # ------------------------------------------------------------ инциденты
    def create_incident(self, title, severity, violation_id, by) -> int:
        return self.db.fetchval(
            "INSERT INTO incidents (title, severity, violation_id, created_by) VALUES ($1, $2, $3, $4) RETURNING id",
            title,
            severity,
            violation_id,
            by,
        )

    def incident_for_violation(self, violation_id: int) -> int | None:
        return self.db.fetchval("SELECT id FROM incidents WHERE violation_id = $1", violation_id)

    def incidents(self, status: str | None = None) -> list[dict]:
        return self.db.fetch(
            """SELECT i.*, u.full_name AS author FROM incidents i LEFT JOIN users u ON u.id = i.created_by
               WHERE $1::text IS NULL OR i.status = $1 ORDER BY i.id DESC LIMIT 500""",
            status,
        )

    def incident(self, incident_id: int) -> dict | None:
        return self.db.fetchrow(
            """SELECT i.*, v.fragment_mask, v.source, u.full_name AS violator, r.name AS rule_name,
                      a.full_name AS author
               FROM incidents i LEFT JOIN dlp_violations v ON v.id = i.violation_id
               LEFT JOIN users u ON u.id = v.user_id LEFT JOIN dlp_rules r ON r.id = v.rule_id
               LEFT JOIN users a ON a.id = i.created_by WHERE i.id = $1""",
            incident_id,
        )

    def set_incident_status(self, incident_id: int, status: str) -> None:
        self.db.execute(
            "UPDATE incidents SET status = $2, closed_at = CASE WHEN $2 = 'closed' THEN now() END WHERE id = $1",
            incident_id,
            status,
        )

    def add_comment(self, incident_id: int, author_id: int, text: str) -> None:
        self.db.execute(
            "INSERT INTO incident_comments (incident_id, author_id, text) VALUES ($1, $2, $3)",
            incident_id,
            author_id,
            text,
        )

    def comments(self, incident_id: int) -> list[dict]:
        return self.db.fetch(
            "SELECT c.*, u.full_name FROM incident_comments c JOIN users u ON u.id = c.author_id "
            "WHERE c.incident_id = $1 ORDER BY c.id",
            incident_id,
        )

    def my_incidents(self, user_id: int) -> list[dict]:
        return self.db.fetch("SELECT * FROM incidents WHERE created_by = $1 ORDER BY id DESC", user_id)

    # ------------------------------------------------------------ журнал аудита
    def audit_page(self, login: str | None, day: date | None, event: str | None, page: int) -> tuple[list[dict], int]:
        where = (
            "($1::text IS NULL OR lower(u.login) = lower($1)) AND ($2::date IS NULL OR a.created_at::date = $2) "
            "AND ($3::text IS NULL OR a.event_type = $3)"
        )
        total = self.db.fetchval(
            f"SELECT count(*) FROM audit_log a LEFT JOIN users u ON u.id = a.user_id WHERE {where}", login, day, event
        )
        rows = self.db.fetch(
            f"""SELECT a.*, u.login FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
                                 WHERE {where} ORDER BY a.id DESC LIMIT $4 OFFSET $5""",
            login,
            day,
            event,
            PAGE,
            page * PAGE,
        )
        return rows, total

    # ------------------------------------------------------------ отчёты
    def report_rows(self, report_type: str, start: date, end: date) -> tuple[list[str], list[list], list[str]]:
        """Возвращает (заголовки, строки, сводка) для отчёта выбранного типа."""
        s, e = day_bounds(start, end)
        if report_type == "violations":
            rows = self.db.fetch(
                """SELECT v.created_at, u.full_name, r.category, r.name, v.source, v.fragment_mask, v.action_taken
                   FROM dlp_violations v JOIN users u ON u.id = v.user_id LEFT JOIN dlp_rules r ON r.id = v.rule_id
                   WHERE v.created_at >= $1 AND v.created_at < $2 ORDER BY v.created_at""",
                s,
                e,
            )
            src = {"text": "Сообщение", "file": "Файл", "complaint": "Жалоба"}
            act = {"block": "Заблокировано", "warn": "Предупреждение", "log": "Записано"}
            return (
                ["Дата", "Сотрудник", "Категория", "Правило", "Источник", "Фрагмент", "Действие"],
                [
                    [
                        r["created_at"],
                        r["full_name"],
                        r["category"] or "Жалоба",
                        r["name"] or "—",
                        src.get(r["source"], r["source"]),
                        r["fragment_mask"],
                        act.get(r["action_taken"]),
                    ]
                    for r in rows
                ],
                [
                    f"Всего нарушений: {len(rows)}",
                    f"Заблокировано отправок: {sum(1 for r in rows if r['action_taken'] == 'block')}",
                ],
            )
        if report_type == "incidents":
            rows = self.db.fetch(
                "SELECT id, created_at, title, severity, status, closed_at FROM incidents "
                "WHERE created_at >= $1 AND created_at < $2 ORDER BY id",
                s,
                e,
            )
            status = {"new": "Новый", "in_work": "В работе", "closed": "Закрыт"}
            severity = {"low": "Низкая", "medium": "Средняя", "high": "Высокая"}
            return (
                ["№", "Создан", "Название", "Критичность", "Статус", "Закрыт"],
                [
                    [r["id"], r["created_at"], r["title"], severity[r["severity"]], status[r["status"]], r["closed_at"]]
                    for r in rows
                ],
                [f"Всего инцидентов: {len(rows)}", f"Не закрыто: {sum(1 for r in rows if r['status'] != 'closed')}"],
            )
        if report_type == "audit":
            rows = self.db.fetch(
                """SELECT a.created_at, COALESCE(u.login, '—') AS login, a.event_type, a.details::text AS details
                   FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
                   WHERE a.created_at >= $1 AND a.created_at < $2 ORDER BY a.id""",
                s,
                e,
            )
            return (
                ["Время", "Пользователь", "Событие", "Подробности"],
                [[r["created_at"], r["login"], event_name(r["event_type"]), describe(r["details"])] for r in rows],
                [f"Всего событий: {len(rows)}"],
            )
        # report_type == "users": активность пользователей за период
        rows = self.db.fetch(
            """SELECT u.login, u.full_name, r.name AS role_name,
                      CASE WHEN u.is_blocked THEN 'Заблокирован' ELSE 'Активен' END AS status,
                      (SELECT count(*) FROM messages m WHERE m.sender_id = u.id
                         AND m.created_at >= $1 AND m.created_at < $2) AS sent,
                      (SELECT count(*) FROM dlp_violations v WHERE v.user_id = u.id
                         AND v.created_at >= $1 AND v.created_at < $2) AS violations,
                      (SELECT count(*) FROM auth_attempts a WHERE lower(a.login) = lower(u.login) AND NOT a.success
                         AND a.created_at >= $1 AND a.created_at < $2) AS failed_logins
               FROM users u JOIN roles r ON r.id = u.role_id ORDER BY u.full_name""",
            s,
            e,
        )
        return (
            ["Логин", "ФИО", "Роль", "Статус", "Отправлено сообщений", "Нарушений", "Ошибок входа"],
            [list(r.values()) for r in rows],
            [f"Пользователей: {len(rows)}", f"Заблокировано: {sum(1 for r in rows if r['status'] == 'Заблокирован')}"],
        )

    def save_report(self, user_id, report_type, fmt, start, end) -> None:
        self.db.execute(
            "INSERT INTO reports (user_id, report_type, file_format, period_from, period_to) "
            "VALUES ($1, $2, $3, $4, $5)",
            user_id,
            report_type,
            fmt,
            start,
            end,
        )

    def violation_stats(self, start: date, end: date) -> tuple[dict, dict]:
        s, e = day_bounds(start, end)
        per_day = self.db.fetch(
            "SELECT created_at::date AS d, count(*) AS n FROM dlp_violations "
            "WHERE created_at >= $1 AND created_at < $2 GROUP BY 1",
            s,
            e,
        )
        per_cat = self.db.fetch(
            "SELECT COALESCE(r.category, 'Жалобы') AS c, count(*) AS n FROM dlp_violations v "
            "LEFT JOIN dlp_rules r ON r.id = v.rule_id WHERE v.created_at >= $1 AND v.created_at < $2 "
            "GROUP BY 1 ORDER BY 2 DESC",
            s,
            e,
        )
        return {r["d"]: r["n"] for r in per_day}, {r["c"]: r["n"] for r in per_cat}

    def dashboard_stats(self, start: datetime, end: datetime, bucket: str) -> dict:
        """Данные панели мониторинга за интервал [start, end): показатели, ряды по времени, распределения.

        bucket — шаг временных рядов: minute, hour, day, week или month.
        """
        if bucket not in ("minute", "hour", "day", "week", "month"):
            raise ValueError("bucket")
        prev_start = start - (end - start)
        # Каждый источник группируется по шагу один раз, затем присоединяется к ряду всех шагов периода
        series_sql = """
            WITH b AS (SELECT generate_series(date_trunc($3, $1::timestamptz),
                                              $2::timestamptz - interval '1 microsecond',
                                              ('1 ' || $3)::interval) AS ts),
                 v AS (SELECT date_trunc($3, created_at) AS ts,
                              count(*) FILTER (WHERE action_taken = 'block') AS block,
                              count(*) FILTER (WHERE action_taken = 'warn') AS warn,
                              count(*) FILTER (WHERE action_taken = 'log') AS log
                       FROM dlp_violations WHERE created_at >= $1 AND created_at < $2 GROUP BY 1),
                 a AS (SELECT date_trunc($3, created_at) AS ts,
                              count(*) FILTER (WHERE success) AS login_ok,
                              count(*) FILTER (WHERE NOT success) AS login_fail
                       FROM auth_attempts WHERE created_at >= $1 AND created_at < $2 GROUP BY 1),
                 m AS (SELECT date_trunc($3, created_at) AS ts, count(*) AS messages
                       FROM messages WHERE created_at >= $1 AND created_at < $2 GROUP BY 1)
            SELECT b.ts, COALESCE(v.block, 0) AS block, COALESCE(v.warn, 0) AS warn, COALESCE(v.log, 0) AS log,
                   COALESCE(a.login_ok, 0) AS login_ok, COALESCE(a.login_fail, 0) AS login_fail,
                   COALESCE(m.messages, 0) AS messages
            FROM b LEFT JOIN v ON v.ts = b.ts LEFT JOIN a ON a.ts = b.ts LEFT JOIN m ON m.ts = b.ts
            ORDER BY b.ts"""
        totals = self.db.fetchrow(
            """SELECT
                 (SELECT count(*) FROM dlp_violations WHERE created_at >= $1 AND created_at < $2) AS violations,
                 (SELECT count(*) FROM dlp_violations WHERE created_at >= $3 AND created_at < $1) AS violations_prev,
                 (SELECT count(*) FROM dlp_violations WHERE action_taken = 'block'
                     AND created_at >= $1 AND created_at < $2) AS blocked,
                 (SELECT count(*) FROM incidents WHERE status <> 'closed') AS incidents_open,
                 (SELECT count(*) FROM auth_attempts WHERE NOT success AND created_at >= $1 AND created_at < $2)
                     AS failed_logins,
                 (SELECT count(*) FROM messages WHERE created_at >= $1 AND created_at < $2) AS messages,
                 (SELECT count(DISTINCT login) FROM auth_attempts WHERE success
                     AND created_at >= $1 AND created_at < $2) AS active_users""",
            start, end, prev_start,
        )
        window = "v.created_at >= $1 AND v.created_at < $2"
        return {
            "totals": totals,
            "series": self.db.fetch(series_sql, start, end, bucket),
            "by_action": self.db.fetch(
                f"SELECT v.action_taken AS name, count(*) AS n FROM dlp_violations v WHERE {window} "
                "GROUP BY 1 ORDER BY 2 DESC", start, end),
            "by_category": self.db.fetch(
                f"""SELECT COALESCE(r.category, 'Жалобы') AS name, count(*) AS n FROM dlp_violations v
                    LEFT JOIN dlp_rules r ON r.id = v.rule_id WHERE {window} GROUP BY 1 ORDER BY 2 DESC""",
                start, end),
            "top_rules": self.db.fetch(
                f"""SELECT COALESCE(r.name, 'Жалоба сотрудника') AS name, count(*) AS n FROM dlp_violations v
                    LEFT JOIN dlp_rules r ON r.id = v.rule_id WHERE {window}
                    GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 7""", start, end),
            "top_users": self.db.fetch(
                f"""SELECT u.full_name AS name, count(*) AS n FROM dlp_violations v JOIN users u ON u.id = v.user_id
                    WHERE {window} GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 7""", start, end),
            "heatmap": self.db.fetch(
                f"""SELECT extract(isodow FROM v.created_at)::int AS dow, extract(hour FROM v.created_at)::int AS hour,
                           count(*) AS n
                    FROM dlp_violations v WHERE {window} GROUP BY 1, 2""", start, end),
        }

    def dashboard(self) -> dict:
        """Сводка для консоли специалиста по ИБ."""
        return self.db.fetchrow(
            """SELECT (SELECT count(*) FROM dlp_violations WHERE created_at > now() - interval '1 day') AS v_day,
                      (SELECT count(*) FROM incidents WHERE status <> 'closed') AS inc_open,
                      (SELECT count(*) FROM auth_attempts WHERE NOT success AND created_at > now() - interval '1 day')
                          AS failed_day,
                      (SELECT count(*) FROM sessions WHERE ended_at IS NULL) AS online"""
        )
