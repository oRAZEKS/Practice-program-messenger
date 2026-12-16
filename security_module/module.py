"""Модуль безопасности системы обмена сообщениями — единая точка входа (фасад).

Мессенджер (интерфейс) не обращается к БД напрямую: каждое действие пользователя проходит
через методы этого класса. Модуль:
    • аутентифицирует пользователя и ведёт сессию (таймаут бездействия, блокировка после ошибок);
    • проверяет право роли перед каждым действием (ролевая модель доступа);
    • проверяет содержимое сообщений и файлов (DLP) до их сохранения и доставки;
    • шифрует переписку при сохранении;
    • записывает события безопасности в журнал аудита.
"""

import mimetypes
import platform
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from security_module import dlp
from security_module.auditfmt import describe, event_name
from security_module.charts import violations_chart
from security_module.constants import (
    ALERT_TYPES,
    LOGIN_MAX,
    LOGIN_MIN,
    REPORT_PERM,
    REPORT_RU,
    ROLE_RU,
    SETTING_LIMITS,
    STATUS_MOVES,
)
from security_module.extract import PREVIEW_MAX_BYTES, check_file, is_image_name
from security_module.passwords import hash_password, password_problem, verify_password
from security_module.repo import Repo
from security_module.reports import build_docx, build_xlsx


class SecurityError(Exception):
    """Базовая ошибка модуля: текст исключения показывается пользователю."""


class AuthError(SecurityError):
    pass


class AccessDenied(SecurityError):
    pass


class SessionExpired(SecurityError):
    pass


class ValidationError(SecurityError):
    pass


# Символы разметки запрещены в названиях, которые показываются в заголовках и уведомлениях:
# так строка «<img src=...>» не будет истолкована окном Qt как HTML (аналог XSS в веб-приложениях)
MARKUP_CHARS = set("<>")

# Шаги графиков панели «Статистика» и их длина в секундах (месяц — в среднем)
BUCKET_SECONDS = {"minute": 60, "hour": 3600, "day": 86400, "week": 7 * 86400, "month": 30.44 * 86400}
MAX_POINTS = 1500


@dataclass
class SendResult:
    """Результат попытки отправки: sent — отправлено, blocked — запрещено, warn — нужно подтверждение."""

    status: str
    message_id: int | None = None
    reason: str = ""
    findings: list = field(default_factory=list)

    @property
    def rule_names(self) -> str:
        return ", ".join(sorted({f.rule.name for f in self.findings}))


class SecurityModule:
    def __init__(self, repo: Repo):
        self.repo = repo
        self.user: dict | None = None
        self.session_id: int | None = None
        self.workstation = platform.node() or "unknown"  # имя компьютера для журнала
        self.previewed: set[int] = set()  # картинки, просмотр которых уже записан в журнал за этот сеанс

    # ================================================================== аутентификация и сессия
    def login(self, login: str, password: str) -> dict:
        """Вход по логину и паролю с блокировкой после N неудачных попыток."""
        login = login.strip()
        user = self.repo.user_by_login(login)
        if not user:
            self.repo.log_auth(login[:64], self.workstation, False)
            self.repo.audit(None, "login_unknown", login=login[:64], workstation=self.workstation)
            raise AuthError("Неверный логин или пароль")  # не раскрываем, что именно неверно
        if user["is_blocked"]:
            raise AuthError("Учётная запись заблокирована. Обратитесь к администратору.")
        if user["locked_until"] and user["locked_until"] > datetime.now(timezone.utc):
            until = user["locked_until"].astimezone().strftime("%H:%M")
            raise AuthError(f"Вход временно заблокирован до {until} из-за неудачных попыток")
        if not verify_password(user["password_hash"], password):
            max_att = self.repo.setting_int("max_login_attempts", 5)
            lock_min = self.repo.setting_int("lockout_minutes", 15)
            attempts, _ = self.repo.failed_login(user["id"], max_att, lock_min)
            self.repo.log_auth(user["login"], self.workstation, False)
            self.repo.audit(user["id"], "login_failed", attempt=attempts, workstation=self.workstation)
            if attempts >= max_att:
                self.repo.audit(user["id"], "login_locked", minutes=lock_min)
                raise AuthError(f"Превышено число попыток. Вход заблокирован на {lock_min} мин.")
            raise AuthError(f"Неверный логин или пароль. Осталось попыток: {max_att - attempts}")
        self.repo.reset_attempts(user["id"])
        self.session_id = self.repo.start_session(user["id"], self.workstation)
        self.repo.log_auth(user["login"], self.workstation, True)
        self.previewed.clear()
        self.repo.audit(user["id"], "login_success", workstation=self.workstation)
        self.user = self.repo.user_by_id(user["id"])
        return self.user

    def register(self, code: str, full_name: str, login: str, password: str, password2: str) -> dict:
        """Регистрация по одноразовому инвайт-коду, выданному администратором."""
        invite = self.repo.valid_invite(code)
        if not invite:
            self.repo.audit(None, "invite_invalid", workstation=self.workstation)
            raise ValidationError("Инвайт-код недействителен: он уже использован, истёк или введён с ошибкой")
        name = " ".join(full_name.split())
        if len(name.split()) < 2 or not all(p.replace("-", "").isalpha() for p in name.split()):
            raise ValidationError("Введите ФИО полностью, только буквами")
        login = login.strip()
        if not (
            LOGIN_MIN <= len(login) <= LOGIN_MAX
            and login[0].isascii()
            and login[0].isalpha()
            and all(c.isascii() and (c.isalnum() or c in "_.") for c in login)
        ):
            raise ValidationError(f"Логин: от {LOGIN_MIN} до {LOGIN_MAX} символов — латиница, цифры, «_» или «.», "
                                  "начинается с буквы")
        if self.repo.user_by_login(login):
            raise ValidationError("Такой логин уже занят")
        problem = password_problem(password, self.repo.setting_int("min_password_length", 8))
        if problem:
            raise ValidationError(problem)
        if password != password2:
            raise ValidationError("Пароли не совпадают")
        uid = self.repo.create_user(login, name, invite["role"], hash_password(password))
        if not self.repo.use_invite(invite["code"], uid):
            raise ValidationError("Код уже использован")
        self.repo.audit(uid, "user_registered", login=login, role=invite["role"])
        return self.login(login, password)

    def password_min_length(self) -> int:
        """Минимальная длина пароля из настроек безопасности (для подсказки на формах; вход не требуется)."""
        return self.repo.setting_int("min_password_length", 8)

    def logout(self, reason: str = "logout") -> None:
        if self.user:
            self.repo.end_session(self.user["id"], reason)
            self.repo.audit(self.user["id"], "logout")
        self.user, self.session_id = None, None
        self.previewed.clear()

    def ensure_session(self, touch: bool = True) -> None:
        """Проверяет, что сессия активна (не истекла, не завершена администратором, пользователь не заблокирован).

        touch=False используется фоновым обновлением окон: оно не продлевает сессию.
        """
        if not self.user or not self.session_id:
            raise SessionExpired("Выполните вход")
        state = self.repo.check_session(self.session_id, self.repo.setting_int("session_timeout_min", 30), touch)
        if state != "active":
            if state == "expired":
                self.repo.audit(self.user["id"], "session_timeout")
            self.user, self.session_id = None, None
            raise SessionExpired("Сессия завершена" + (" по таймауту бездействия" if state == "expired" else ""))
        fresh = self.repo.user_by_id(self.user["id"])
        if not fresh or fresh["is_blocked"]:
            self.user, self.session_id = None, None
            raise SessionExpired("Учётная запись заблокирована")
        self.user = fresh  # права могли измениться администратором

    def has(self, perm: str) -> bool:
        return bool(self.user) and perm in self.user["perms"]

    def require(self, perm: str, action: str = "", touch: bool = True) -> dict:
        """Проверка права роли перед каждым действием. Отказ записывается в журнал аудита."""
        self.ensure_session(touch)
        if perm not in self.user["perms"]:
            self.repo.audit(self.user["id"], "access_denied", perm=perm, action=action)
            raise AccessDenied("Недостаточно прав для этого действия")
        return self.user

    @property
    def role(self) -> str:
        return self.user["role"] if self.user else ""

    # ================================================================== личный кабинет
    def profile(self) -> dict:
        user = self.require("profile.view")
        return {
            "user": user,
            "stats": self.repo.user_stats(user["id"]),
            "sessions": self.repo.user_sessions(user["id"]),
        }

    def change_password(self, old: str, new: str, new2: str) -> None:
        user = self.require("profile.view")
        if not verify_password(user["password_hash"], old):
            self.repo.audit(user["id"], "password_change_failed")
            raise ValidationError("Текущий пароль введён неверно")
        problem = password_problem(new, self.repo.setting_int("min_password_length", 8))
        if problem:
            raise ValidationError(problem)
        if new != new2:
            raise ValidationError("Новые пароли не совпадают")
        if new == old:
            raise ValidationError("Новый пароль должен отличаться от текущего")
        self.repo.set_password(user["id"], hash_password(new))
        self.repo.audit(user["id"], "password_changed")

    # ================================================================== обмен сообщениями
    def contacts(self, touch: bool = True) -> list[dict]:
        user = self.require("msg.read", touch=touch)
        return self.repo.contacts(user["id"])

    def conversation(self, kind: str, target_id: int, touch: bool = True) -> list[dict]:
        user = self.require("msg.read", touch=touch)
        if kind == "g" and not self.repo.is_member(target_id, user["id"]):
            raise AccessDenied("Вы не состоите в этой группе")
        rows = self.repo.conversation(user["id"], kind, target_id)
        self.repo.mark_read(user["id"], kind, target_id)  # переписка открыта на экране — сообщения прочитаны
        return rows

    def _check_target(self, kind: str, target_id: int) -> None:
        if kind == "g":
            if not self.repo.is_member(target_id, self.user["id"]):
                raise AccessDenied("Вы не состоите в этой группе")
            return
        target = self.repo.user_by_id(target_id)
        if not target:
            raise ValidationError("Получатель не найден")
        if target["is_blocked"]:
            raise ValidationError("Получатель заблокирован, сообщение не может быть доставлено")
        if target_id == self.user["id"]:
            raise ValidationError("Нельзя отправить сообщение самому себе")

    def _register_findings(self, findings, message_id, source, action, kind: str, target_id: int) -> None:
        """Каждое срабатывание правила — запись о нарушении: кто, кому/в какую группу, что, какое действие."""
        recipient, chat = (target_id, None) if kind == "u" else (None, target_id)
        for f in findings:
            vid = self.repo.add_violation(self.user["id"], f.rule.id, message_id, source, f.masked, action,
                                          recipient, chat)
            self.repo.audit(self.user["id"], "dlp_violation", violation=vid, rule=f.rule.name, action=action)

    def send_text(self, kind: str, target_id: int, text: str, confirmed: bool = False) -> SendResult:
        """Отправка текста: DLP-проверка → действие по правилу → шифрование и сохранение."""
        user = self.require("msg.send")
        self._check_target(kind, target_id)
        text = text.strip()
        if not text:
            raise ValidationError("Сообщение пустое")
        if len(text) > 4000:
            raise ValidationError("Сообщение длиннее 4000 символов — отправьте его файлом")
        findings = dlp.scan(text, self.repo.active_rules())
        action = dlp.strongest_action(findings)
        if action == "block":
            self._register_findings(findings, None, "text", "block", kind, target_id)
            return SendResult(
                "blocked",
                findings=findings,
                reason="Обнаружены сведения ограниченного доступа. Сообщение не отправлено, отдел ИБ уведомлён.",
            )
        if action == "warn" and not confirmed:
            return SendResult("warn", findings=findings)  # интерфейс запросит подтверждение
        msg_id = self.repo.save_message(
            user["id"],
            target_id if kind == "u" else None,
            target_id if kind == "g" else None,
            text,
            "warned" if action == "warn" else "clean",
        )
        if findings:
            self._register_findings(findings, msg_id, "text", action, kind, target_id)
        self.repo.audit(user["id"], "message_sent", message=msg_id, to=f"{kind}:{target_id}")
        return SendResult("sent", message_id=msg_id, findings=findings)

    def send_file(self, kind: str, target_id: int, path: str, confirmed: bool = False) -> SendResult:
        """Отправка файла: тип, размер, архив с паролем, DLP-проверка содержимого, шифрование."""
        user = self.require("msg.send")
        self._check_target(kind, target_id)
        file = Path(path)
        max_mb = self.repo.setting_int("max_file_mb", 20)
        if file.stat().st_size > max_mb * 1024 * 1024:  # размер проверяется до чтения файла
            raise ValidationError(f"Размер файла превышает {max_mb} МБ")
        data = file.read_bytes()
        forbidden = [e.strip().lower() for e in self.repo.settings().get("forbidden_ext", "").split(",") if e.strip()]
        result = check_file(file.name, data, max_mb, forbidden)
        if not result.allowed:
            self.repo.audit(user["id"], "file_rejected", name=file.name, reason=result.reason)
            return SendResult("blocked", reason=result.reason)
        findings = dlp.scan(result.text, self.repo.active_rules())
        action = dlp.strongest_action(findings)
        if not result.checked and action != "block":
            action = "warn"  # повреждённый файл отправляется только с подтверждением
        if action == "block":
            self._register_findings(findings, None, "file", "block", kind, target_id)
            return SendResult(
                "blocked",
                findings=findings,
                reason="В файле обнаружены сведения ограниченного доступа. Отдел ИБ уведомлён.",
            )
        if action == "warn" and not confirmed:
            reason = "" if result.checked else "Не удалось прочитать содержимое файла."
            return SendResult("warn", findings=findings, reason=reason)
        msg_id = self.repo.save_message(
            user["id"],
            target_id if kind == "u" else None,
            target_id if kind == "g" else None,
            f"[Файл] {file.name}",
            "warned" if action == "warn" else "clean",
        )
        self.repo.save_file(msg_id, file.name, mimetypes.guess_type(file.name)[0], data, result.checked)
        if findings:
            self._register_findings(findings, msg_id, "file", action, kind, target_id)
        self.repo.audit(user["id"], "file_sent", message=msg_id, name=file.name, size=len(data))
        return SendResult("sent", message_id=msg_id, findings=findings)

    def download_file(self, file_id: int) -> tuple[str, bytes]:
        user = self.require("msg.read")
        try:
            res = self.repo.file_data(file_id, user["id"])
        except ValueError:
            self.repo.audit(user["id"], "integrity_error", file=file_id)
            raise SecurityError("Нарушена целостность файла: он был изменён в хранилище")
        if not res:
            raise AccessDenied("Файл недоступен")
        self.repo.audit(user["id"], "file_downloaded", file=file_id)
        return res

    def preview_image(self, file_id: int, name: str, size: int) -> bytes | None:
        """Содержимое картинки для миниатюры в переписке (None — не картинка или слишком большая).

        Те же проверки, что при скачивании: право msg.read, участие в переписке, контрольная сумма.
        Фоновое обновление окна сессию не продлевает; в журнал пишется первый просмотр файла за сеанс.
        """
        if not is_image_name(name) or size > PREVIEW_MAX_BYTES:
            return None
        user = self.require("msg.read", touch=False)
        try:
            res = self.repo.file_data(file_id, user["id"])
        except ValueError:
            self.repo.audit(user["id"], "integrity_error", file=file_id)
            raise SecurityError("Нарушена целостность файла: он был изменён в хранилище")
        if not res:
            raise AccessDenied("Файл недоступен")
        if file_id not in self.previewed:
            self.previewed.add(file_id)
            self.repo.audit(user["id"], "file_previewed", file=file_id)
        return res[1]

    def complain(self, message_id: int) -> int:
        """Жалоба сотрудника на подозрительное сообщение (фиксируется как нарушение отправителя)."""
        user = self.require("complaint.create")
        msg = self.repo.message_for_user(message_id, user["id"])
        if not msg:
            raise AccessDenied("Сообщение недоступно")
        if msg["sender_id"] == user["id"]:
            raise ValidationError("Нельзя пожаловаться на собственное сообщение")
        vid = self.repo.add_violation(
            msg["sender_id"], None, msg["id"], "complaint", f"Жалоба от {user['login']}", "log",
            msg["recipient_id"], msg["chat_id"], user["id"],
        )
        self.repo.audit(user["id"], "complaint", message=msg["id"], violation=vid)
        return vid

    def report_incident(self, kind: str, description: str) -> int:
        """Сотрудник сообщает об инциденте ИБ: создаётся инцидент для отдела ИБ."""
        user = self.require("complaint.create")
        if kind not in ALERT_TYPES:
            raise ValidationError("Выберите тип инцидента")
        description = description.strip()
        if len(description) < 10:
            raise ValidationError("Опишите ситуацию подробнее (не менее 10 символов)")
        name, severity = ALERT_TYPES[kind]
        iid = self.repo.create_incident(f"{name}: {user['full_name']}"[:200], severity, None, user["id"])
        self.repo.add_comment(iid, user["id"], description[:1000])
        self.repo.audit(user["id"], "employee_alert", incident=iid, kind=kind)
        return iid

    def my_incidents(self) -> list[dict]:
        user = self.require("complaint.create")
        return self.repo.my_incidents(user["id"])

    # ================================================================== администрирование
    def users(self, search: str = "", touch: bool = True) -> list[dict]:
        """Пользователи с состоянием: заблокирован администратором, временно заблокирован после неудачных
        попыток входа (до какого времени и сколько попыток) или активен."""
        self.require("users.manage", touch=touch)
        return self.repo.users_list(search.strip())

    def create_invite(self, role: str) -> str:
        user = self.require("users.manage")
        if role not in ROLE_RU:
            raise ValidationError("Неизвестная роль")
        code = self.repo.create_invite(role, user["id"], self.repo.setting_int("invite_ttl_hours", 72))
        self.repo.audit(user["id"], "invite_created", role=role)
        return code

    def invites(self) -> list[dict]:
        self.require("users.manage")
        return self.repo.invites()

    def block_user(self, user_id: int, reason: str) -> None:
        user = self.require("users.manage")
        target = self.repo.user_by_id(user_id)
        if not target:
            raise ValidationError("Пользователь не найден")
        if not reason.strip():
            raise ValidationError("Укажите причину блокировки")
        if target["id"] == user["id"]:
            raise ValidationError("Нельзя заблокировать самого себя")
        if target["role"] == "admin" and self.repo.active_admins() <= 1:
            raise ValidationError("Нельзя заблокировать последнего администратора")
        self.repo.set_blocked(target["id"], True, reason.strip()[:255])
        self.repo.audit(user["id"], "user_blocked", target=target["login"], reason=reason.strip())

    def unblock_user(self, user_id: int) -> None:
        user = self.require("users.manage")
        target = self.repo.user_by_id(user_id)
        self.repo.set_blocked(user_id, False, None)
        self.repo.reset_attempts(user_id)
        self.repo.audit(user["id"], "user_unblocked", target=target["login"] if target else user_id)

    def set_role(self, user_id: int, role: str) -> None:
        user = self.require("users.manage")
        target = self.repo.user_by_id(user_id)
        if not target or role not in ROLE_RU:
            raise ValidationError("Неверные данные")
        if target["role"] == "admin" and role != "admin" and self.repo.active_admins() <= 1:
            raise ValidationError("Нельзя снять роль с последнего администратора")
        self.repo.set_role(user_id, role)
        self.repo.end_session(user_id, "role_changed")  # новые права применятся при следующем входе
        self.repo.audit(user["id"], "role_changed", target=target["login"], role=role)

    def kill_session(self, user_id: int) -> bool:
        user = self.require("users.manage")
        ended = self.repo.end_session(user_id, "admin")
        target = self.repo.user_by_id(user_id)
        self.repo.audit(user["id"], "session_killed", target=target["login"] if target else user_id)
        return ended

    def groups(self) -> list[dict]:
        self.require("groups.manage")
        return self.repo.groups()

    def create_group(self, title: str) -> int:
        user = self.require("groups.manage")
        title = title.strip().lstrip("#")
        if not title or len(title) > 100:
            raise ValidationError("Название группы: от 1 до 100 символов")
        if MARKUP_CHARS & set(title):
            raise ValidationError("Название группы не может содержать символы < и >")
        if self.repo.group_by_title(title):
            raise ValidationError("Группа с таким названием уже существует")
        gid = self.repo.create_group(title, user["id"])
        self.repo.audit(user["id"], "group_created", title=title)
        return gid

    def group_members(self, group_id: int) -> list[dict]:
        self.require("groups.manage")
        return self.repo.group_members(group_id)

    def add_member(self, group_id: int, login: str) -> None:
        user = self.require("groups.manage")
        target = self.repo.user_by_login(login.strip())
        if not target:
            raise ValidationError("Пользователь не найден")
        if self.repo.is_member(group_id, target["id"]):
            raise ValidationError(f"{target['full_name']} уже состоит в этой группе")
        self.repo.add_member(group_id, target["id"])
        self.repo.audit(user["id"], "group_member_added", group=group_id, target=target["login"])

    def remove_member(self, group_id: int, user_id: int) -> None:
        user = self.require("groups.manage")
        self.repo.remove_member(group_id, user_id)
        self.repo.audit(user["id"], "group_member_removed", group=group_id, target=user_id)

    def settings(self) -> list[dict]:
        self.require("settings.manage")
        return self.repo.settings_full()

    def set_setting(self, key: str, value: str) -> None:
        user = self.require("settings.manage")
        if key not in SETTING_LIMITS:
            raise ValidationError("Неизвестный параметр")
        value = value.strip()
        limits = SETTING_LIMITS[key]
        if limits:
            if not value.isdigit() or not limits[0] <= int(value) <= limits[1]:
                raise ValidationError(f"Допустимо целое число от {limits[0]} до {limits[1]}")
        else:
            items = [e.strip().lower() for e in value.split(",") if e.strip()]
            if not items or not all(e.startswith(".") and e[1:].isalnum() for e in items):
                raise ValidationError("Укажите расширения через запятую, каждое начинается с точки")
            value = ",".join(items)
        self.repo.set_setting(key, value, user["id"])
        self.repo.audit(user["id"], "setting_changed", key=key, value=value)

    # ================================================================== функции специалиста по ИБ
    def rules(self) -> list[dict]:
        self.require("dlp.manage")
        return self.repo.rules()

    def add_rule(self, name: str, category: str, pattern: str, is_regex: bool, action: str) -> int:
        user = self.require("dlp.manage")
        if not name.strip() or len(name) > 100:
            raise ValidationError("Название правила: от 1 до 100 символов")
        if MARKUP_CHARS & set(name):
            raise ValidationError("Название правила не может содержать символы < и >")
        error = dlp.validate_pattern(pattern, is_regex)
        if error:
            raise ValidationError(error)
        if action not in dlp.ACTION_NAMES:
            raise ValidationError("Выберите действие")
        rid = self.repo.add_rule(name.strip(), category, pattern.strip(), is_regex, action, user["id"])
        self.repo.audit(user["id"], "dlp_rule_created", rule=rid, name=name.strip())
        return rid

    def set_rule_active(self, rule_id: int, active: bool) -> None:
        user = self.require("dlp.manage")
        self.repo.set_rule_active(rule_id, active)
        self.repo.audit(user["id"], "dlp_rule_toggled", rule=rule_id, active=active)

    def set_rule_action(self, rule_id: int, action: str) -> None:
        user = self.require("dlp.manage")
        self.repo.set_rule_action(rule_id, action)
        self.repo.audit(user["id"], "dlp_rule_action", rule=rule_id, action=action)

    def check_text(self, text: str) -> list:
        """Проверка произвольного текста активными правилами (отладка правил)."""
        self.require("dlp.manage")
        return dlp.scan(text, self.repo.active_rules())

    def violations(self, since_id: int = 0, touch: bool = True) -> list[dict]:
        self.require("audit.view", touch=touch)
        return self.repo.violations(since_id)

    def search_violations(self, who: str = "", start: date | None = None, end: date | None = None,
                          category: str = "", action: str = "", source: str = "",
                          without_incident: bool = False, stage: str = "") -> list[dict]:
        """Страница «Нарушения»: поиск с фильтрами для разбора, кто и что нарушил.

        stage: "" — все, new — новые (не разобраны), in_work — в работе, closed — закрытые.
        """
        user = self.require("audit.view")
        if stage not in ("", "new", "in_work", "closed"):
            raise ValidationError("Неизвестный этап разбора нарушения")
        end = end or date.today()
        start = start or end - timedelta(days=30)
        if start > end:
            raise ValidationError("Начало периода позже окончания")
        rows = self.repo.search_violations(who.strip() or None, start, end, category or None, action or None,
                                           source or None, without_incident, stage or None)
        self.repo.audit(user["id"], "violations_viewed", who=who.strip(), start=str(start), end=str(end))
        return rows

    def violation_counts(self, touch: bool = True) -> dict:
        self.require("audit.view", touch=touch)
        return self.repo.violation_counts()

    def violators(self, start: date, end: date) -> list[dict]:
        self.require("audit.view")
        return self.repo.violators(start, end)

    def last_violation_id(self) -> int:
        return self.repo.max_violation_id()

    def incident_from_violation(self, violation_id: int) -> int:
        user = self.require("incidents.manage")
        existing = self.repo.incident_for_violation(violation_id)
        if existing:
            return existing
        v = self.repo.violation(violation_id)
        if not v:
            raise ValidationError("Нарушение не найдено")
        severity = {"block": "high", "warn": "medium"}.get(v["action_taken"], "low")
        iid = self.repo.create_incident(
            f"{v['rule_name'] or 'Жалоба'}: {v['full_name']}"[:200], severity, v["id"], user["id"]
        )
        self.repo.audit(user["id"], "incident_created", incident=iid, violation=v["id"])
        return iid

    def incidents(self, status: str | None = None) -> list[dict]:
        self.require("incidents.manage")
        return self.repo.incidents(status)

    def incident(self, incident_id: int) -> tuple[dict, list[dict]]:
        self.require("incidents.manage")
        return self.repo.incident(incident_id), self.repo.comments(incident_id)

    def set_incident_status(self, incident_id: int, status: str) -> None:
        user = self.require("incidents.manage")
        current = self.repo.incident(incident_id)
        if status not in STATUS_MOVES.get(current["status"], set()):
            raise ValidationError("Недопустимый переход статуса: закрытый инцидент нельзя открыть заново")
        self.repo.set_incident_status(incident_id, status)
        event = {"in_work": "incident_in_work", "closed": "incident_closed"}.get(status, "incident_status")
        self.repo.audit(user["id"], event, incident=incident_id, title=current["title"], status=status)

    def add_comment(self, incident_id: int, text: str) -> None:
        user = self.require("incidents.manage")
        if not text.strip():
            raise ValidationError("Комментарий пустой")
        self.repo.add_comment(incident_id, user["id"], text.strip()[:1000])
        preview = text.strip().replace("\n", " ")
        preview = preview if len(preview) <= 120 else preview[:117] + "…"
        self.repo.audit(user["id"], "incident_comment", incident=incident_id, text=preview)

    def audit_page(self, login: str | None, day: date | None, event: str | None, page: int):
        self.require("audit.view")
        return self.repo.audit_page(login or None, day, event or None, page)

    def dashboard(self) -> dict:
        self.require("audit.view")
        return self.repo.dashboard()

    def dashboard_stats(self, start: datetime, end: datetime, touch: bool = True, bucket: str = "auto") -> dict:
        """Панель мониторинга «Статистика».

        bucket — шаг временных рядов: minute / hour / day / week / month или auto (по длине периода:
        до 3 часов — минута, до 2 суток — час, до 4 месяцев — день, больше — месяц).
        """
        self.require("audit.view", touch=touch)
        span = end - start
        if span <= timedelta(0):
            raise ValidationError("Начало периода должно быть раньше окончания")
        if span > timedelta(days=3 * 366):
            raise ValidationError("Период не может быть длиннее трёх лет")
        if bucket == "auto":
            bucket = ("minute" if span <= timedelta(hours=3) else "hour" if span <= timedelta(days=2)
                      else "day" if span <= timedelta(days=120) else "month")
        if bucket not in BUCKET_SECONDS:
            raise ValidationError("Неизвестный шаг графика")
        points = span.total_seconds() / BUCKET_SECONDS[bucket]
        if points > MAX_POINTS:
            raise ValidationError(
                f"Слишком мелкий шаг: за этот период получится около {int(points)} точек (не больше {MAX_POINTS}). "
                "Выберите шаг крупнее или период короче.")
        data = self.repo.dashboard_stats(start, end, bucket)
        data.update(start=start, end=end, bucket=bucket)
        return data

    def stats_chart(self, start: date, end: date) -> tuple[bytes, int]:
        self.require("audit.view")
        per_day, per_cat = self.repo.violation_stats(start, end)
        return violations_chart(start, end, per_day, per_cat), sum(per_day.values())

    # ================================================================== отчёты
    def allowed_reports(self) -> list[str]:
        return [t for t, perm in REPORT_PERM.items() if self.has(perm)]

    def build_report(self, report_type: str, start: date, end: date, fmt: str) -> tuple[str, bytes]:
        user = self.require(REPORT_PERM.get(report_type, "reports.security"), f"report:{report_type}")
        if start > end:
            raise ValidationError("Дата начала больше даты окончания")
        if fmt not in ("docx", "xlsx"):
            raise ValidationError("Формат файла: docx или xlsx")
        headers, rows, summary = self.repo.report_rows(report_type, start, end)
        builder = build_docx if fmt == "docx" else build_xlsx
        data = builder(f"Отчёт: {REPORT_RU[report_type]}", (start, end), headers, rows, summary)
        self.repo.save_report(user["id"], report_type, fmt, start, end)
        self.repo.audit(user["id"], "report_generated", type=report_type, format=fmt, period=f"{start}..{end}")
        return f"report_{report_type}_{start:%Y%m%d}_{end:%Y%m%d}.{fmt}", data

    def export_audit(self, login: str | None, day: date | None, event: str | None) -> bytes:
        """Выгрузка отфильтрованного журнала в .xlsx (до 10 000 записей)."""
        user = self.require("audit.view")
        all_rows: list[dict] = []
        page = 0
        while len(all_rows) < 10_000:
            chunk, total = self.repo.audit_page(login or None, day, event or None, page)
            all_rows += chunk
            if not chunk or len(all_rows) >= total:
                break
            page += 1
        data = build_xlsx(
            "Журнал аудита",
            (day or date.today(), day or date.today()),
            ["Время", "Пользователь", "Событие", "Подробности"],
            [[r["created_at"], r["login"] or "—", event_name(r["event_type"]), describe(r["details"])]
             for r in all_rows],
            [f"Записей: {len(all_rows)}"],
        )
        self.repo.audit(user["id"], "audit_exported", rows=len(all_rows))
        return data
