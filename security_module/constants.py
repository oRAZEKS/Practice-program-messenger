"""Справочные значения модуля безопасности: названия ролей, статусов, событий, допустимые настройки."""

AUTHOR = "Лукашов Владислав Васильевич"
APP_NAME = "Защищённый корпоративный мессенджер"
LOGIN_MIN, LOGIN_MAX = 3, 32  # длина логина
# Версия программы (семантическое версионирование: мажорная.минорная.исправление).
# При каждом изменении увеличивается и описывается в CHANGELOG.md.
APP_VERSION = "1.6.4"

ROLE_RU = {"admin": "Администратор", "security": "Специалист по ИБ", "employee": "Сотрудник"}
STATUS_RU = {"new": "Новый", "in_work": "В работе", "closed": "Закрыт"}
SEVERITY_RU = {"low": "Низкая", "medium": "Средняя", "high": "Высокая"}
REPORT_RU = {
    "users": "Пользователи и активность",
    "violations": "Нарушения DLP",
    "incidents": "Инциденты",
    "audit": "Журнал аудита",
}
# Какое право нужно для каждого типа отчёта
REPORT_PERM = {
    "users": "reports.users",
    "violations": "reports.security",
    "incidents": "reports.security",
    "audit": "reports.security",
}
ACTION_RU = {"block": "Блокировать", "warn": "Предупредить", "log": "Только записать"}
SOURCE_RU = {"text": "Сообщение", "file": "Файл", "complaint": "Жалоба"}
CATEGORIES = ["ПДн", "Учётные данные", "Коммерческая тайна", "Служебная информация"]

# Допустимые переходы статусов инцидента: закрытый инцидент не открывается заново
STATUS_MOVES = {"new": {"in_work", "closed"}, "in_work": {"closed"}, "closed": set()}

# Типы инцидентов, о которых может сообщить сотрудник, и их критичность
ALERT_TYPES = {
    "device": ("Утеря или кража компьютера / ноутбука", "high"),
    "phishing": ("Фишинговое / подозрительное сообщение", "medium"),
    "leak": ("Подозрение на утечку информации", "high"),
    "access": ("Посторонний получил доступ к переписке", "high"),
    "other": ("Другое", "low"),
}

# Допустимые значения настроек: (минимум, максимум) для чисел или None для строк
SETTING_LIMITS = {
    "max_login_attempts": (3, 10),
    "lockout_minutes": (1, 1440),
    "session_timeout_min": (5, 480),
    "max_file_mb": (1, 50),
    "notify_security": (0, 1),
    "invite_ttl_hours": (1, 720),
    "min_password_length": (8, 32),
    "forbidden_ext": None,
}

# Названия событий журнала аудита для вывода пользователю
EVENT_RU = {
    "login_success": "Успешный вход",
    "login_failed": "Неверный пароль",
    "login_locked": "Блокировка входа",
    "login_unknown": "Вход с неизвестным логином",
    "logout": "Выход",
    "session_timeout": "Завершение сессии по таймауту",
    "user_registered": "Регистрация",
    "invite_created": "Выдан инвайт-код",
    "invite_invalid": "Неверный инвайт-код",
    "access_denied": "Отказ в доступе",
    "message_sent": "Отправка сообщения",
    "file_sent": "Отправка файла",
    "file_rejected": "Файл отклонён",
    "file_downloaded": "Скачивание файла",
    "file_previewed": "Просмотр изображения в переписке",
    "integrity_error": "Нарушение целостности",
    "dlp_violation": "Нарушение DLP",
    "complaint": "Жалоба",
    "user_blocked": "Блокировка пользователя",
    "user_unblocked": "Разблокировка",
    "session_killed": "Принудительный выход",
    "role_changed": "Смена роли",
    "group_created": "Создана группа",
    "group_member_added": "Добавлен в группу",
    "group_member_removed": "Исключён из группы",
    "setting_changed": "Изменена настройка",
    "dlp_rule_created": "Создано правило",
    "dlp_rule_toggled": "Вкл/выкл правила",
    "dlp_rule_action": "Изменено действие правила",
    "incident_created": "Создан инцидент",
    "incident_status": "Статус инцидента",
    "incident_in_work": "Инцидент взят в работу",
    "incident_closed": "Инцидент закрыт",
    "incident_comment": "Комментарий к инциденту",
    "report_generated": "Сформирован отчёт",
    "password_changed": "Смена пароля",
    "password_change_failed": "Ошибка смены пароля",
    "employee_alert": "Сообщение сотрудника об инциденте",
    "audit_exported": "Выгрузка журнала",
    "violations_viewed": "Просмотр нарушений",
}
