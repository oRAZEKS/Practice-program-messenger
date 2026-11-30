"""Человекочитаемое описание событий журнала аудита (для окна журнала, выгрузки и отчёта).

В журнале подробности хранятся в виде JSON ({"incident": 5, "status": "closed"}); здесь они
превращаются в понятный текст: «инцидент №5 · статус: Закрыт».
"""

import json

from security_module.constants import ACTION_RU, ALERT_TYPES, EVENT_RU, REPORT_RU, ROLE_RU, STATUS_RU

# ключ подробностей → как показать значение
_FORMAT = {
    "incident": lambda v: f"инцидент №{v}",
    "violation": lambda v: f"нарушение №{v}",
    "status": lambda v: f"статус: {STATUS_RU.get(v, v)}",
    "title": lambda v: f"«{v}»",
    "text": lambda v: f"текст: «{v}»",
    "rule": lambda v: f"правило: {v}",
    "action": lambda v: f"действие: {ACTION_RU.get(v, v)}",
    "message": lambda v: f"сообщение №{v}",
    "file": lambda v: f"файл №{v}",
    "name": lambda v: f"файл: {v}",
    "size": lambda v: f"размер: {v} байт",
    "to": lambda v: f"кому: {'группа' if str(v).startswith('g:') else 'пользователь'} №{str(v)[2:]}",
    "target": lambda v: f"пользователь: {v}",
    "role": lambda v: f"роль: {ROLE_RU.get(v, v)}",
    "reason": lambda v: f"причина: {v}",
    "login": lambda v: f"логин: {v}",
    "workstation": lambda v: f"компьютер: {v}",
    "attempt": lambda v: f"попытка {v}",
    "minutes": lambda v: f"на {v} мин",
    "perm": lambda v: f"право: {v}",
    "key": lambda v: f"параметр: {v}",
    "value": lambda v: f"значение: {v}",
    "rows": lambda v: f"строк: {v}",
    "type": lambda v: f"отчёт: {REPORT_RU.get(v, v)}",
    "format": lambda v: f"формат: {v}",
    "period": lambda v: f"период: {v}",
    "who": lambda v: f"сотрудник: {v}" if v else "",
    "start": lambda v: f"с {v}",
    "end": lambda v: f"по {v}",
    "group": lambda v: f"группа №{v}",
    "kind": lambda v: ALERT_TYPES.get(v, (v,))[0],
    "active": lambda v: "включено" if v else "выключено",
}


def event_name(event_type: str) -> str:
    return EVENT_RU.get(event_type, event_type)


def describe(details) -> str:
    """Подробности события одной строкой."""
    if isinstance(details, str):
        try:
            details = json.loads(details)
        except ValueError:
            return details
    parts = []
    order = list(_FORMAT)  # порядок как в _FORMAT: сначала инцидент, затем название, статус…
    items = sorted((details or {}).items(), key=lambda kv: order.index(kv[0]) if kv[0] in order else len(order))
    for key, value in items:
        fmt = _FORMAT.get(key)
        text = fmt(value) if fmt else f"{key}: {value}"
        if text:
            parts.append(text)
    return " · ".join(parts)
