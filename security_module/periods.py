"""Разбор строки периода («7д», «месяц», «01.11.2026-30.11.2026») для отчётов и журнала."""

from datetime import date, datetime, timedelta


class PeriodError(ValueError):
    pass


def parse_period(value: str | None, today: date | None = None) -> tuple[date, date]:
    """Поддерживаемые форматы:
    7д / 30д        — последние N дней;
    неделя / месяц  — последние 7 / 30 дней;
    2026-11-01:2026-11-30 или 01.11.2026-30.11.2026 — явный интервал.
    """
    today = today or date.today()
    if not value:
        return today - timedelta(days=6), today
    v = value.strip().lower()
    if v in ("неделя", "week"):
        v = "7д"
    if v in ("месяц", "month"):
        v = "30д"
    if v.endswith(("д", "d")) and v[:-1].isdigit():
        days = int(v[:-1])
        if not 1 <= days <= 366:
            raise PeriodError("Период должен быть от 1 до 366 дней")
        return today - timedelta(days=days - 1), today
    for sep in (":", "-", "—"):
        if v.count(sep) == 1 or (sep == "-" and "." in v and v.count("-") == 1):
            left, right = v.split(sep)
            start, end = parse_date(left), parse_date(right)
            if start > end:
                raise PeriodError("Дата начала больше даты окончания")
            return start, end
    raise PeriodError("Неверный формат периода. Примеры: 7д, 30д, 01.11.2026-30.11.2026")


def parse_date(value: str) -> date:
    value = value.strip()
    for fmt in ("%d.%m.%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).date()
        except ValueError:
            continue
    raise PeriodError(f"Не удалось распознать дату «{value}». Формат: ДД.ММ.ГГГГ")
