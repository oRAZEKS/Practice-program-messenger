"""Модульные тесты сервисов: DLP, шифрование, периоды, проверка файлов, отчёты."""

import io
import re
import zipfile
from datetime import date
from pathlib import Path

import pytest

from security_module import charts, crypto, dlp, extract, passwords, periods, reports

SEED = (Path(__file__).parent.parent / "db" / "seed.sql").read_text(encoding="utf-8")


def load_rules() -> list[dlp.Rule]:
    """Берём правила прямо из seed.sql, чтобы тестировать именно то, что попадёт в БД."""
    block = SEED.split("FROM (VALUES", 1)[1].split(") AS v", 1)[0]
    rows = re.findall(r"\('([^']*)',\s*'([^']*)',\s*'([^']*)',\s*(TRUE|FALSE),\s*(NULL|'[^']*'),\s*'([^']*)'\)", block)
    return [
        dlp.Rule(i + 1, n, c, p, r == "TRUE", None if v == "NULL" else v.strip("'"), a)
        for i, (n, c, p, r, v, a) in enumerate(rows)
    ]


RULES = load_rules()

# Контрольный набор (п. 1.8.7 ТЗ): сообщения с конфиденциальными сведениями
DIRTY = [
    "Паспорт 4512 345678 выдан ОВД",
    "серия и номер: 45 12 345678",
    "СНИЛС клиента 112-233-445 95",
    "оплати картой 4276 3800 1234 5679",
    "звони +7 (916) 123-45-67",
    "пароль: Qwerty!2026",
    "password=SuperSecret1",
    "api_key=sk_live_51HxYzAbCdEf",
    "-----BEGIN RSA PRIVATE KEY-----",
    "Документ КОНФИДЕНЦИАЛЬНО, не пересылать",
    "Сведения составляют коммерческая тайна компании",
    "пиши на ivanov@example.ru",
    "Паспортные данные: паспорт № 4510 123456",
    "token: ghp_abcdefghijklmnop",
    "мой номер 8 916 123 45 67",
    "PWD = admin123",
    "карта 5469 3800 4321 0003",
    "СНИЛС 123-456-789 64",
    "Пароль-Zz99xx",
    "Конфиденциально: смета проекта",
]
# «Чистые» сообщения, на которых не должно быть срабатываний
CLEAN = [
    "Привет, созвонимся в 15:00?",
    "Задача PROJ-1234 готова к ревью",
    "Отчёт за 2026 год отправлю завтра",
    "Номер договора 2026/11/045",
    "Сборка 1.24.3 прошла тесты",
    "Встреча в переговорной 305",
    "Бюджет 1 250 000 рублей согласован",
    "Версия Python 3.13, PostgreSQL 16",
    "ИНН организации будет в счёте",
    "Номер заказа 1234 5678 9012 3456",  # не проходит проверку Луна
    "Заявка 112-233-445 00",  # неверная контрольная сумма СНИЛС
    "Обед в 13:30",
    "Тикет закрыт",
    "Код ревью: всё ок",
    "Перенесли релиз на 05.12.2026",
    "Ссылка на задачу в трекере",
    "Нужен доступ к стенду, оформи заявку",
    "Передай, пожалуйста, макет",
    "Протокол встречи во вложении",
    "Спасибо!",
]


def test_rules_loaded():
    assert len(RULES) == 11


def test_dirty_detected():
    missed = [m for m in DIRTY if not dlp.scan(m, RULES)]
    assert len(missed) <= 1, missed  # не менее 95 % (19 из 20)


def test_clean_not_detected():
    false_pos = [m for m in CLEAN if dlp.scan(m, RULES)]
    assert len(false_pos) <= 1, false_pos  # не более 1 ложного срабатывания


def test_passport_formats():
    """Серия и номер паспорта распознаются в любом из распространённых форматов, даже без слова «паспорт»."""
    for text in ("4512 345678", "данные: 45 12 345678", "4512345678", "паспорт № 4510 123456"):
        assert dlp.scan(text, RULES), text
    assert dlp.strongest_action(dlp.scan("4512 345678", RULES)) == "block"
    assert dlp.strongest_action(dlp.scan("4512345678", RULES)) == "warn"  # 10 цифр подряд — может быть и ИНН
    # Не паспорт: 11-значный телефон, номер карты 4-4-4-4, части более длинного числа
    for text in ("+79161234567", "89161234567", "1234 5678 9012 3456", "123456789012"):
        assert not [f for f in dlp.scan(text, RULES) if "аспорт" in f.rule.name], text


def test_strongest_action():
    f = dlp.scan("пароль: 123abc, пиши на a@b.ru", RULES)
    assert dlp.strongest_action(f) == "block"


def test_mask():
    assert dlp.mask("4276380012345675") == "42************75"


def test_validators():
    assert dlp.luhn_ok("4276 3800 1234 5679")
    assert not dlp.luhn_ok("1234 5678 9012 3456")
    assert dlp.snils_ok("112-233-445 95")


def test_crypto_roundtrip_and_integrity():
    c = crypto.Cipher(crypto.generate_key())
    ct, nonce = c.encrypt_text("секретное сообщение")
    assert b"\xd1\x81" not in ct and c.decrypt_text(ct, nonce) == "секретное сообщение"
    tampered = bytes([ct[0] ^ 1]) + ct[1:]
    with pytest.raises(crypto.IntegrityError):
        c.decrypt_text(tampered, nonce)


def test_periods():
    t = date(2026, 11, 22)
    assert periods.parse_period("7д", t) == (date(2026, 11, 16), t)
    assert periods.parse_period("01.11.2026-30.11.2026", t) == (date(2026, 11, 1), date(2026, 11, 30))
    assert periods.parse_period("2026-11-01:2026-11-05", t) == (date(2026, 11, 1), date(2026, 11, 5))
    with pytest.raises(periods.PeriodError):
        periods.parse_period("вчера", t)
    with pytest.raises(periods.PeriodError):
        periods.parse_period("30.11.2026-01.11.2026", t)


def test_file_checks():
    forb = [".exe"]
    assert not extract.check_file("a.exe", b"x", 20, forb).allowed
    assert not extract.check_file("a.txt", b"x" * (2 * 1024 * 1024), 1, forb).allowed
    r = extract.check_file("a.txt", "СНИЛС 112-233-445 95".encode(), 20, forb)
    assert r.allowed and dlp.scan(r.text, RULES)
    # docx, собранный в памяти
    d = reports.build_docx("T", (date.today(), date.today()), ["A"], [["пароль: abc12345"]], [])
    assert "пароль" in extract.check_file("r.docx", d, 20, forb).text
    x = reports.build_xlsx("T", (date.today(), date.today()), ["A"], [["4276 3800 1234 5679"]], ["s"])
    assert "4276" in extract.check_file("r.xlsx", x, 20, forb).text
    broken = extract.check_file("r.docx", b"not a zip", 20, forb)
    assert broken.allowed and not broken.checked


def test_image_names():
    assert extract.is_image_name("photo.JPG") and extract.is_image_name("скрин.png")
    assert not extract.is_image_name("report.pdf") and not extract.is_image_name("png")


def test_encrypted_zip_flag():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "hi")
    data = bytearray(buf.getvalue())
    assert not extract.is_encrypted_zip(bytes(data))


def test_chart_png():
    png = charts.violations_chart(date(2026, 11, 1), date(2026, 11, 7), {date(2026, 11, 2): 3}, {"ПДн": 3})
    assert png[:4] == b"\x89PNG"


def test_passwords():
    h = passwords.hash_password("Secur2026x")
    assert passwords.verify_password(h, "Secur2026x")
    assert not passwords.verify_password(h, "Secur2026y")
    assert not passwords.verify_password("мусор", "x")
    assert passwords.hash_password("Secur2026x") != h  # своя соль у каждого хеша
    assert passwords.password_problem("short1")  # короткий
    assert passwords.password_problem("onlyletters")  # нет цифр
    assert passwords.password_problem("qwerty123")  # распространённый
    assert passwords.password_problem("Secur2026x")  # нет спецсимвола
    assert passwords.password_problem("Sec!ur2026x") is None
    assert passwords.password_problem("Sec!ur2026xa") is None


def test_password_sequences():
    """Простые последовательности из 3 символов подряд запрещены — по алфавиту, цифрам, клавиатуре, повтор."""
    for bad in ("Xk9!abc7Lm", "Xk9!cba7Lm", "Tr!y123Lmn", "Tr!y321Lmn", "Rt!qwe7Lmn", "Rt!7фывLmn", "Rt!7ЙЦУLmn",
                "Gh5!kkk2mn", "Gh5!222kmn"):
        assert "последовательности" in passwords.password_problem(bad), bad
    for good in ("Gh5!k2Vm8n", "a9!Dz3Lp", "Т7!ъ9мРюж4"):
        assert passwords.password_problem(good) is None, good
    assert all(ok for _, ok in passwords.password_checks("Gh5!k2Vm8n"))
    too_long = "Gh5!k2Vm8n" * 7  # 70 символов
    assert "не длиннее" in passwords.password_problem(too_long)
    assert not passwords.password_checks(too_long)[0][1]


def test_invite_code():
    code = passwords.new_invite_code()
    assert len(code) == 10 and not set(code) & set("0O1I")


def test_keyword_forms():
    """Ключевое слово находится с окончаниями, в кавычках, через дефис, без учёта регистра и ё/е."""
    from security_module.dlp import Rule, scan

    rule = Rule(1, "Проект Альфа", "Коммерческая тайна", "проект альфа", False, None, "block")
    for text in ("Проект «Альфа» стартует", "по проекту альфа", "ПРОЕКТ  АЛЬФА", "проекта Альфы", "проект-альфа"):
        assert scan(text, [rule]), text
    for text in ("проекция альфы", "альфа проект", "проектировщик альфа"):
        assert not scan(text, [rule]), text
    secret = Rule(2, "КТ", "Коммерческая тайна", "коммерческая тайна", False, None, "warn")
    assert scan("сведения составляют коммерческую тайну", [secret])


def test_dashboard_png():
    """Панель «Статистика» рисуется и с данными, и без них."""
    from datetime import datetime, timedelta, timezone

    from security_module.dashboard_charts import dashboard_png

    start = datetime(2026, 11, 1, tzinfo=timezone.utc)
    series = [{"ts": start + timedelta(days=i), "block": i % 3, "warn": 1, "log": 0, "login_ok": 5, "login_fail": i % 2,
               "messages": 10} for i in range(7)]
    totals = {"violations": 12, "violations_prev": 8, "blocked": 4, "incidents_open": 2, "failed_logins": 3,
              "messages": 70, "active_users": 5}
    data = {"totals": totals, "series": series, "bucket": "day",
            "by_action": [{"name": "block", "n": 4}], "by_category": [{"name": "ПДн", "n": 12}],
            "top_rules": [{"name": "Паспорт РФ", "n": 4}], "top_users": [{"name": "Иванов И. И.", "n": 4}],
            "heatmap": [{"dow": 1, "hour": 10, "n": 3}]}
    assert dashboard_png(data, 16, 60)[:4] == b"\x89PNG"  # широкое окно
    assert dashboard_png(data, 9, 60)[:4] == b"\x89PNG"  # узкое окно: панели друг под другом
    empty = dict(data, series=[], by_category=[], top_rules=[], top_users=[], heatmap=[],
                 totals=dict(totals, violations=0, violations_prev=0))
    assert dashboard_png(empty, 12, 60)[:4] == b"\x89PNG"
