"""Контроль содержимого сообщений и файлов (DLP).

Каждое правило — это шаблон (регулярное выражение или ключевое слово),
категория информации и действие при срабатывании:
    block — сообщение не отправляется;
    warn  — отправка только после подтверждения пользователем;
    log   — сообщение отправляется, нарушение фиксируется в журнале.
"""

import re
from dataclasses import dataclass

# Приоритет действий: если сработало несколько правил, применяется самое строгое
ACTION_PRIORITY = {"log": 1, "warn": 2, "block": 3}
ACTION_NAMES = {"block": "Блокировать", "warn": "Предупредить", "log": "Только записать"}


@dataclass
class Rule:
    id: int
    name: str
    category: str
    pattern: str
    is_regex: bool
    validator: str | None
    action: str


@dataclass
class Finding:
    rule: Rule
    fragment: str  # найденный фрагмент (в журнал попадает только в маскированном виде)

    @property
    def masked(self) -> str:
        return mask(self.fragment)


def luhn_ok(value: str) -> bool:
    """Проверка номера карты по алгоритму Луна — отсекает случайные наборы цифр."""
    digits = [int(c) for c in value if c.isdigit()]
    if not 16 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def snils_ok(value: str) -> bool:
    """Проверка контрольного числа СНИЛС."""
    digits = [int(c) for c in value if c.isdigit()]
    if len(digits) != 11:
        return False
    body, control = digits[:9], digits[9] * 10 + digits[10]
    total = sum(d * (9 - i) for i, d in enumerate(body))
    if total < 100:
        expected = total
    elif total in (100, 101):
        expected = 0
    else:
        expected = total % 101
        if expected == 100:
            expected = 0
    return expected == control


VALIDATORS = {"luhn": luhn_ok, "snils": snils_ok}


def mask(fragment: str) -> str:
    """Маскирует фрагмент: оставляет 2 первых и 2 последних символа."""
    fragment = fragment.strip()
    if len(fragment) <= 4:
        return "*" * len(fragment)
    return fragment[:2] + "*" * (len(fragment) - 4) + fragment[-2:]


def validate_pattern(pattern: str, is_regex: bool) -> str | None:
    """Проверяет шаблон нового правила. Возвращает текст ошибки или None."""
    if not pattern.strip():
        return "Шаблон не может быть пустым"
    if is_regex:
        try:
            re.compile(pattern)
        except re.error as exc:
            return f"Ошибка в регулярном выражении: {exc}"
    return None


def scan(text: str, rules: list[Rule]) -> list[Finding]:
    """Проверяет текст по всем переданным (активным) правилам."""
    findings: list[Finding] = []
    if not text:
        return findings
    lowered = text.lower()
    for rule in rules:
        if rule.is_regex:
            try:
                matches = [m.group(0) for m in re.finditer(rule.pattern, text)]
            except re.error:
                continue  # некорректное правило пропускается, а не роняет бота
            check = VALIDATORS.get(rule.validator or "")
            if check:
                matches = [m for m in matches if check(m)]
            if matches:
                findings.append(Finding(rule, matches[0]))
        else:
            # Ключевое слово ищется без учёта регистра
            pos = lowered.find(rule.pattern.lower())
            if pos >= 0:
                findings.append(Finding(rule, text[pos:pos + len(rule.pattern)]))
    return findings


def strongest_action(findings: list[Finding]) -> str | None:
    """Определяет итоговое действие по набору сработавших правил."""
    if not findings:
        return None
    return max((f.rule.action for f in findings), key=lambda a: ACTION_PRIORITY[a])
