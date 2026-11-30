"""Консоль специалиста по ИБ: нарушения, DLP-правила, журнал аудита, инциденты, статистика, отчёты."""

from datetime import date, timedelta
from pathlib import Path

from PySide6.QtCore import QDate, Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDateEdit,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from messenger.common import fill_table, fmt, guard, make_table, selected_key
from security_module.auditfmt import describe, event_name
from security_module.constants import (
    ACTION_RU,
    CATEGORIES,
    EVENT_RU,
    REPORT_RU,
    SEVERITY_RU,
    SOURCE_RU,
    STATUS_MOVES,
    STATUS_RU,
)
from security_module.module import SecurityModule


def date_edit(value: date) -> QDateEdit:
    edit = QDateEdit(QDate(value.year, value.month, value.day))
    edit.setCalendarPopup(True)
    edit.setDisplayFormat("dd.MM.yyyy")
    return edit


class SecurityConsole(QDialog):
    """Форма 12. Консоль безопасности: сводка и последние нарушения."""

    def __init__(self, module: SecurityModule, app, parent=None):
        super().__init__(parent)
        self.module, self.app = module, app
        self.setWindowTitle("Консоль безопасности")
        self.resize(900, 600)
        title = QLabel("Консоль безопасности")
        title.setProperty("title", True)
        self.stats = QHBoxLayout()
        self.stat_labels = {}
        for key, caption in (
            ("v_day", "Нарушений за сутки"),
            ("inc_open", "Открытых инцидентов"),
            ("failed_day", "Ошибок входа за сутки"),
            ("online", "Пользователей в сети"),
        ):
            box = QVBoxLayout()
            num = QLabel("0")
            num.setProperty("stat", True)
            self.stat_labels[key] = num
            box.addWidget(num)
            box.addWidget(QLabel(caption))
            self.stats.addLayout(box)

        nav = QGridLayout()
        items = [
            ("⚠ Нарушения", lambda: self.open_violations()),
            ("🛡 DLP-правила", lambda: RulesWindow(module, self).exec()),
            ("📜 Журнал аудита", lambda: AuditWindow(module, self).exec()),
            ("🚨 Инциденты", lambda: IncidentsWindow(module, self).exec()),
            ("📈 Статистика", lambda: StatsWindow(module, self).exec()),
            ("📊 Отчёты", lambda: app.open_reports(self)),
        ]
        for i, (text, slot) in enumerate(items):
            btn = QPushButton(text)
            btn.clicked.connect(slot)
            nav.addWidget(btn, 0, i)

        self.table = make_table(
            ["Время", "Сотрудник", "Кому", "Правило", "Источник", "Фрагмент", "Действие", "Инцидент"]
        )
        create = QPushButton("Создать инцидент по выбранному нарушению")
        create.clicked.connect(lambda: self.create_incident())
        all_btn = QPushButton("Все нарушения и поиск…")
        all_btn.setProperty("secondary", True)
        all_btn.clicked.connect(lambda: self.open_violations())
        refresh = QPushButton("Обновить")
        refresh.setProperty("secondary", True)
        refresh.clicked.connect(lambda: self.reload())
        bottom = QHBoxLayout()
        bottom.addWidget(create)
        bottom.addWidget(all_btn)
        bottom.addStretch()
        bottom.addWidget(refresh)

        layout = QVBoxLayout(self)
        layout.addWidget(title)
        layout.addLayout(self.stats)
        layout.addLayout(nav)
        layout.addWidget(QLabel("<b>Последние 10 нарушений</b> (полный список с поиском — «⚠ Нарушения»)"))
        layout.addWidget(self.table)
        layout.addLayout(bottom)
        self.reload()

    @guard
    def reload(self):
        d = self.module.dashboard()
        for key, label in self.stat_labels.items():
            label.setText(str(d[key]))
        rows = self.module.violations()[:10]
        cells = [violation_cells(v) for v in rows]
        fill_table(self.table, [c[:5] + c[6:] for c in cells], [v["id"] for v in rows])  # без категории

    def open_violations(self):
        ViolationsWindow(self.module, self).exec()
        self.reload()

    @guard
    def create_incident(self):
        vid = selected_key(self.table)
        if vid is None:
            QMessageBox.information(self, "Инцидент", "Выберите нарушение в таблице")
            return
        iid = self.module.incident_from_violation(vid)
        self.reload()
        IncidentsWindow(self.module, self, select=iid).exec()


def violation_cells(v: dict) -> list:
    """Строка таблицы нарушений: кто, кому, что нарушил, какое действие, кто ведёт инцидент."""
    if v["incident_id"]:
        incident = f"№{v['incident_id']} — {STATUS_RU.get(v['incident_status'], v['incident_status'])}"
        if v["incident_author"]:
            incident += f" ({v['incident_author']})"
    else:
        incident = ""
    rule = v["rule_name"] or (f"Жалоба от {v['reporter']}" if v["reporter"] else "Жалоба")
    return [
        v["created_at"],
        f"{v['full_name']} ({v['login']})",
        v["target"] or "—",
        rule,
        SOURCE_RU.get(v["source"], v["source"]),
        v["category"] or "—",
        v["fragment_mask"],
        ACTION_RU.get(v["action_taken"], v["action_taken"]),
        incident,
    ]


STAGE_HINT = {
    "new": "Нарушения, которые ещё не разобраны: инцидента нет или он только создан. "
           "Двойной щелчок — создать инцидент; после «Взять в работу» нарушение перейдёт на вкладку «В работе».",
    "in_work": "Нарушения, по которым инцидент в работе. Двойной щелчок — открыть инцидент; "
               "после закрытия инцидента нарушение перейдёт на вкладку «Закрытые».",
    "closed": "Разобранные нарушения: инцидент закрыт. Хранятся для отчётов и истории по сотруднику.",
}


class ViolationsPage(QWidget):
    """Форма 12.1. Нарушения: поиск по сотруднику и периоду, сводка «кто сколько нарушил», переход к инциденту.

    Страница встраивается во вкладку «Безопасность» главного окна и в отдельное окно из консоли.
    load=False — данные загружаются при первом открытии вкладки, а не при входе в программу.
    """

    def __init__(self, module: SecurityModule, parent=None, load: bool = True, stage: str = ""):
        super().__init__(parent)
        self.module = module
        self.stage = stage  # "" — все, new — новые, in_work — в работе, closed — закрытые
        self.who = QLineEdit(placeholderText="Сотрудник: логин или часть ФИО")
        self.start = date_edit(date.today() - timedelta(days=30))
        self.end = date_edit(date.today())
        self.category = QComboBox()
        self.category.addItem("Все категории", "")
        for c in CATEGORIES:
            self.category.addItem(c, c)
        self.action = QComboBox()
        self.action.addItem("Любое действие", "")
        for code, name in ACTION_RU.items():
            self.action.addItem(name, code)
        self.source = QComboBox()
        self.source.addItem("Любой источник", "")
        for code, name in SOURCE_RU.items():
            self.source.addItem(name, code)
        self.no_incident = QCheckBox("Только без инцидента")
        apply = QPushButton("Найти")
        apply.clicked.connect(lambda: self.reload())
        reset = QPushButton("Сбросить")
        reset.setProperty("secondary", True)
        reset.clicked.connect(lambda: self.reset())
        self.who.returnPressed.connect(lambda: self.reload())
        f1 = QHBoxLayout()
        for w in (self.who, QLabel("С:"), self.start, QLabel("по:"), self.end):
            f1.addWidget(w)
        f2 = QHBoxLayout()
        for w in (self.category, self.action, self.source, self.no_incident):
            f2.addWidget(w)
        self.no_incident.setVisible(stage in ("", "new"))  # в работе и закрытые — всегда с инцидентом
        f2.addStretch()
        f2.addWidget(apply)
        f2.addWidget(reset)

        self.table = make_table(
            ["Время", "Сотрудник", "Кому", "Правило", "Источник", "Категория", "Фрагмент", "Действие", "Инцидент"]
        )
        self.table.itemDoubleClicked.connect(lambda _: self.open_incident())
        self.people = make_table(["Сотрудник", "Всего", "Заблок.", "Жалоб", "Последнее"])
        self.people.itemDoubleClicked.connect(lambda _: self.filter_person())
        right = QWidget()
        rv = QVBoxLayout(right)
        rv.setContentsMargins(0, 0, 0, 0)
        rv.addWidget(QLabel("<b>По сотрудникам за период</b><br>двойной щелчок — показать его нарушения"))
        rv.addWidget(self.people)
        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(right)
        splitter.setSizes([850, 350])

        create = QPushButton("Создать / открыть инцидент")
        create.clicked.connect(lambda: self.open_incident())
        self.total = QLabel("")
        bottom = QHBoxLayout()
        bottom.addWidget(create)
        bottom.addStretch()
        bottom.addWidget(self.total)

        layout = QVBoxLayout(self)
        if stage in STAGE_HINT:
            hint = QLabel(STAGE_HINT[stage])
            hint.setProperty("muted", True)
            hint.setWordWrap(True)
            layout.addWidget(hint)
        layout.addLayout(f1)
        layout.addLayout(f2)
        layout.addWidget(splitter, 1)
        layout.addWidget(QLabel("Фрагменты замаскированы: сами сведения ограниченного доступа не показываются. "
                                "Двойной щелчок по нарушению — инцидент по нему."))
        layout.addLayout(bottom)
        self.logins: dict[int, str] = {}
        if load:
            self.reload()

    def reset(self):
        self.who.clear()
        self.start.setDate(QDate.currentDate().addDays(-30))
        self.end.setDate(QDate.currentDate())
        for combo in (self.category, self.action, self.source):
            combo.setCurrentIndex(0)
        self.no_incident.setChecked(False)
        self.reload()

    @guard
    def reload(self):
        start, end = self.start.date().toPython(), self.end.date().toPython()
        rows = self.module.search_violations(
            self.who.text(), start, end, self.category.currentData(), self.action.currentData(),
            self.source.currentData(), self.no_incident.isChecked() and self.no_incident.isVisible(), self.stage,
        )
        fill_table(self.table, [violation_cells(v) for v in rows], [v["id"] for v in rows])
        people = self.module.violators(start, end)
        self.logins = {i: p["login"] for i, p in enumerate(people)}
        fill_table(
            self.people,
            [[f"{p['full_name']} ({p['login']})", p["total"], p["blocked"], p["complaints"], p["last_at"]]
             for p in people],
            list(self.logins),
        )
        self.total.setText(f"Найдено нарушений: {len(rows)}")

    def filter_person(self):
        key = selected_key(self.people)
        if key is not None:
            self.who.setText(self.logins[key])
            self.reload()

    @guard
    def open_incident(self):
        vid = selected_key(self.table)
        if vid is None:
            QMessageBox.information(self, "Инцидент", "Выберите нарушение в таблице")
            return
        iid = self.module.incident_from_violation(vid)
        IncidentsWindow(self.module, self, select=iid).exec()
        self.reload()


class PageDialog(QDialog):
    """Отдельное окно со страницей (используется консолью безопасности)."""

    def __init__(self, page: QWidget, title: str, width: int, height: int, parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(width, height)
        self.page = page
        layout = QVBoxLayout(self)
        layout.addWidget(page)


def ViolationsWindow(module: SecurityModule, parent=None) -> PageDialog:  # noqa: N802 — окно по образцу классов
    return PageDialog(ViolationsPage(module), "Нарушения", 1200, 620, parent)


class RulesWindow(QDialog):
    """Форма 13. DLP-правила: включение, действие, добавление, проверка текста."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Правила контроля содержимого (DLP)")
        self.resize(900, 460)
        self.table = make_table(["№", "Название", "Категория", "Шаблон", "Тип", "Действие", "Активно"])
        buttons = QHBoxLayout()
        for text, slot in (
            ("Вкл / выкл", self.toggle),
            ("Изменить действие", self.change_action),
            ("Добавить правило", self.add),
            ("Проверить текст", self.check),
        ):
            btn = QPushButton(text)
            btn.clicked.connect(lambda _=False, s=slot: s())
            buttons.addWidget(btn)
        layout = QVBoxLayout(self)
        layout.addWidget(self.table)
        layout.addLayout(buttons)
        self.reload()

    @guard
    def reload(self):
        self.rows = {r["id"]: r for r in self.module.rules()}
        rows = list(self.rows.values())
        fill_table(
            self.table,
            [
                [
                    r["id"],
                    r["name"],
                    r["category"],
                    r["pattern"][:60],
                    "регулярное выражение" if r["is_regex"] else "ключевое слово",
                    ACTION_RU[r["action"]],
                    r["is_active"],
                ]
                for r in rows
            ],
            [r["id"] for r in rows],
        )

    def _rule(self):
        rid = selected_key(self.table)
        if rid is None:
            QMessageBox.information(self, "DLP-правила", "Выберите правило в таблице")
        return rid

    @guard
    def toggle(self):
        rid = self._rule()
        if rid is not None:
            self.module.set_rule_active(rid, not self.rows[rid]["is_active"])
            self.reload()

    @guard
    def change_action(self):
        rid = self._rule()
        if rid is None:
            return
        names = list(ACTION_RU.values())
        name, ok = QInputDialog.getItem(
            self,
            "Действие",
            "При срабатывании правила:",
            names,
            names.index(ACTION_RU[self.rows[rid]["action"]]),
            False,
        )
        if ok:
            self.module.set_rule_action(rid, next(k for k, v in ACTION_RU.items() if v == name))
            self.reload()

    @guard
    def add(self):
        if RuleDialog(self.module, self).exec() == QDialog.DialogCode.Accepted:
            self.reload()

    def check(self):
        CheckTextDialog(self.module, self).exec()


class RuleDialog(QDialog):
    """Форма 14. Добавление DLP-правила."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Новое DLP-правило")
        self.setMinimumWidth(480)
        self.name = QLineEdit()
        self.category = QComboBox()
        self.category.addItems(CATEGORIES)
        self.is_regex = QCheckBox("Регулярное выражение (для специалистов)")
        self.pattern = QLineEdit(placeholderText="например: проект «Альфа» или \\bИНН\\s?\\d{12}\\b")
        self.action = QComboBox()
        for code, name in ACTION_RU.items():
            self.action.addItem(name, code)
        save = QPushButton("Сохранить")
        save.clicked.connect(lambda: self.submit())
        form = QFormLayout(self)
        form.addRow("Название:", self.name)
        form.addRow("Категория:", self.category)
        form.addRow("Шаблон:", self.pattern)
        hint = QLabel("Ключевое слово или фраза ищется без учёта регистра, с любыми окончаниями "
                      "(«проект альфа» → «по проекту Альфа»), в кавычках и через дефис. "
                      "Проверить правило можно кнопкой «Проверить текст».")
        hint.setProperty("muted", True)
        hint.setWordWrap(True)
        form.addRow(hint)
        form.addRow(self.is_regex)
        form.addRow("Действие:", self.action)
        form.addRow(save)

    @guard
    def submit(self):
        self.module.add_rule(
            self.name.text(),
            self.category.currentText(),
            self.pattern.text(),
            self.is_regex.isChecked(),
            self.action.currentData(),
        )
        self.accept()


class CheckTextDialog(QDialog):
    """Форма 15. Проверка текста активными DLP-правилами (отладка правил)."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Проверка текста правилами DLP")
        self.resize(560, 380)
        self.text = QPlainTextEdit(placeholderText="Вставьте текст для проверки")
        self.result_view = QTextBrowser()
        check = QPushButton("Проверить")
        check.clicked.connect(lambda: self.run())
        layout = QVBoxLayout(self)
        layout.addWidget(self.text)
        layout.addWidget(check)
        layout.addWidget(self.result_view)

    @guard
    def run(self):
        findings = self.module.check_text(self.text.toPlainText())
        if not findings:
            self.result_view.setHtml("<p style='color:#548235'><b>Совпадений с активными правилами нет.</b></p>")
            return
        rows = "".join(
            f"<li><b>{f.rule.name}</b> ({f.rule.category}): <code>{f.masked}</code> → {ACTION_RU[f.rule.action]}</li>"
            for f in findings
        )
        from security_module.dlp import strongest_action

        total = ACTION_RU[strongest_action(findings)]
        self.result_view.setHtml(f"<ul>{rows}</ul><p>Итоговое действие: <b>{total}</b></p>")


class AuditPage(QWidget):
    """Форма 16. Журнал аудита с фильтрами, постраничным просмотром и выгрузкой в Excel."""

    def __init__(self, module: SecurityModule, parent=None, load: bool = True):
        super().__init__(parent)
        self.module = module
        self.page = 0
        self.login = QLineEdit(placeholderText="Логин (необязательно)")
        self.use_day = QCheckBox("За дату:")
        self.day = date_edit(date.today())
        self.event_box = QComboBox()
        self.event_box.addItem("Все события", "")
        for code, name in sorted(EVENT_RU.items(), key=lambda x: x[1]):
            self.event_box.addItem(name, code)
        apply = QPushButton("Применить")
        apply.clicked.connect(lambda: self.reload(reset=True))
        filters = QHBoxLayout()
        for w in (self.login, self.use_day, self.day, self.event_box, apply):
            filters.addWidget(w)
        self.table = make_table(["Время", "Пользователь", "Событие", "Подробности"])
        self.prev = QPushButton("← Назад")
        self.prev.clicked.connect(lambda: self.go_page(-1))
        self.next = QPushButton("Вперёд →")
        self.next.clicked.connect(lambda: self.go_page(1))
        self.pages = QLabel("")
        export = QPushButton("Выгрузить в Excel…")
        export.setProperty("secondary", True)
        export.clicked.connect(lambda: self.export())
        nav = QHBoxLayout()
        nav.addWidget(self.prev)
        nav.addWidget(self.pages)
        nav.addWidget(self.next)
        nav.addStretch()
        nav.addWidget(export)
        layout = QVBoxLayout(self)
        layout.addLayout(filters)
        layout.addWidget(self.table)
        layout.addLayout(nav)
        if load:
            self.reload()

    def _filters(self):
        return (
            self.login.text().strip() or None,
            self.day.date().toPython() if self.use_day.isChecked() else None,
            self.event_box.currentData() or None,
        )

    def go_page(self, delta: int):
        self.page = max(0, self.page + delta)
        self.reload()

    @guard
    def reload(self, reset: bool = False):
        if reset:
            self.page = 0
        rows, total = self.module.audit_page(*self._filters(), self.page)
        pages = max(1, (total + 19) // 20)
        self.pages.setText(f"Страница {self.page + 1} из {pages} · записей: {total}")
        self.prev.setEnabled(self.page > 0)
        self.next.setEnabled(self.page < pages - 1)
        fill_table(
            self.table,
            [
                [
                    r["created_at"],
                    r["login"] or "—",
                    event_name(r["event_type"]),
                    describe(r["details"]),
                ]
                for r in rows
            ],
        )

    @guard
    def export(self):
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить журнал", "audit_log.xlsx", "Excel (*.xlsx)")
        if path:
            Path(path).write_bytes(self.module.export_audit(*self._filters()))
            QMessageBox.information(self, "Журнал", f"Журнал сохранён: {path}")


def AuditWindow(module: SecurityModule, parent=None) -> PageDialog:  # noqa: N802
    return PageDialog(AuditPage(module), "Журнал аудита", 940, 560, parent)


class IncidentsWindow(QDialog):
    """Форма 17. Инциденты: список, карточка, смена статуса, комментарии."""

    def __init__(self, module: SecurityModule, parent=None, select: int | None = None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Инциденты информационной безопасности")
        self.resize(1000, 560)
        self.filter = QComboBox()
        self.filter.addItem("Все", None)
        for code, name in STATUS_RU.items():
            self.filter.addItem(name, code)
        self.filter.currentIndexChanged.connect(lambda: self.reload())
        self.table = make_table(["№", "Название", "Критичность", "Статус", "Создан"])
        self.table.itemSelectionChanged.connect(lambda: self.show_card())
        self.card = QTextBrowser()
        self.btn_work = QPushButton("Взять в работу")
        self.btn_work.clicked.connect(lambda: self.set_status("in_work"))
        self.btn_close = QPushButton("Закрыть инцидент")
        self.btn_close.clicked.connect(lambda: self.set_status("closed"))
        comment = QPushButton("Комментарий")
        comment.setProperty("secondary", True)
        comment.clicked.connect(lambda: self.comment())
        actions = QHBoxLayout()
        for b in (self.btn_work, self.btn_close, comment):
            actions.addWidget(b)
        left = QWidget()
        lv = QVBoxLayout(left)
        lv.setContentsMargins(0, 0, 0, 0)
        lv.addWidget(self.filter)
        lv.addWidget(self.table)
        right = QWidget()
        rv = QVBoxLayout(right)
        rv.setContentsMargins(0, 0, 0, 0)
        rv.addWidget(self.card)
        rv.addLayout(actions)
        splitter = QSplitter()
        splitter.addWidget(left)
        splitter.addWidget(right)
        splitter.setSizes([520, 480])
        layout = QVBoxLayout(self)
        layout.addWidget(splitter)
        self.reload(select)

    @guard
    def reload(self, select: int | None = None):
        current = select or selected_key(self.table)
        rows = self.module.incidents(self.filter.currentData())
        fill_table(
            self.table,
            [[r["id"], r["title"], SEVERITY_RU[r["severity"]], STATUS_RU[r["status"]], r["created_at"]] for r in rows],
            [r["id"] for r in rows],
        )
        for i, r in enumerate(rows):
            if r["id"] == current:
                self.table.selectRow(i)
        self.show_card()

    @guard
    def show_card(self):
        iid = selected_key(self.table)
        if iid is None:
            self.card.setHtml("<p>Выберите инцидент в списке</p>")
            for b in (self.btn_work, self.btn_close):
                b.setEnabled(False)
            return
        inc, comments = self.module.incident(iid)
        html = (
            f"<h3>Инцидент №{inc['id']}</h3><p><b>{inc['title']}</b></p>"
            f"<p>Статус: {STATUS_RU[inc['status']]} · Критичность: {SEVERITY_RU[inc['severity']]}<br>"
            f"Создан: {fmt(inc['created_at'])} ({inc['author'] or '—'})"
            + (f"<br>Закрыт: {fmt(inc['closed_at'])}" if inc["closed_at"] else "")
            + "</p>"
        )
        if inc["violator"]:
            html += (
                f"<p>Нарушитель: {inc['violator']}<br>Правило: {inc['rule_name'] or 'жалоба'}<br>"
                f"Фрагмент: <code>{inc['fragment_mask'] or ''}</code></p>"
            )
        if comments:
            html += "<h4>Комментарии</h4>" + "".join(
                f"<p><i>{fmt(c['created_at'])}, {c['full_name']}:</i><br>{c['text']}</p>" for c in comments
            )
        self.card.setHtml(html)
        moves = STATUS_MOVES[inc["status"]]
        self.btn_work.setEnabled("in_work" in moves)
        self.btn_close.setEnabled("closed" in moves)

    @guard
    def set_status(self, status: str):
        iid = selected_key(self.table)
        if iid is not None:
            self.module.set_incident_status(iid, status)
            self.reload()

    @guard
    def comment(self):
        iid = selected_key(self.table)
        if iid is None:
            return
        text, ok = QInputDialog.getMultiLineText(self, "Комментарий", "Текст комментария:")
        if ok:
            self.module.add_comment(iid, text)
            self.show_card()


class StatsWindow(QDialog):
    """Форма 18. Диаграмма нарушений за период."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Статистика нарушений")
        self.resize(1000, 560)
        self.start = date_edit(date.today() - timedelta(days=6))
        self.end = date_edit(date.today())
        build = QPushButton("Построить")
        build.clicked.connect(lambda: self.build())
        save = QPushButton("Сохранить PNG…")
        save.setProperty("secondary", True)
        save.clicked.connect(lambda: self.save())
        top = QHBoxLayout()
        for w in (QLabel("С:"), self.start, QLabel("по:"), self.end, build, save):
            top.addWidget(w)
        top.addStretch()
        self.image = QLabel()
        self.image.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.total = QLabel("")
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.image, 1)
        layout.addWidget(self.total)
        self.png = b""
        self.build()

    @guard
    def build(self):
        start, end = self.start.date().toPython(), self.end.date().toPython()
        if start > end or (end - start).days > 366:
            QMessageBox.warning(self, "Период", "Укажите период не длиннее года, начало не позже окончания")
            return
        self.png, total = self.module.stats_chart(start, end)
        pix = QPixmap()
        pix.loadFromData(self.png)
        self.image.setPixmap(pix.scaledToWidth(960, Qt.TransformationMode.SmoothTransformation))
        self.total.setText(f"Нарушений за период: {total}")

    def save(self):
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить диаграмму", "stats.png", "PNG (*.png)")
        if path and self.png:
            Path(path).write_bytes(self.png)


class ReportsWindow(QDialog):
    """Форма 19. Формирование отчётов .docx / .xlsx за период."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Отчёты")
        self.setMinimumWidth(460)
        self.type = QComboBox()
        for t in module.allowed_reports():
            self.type.addItem(REPORT_RU[t], t)
        self.start = date_edit(date.today() - timedelta(days=29))
        self.end = date_edit(date.today())
        self.fmt = QComboBox()
        self.fmt.addItem("Word (.docx)", "docx")
        self.fmt.addItem("Excel (.xlsx)", "xlsx")
        self.status = QLabel("")
        build = QPushButton("Сформировать и сохранить…")
        build.clicked.connect(lambda: self.build())
        form = QFormLayout(self)
        form.addRow("Отчёт:", self.type)
        form.addRow("Начало периода:", self.start)
        form.addRow("Конец периода:", self.end)
        form.addRow("Формат:", self.fmt)
        form.addRow(build)
        form.addRow(self.status)

    @guard
    def build(self):
        from PySide6.QtWidgets import QApplication

        self.status.setText("Идёт формирование отчёта…")
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        QApplication.processEvents()
        try:
            name, data = self.module.build_report(
                self.type.currentData(),
                self.start.date().toPython(),
                self.end.date().toPython(),
                self.fmt.currentData(),
            )
        finally:
            QApplication.restoreOverrideCursor()
        self.status.setText("")
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить отчёт", name)
        if path:
            Path(path).write_bytes(data)
            self.status.setText(f"Отчёт сохранён: {path}")
