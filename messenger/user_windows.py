"""Личный кабинет пользователя, смена пароля, сообщение об инциденте."""

import html

from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from messenger import theme
from messenger.common import PasswordHint, fill_table, fmt, guard, make_table
from security_module.passwords import MAX_PASSWORD_LENGTH
from security_module.constants import ALERT_TYPES, ROLE_RU, SEVERITY_RU, STATUS_RU
from security_module.module import SecurityError, SecurityModule


class ProfileDialog(QDialog):
    """Форма 4. Личный кабинет: данные пользователя, статистика, история входов, мои инциденты."""

    def __init__(self, module: SecurityModule, app, parent=None):
        super().__init__(parent)
        self.module, self.app = module, app
        self.setWindowTitle("Личный кабинет")
        self.resize(620, 640)
        data = module.profile()
        u, st = data["user"], data["stats"]

        info = QGroupBox("Учётная запись")
        form = QFormLayout(info)
        form.addRow("ФИО:", QLabel(f"<b>{html.escape(u['full_name'])}</b>"))
        form.addRow("Логин:", QLabel(u["login"]))
        form.addRow("Роль:", QLabel(ROLE_RU[u["role"]]))
        form.addRow("Зарегистрирован:", QLabel(fmt(u["created_at"])))
        form.addRow("Права:", QLabel(", ".join(sorted(u["perms"]))))

        stats = QGroupBox("Активность")
        sl = QHBoxLayout(stats)
        for title, value in (
            ("Отправлено", st["sent"]),
            ("Получено", st["received"]),
            ("Файлов", st["files"]),
            ("Нарушений", st["violations"]),
        ):
            box = QVBoxLayout()
            num = QLabel(str(value))
            num.setProperty("stat", True)
            box.addWidget(num)
            box.addWidget(QLabel(title))
            sl.addLayout(box)

        sessions = QGroupBox("Последние входы")
        sv = QVBoxLayout(sessions)
        table = make_table(["Компьютер", "Вход", "Выход", "Причина завершения"])
        reasons = {
            "logout": "выход",
            "timeout": "таймаут",
            "admin": "администратор",
            "blocked": "блокировка",
            "new_login": "новый вход",
            "role_changed": "смена роли",
            None: "активна",
        }
        fill_table(
            table,
            [
                [s["workstation"], s["started_at"], s["ended_at"], reasons.get(s["end_reason"], s["end_reason"])]
                for s in data["sessions"]
            ],
        )
        sv.addWidget(table)

        layout = QVBoxLayout(self)
        layout.addWidget(info)
        layout.addWidget(stats)
        layout.addWidget(sessions)
        if module.has("complaint.create"):
            mine = QGroupBox("Мои сообщения об инцидентах")
            mv = QVBoxLayout(mine)
            t2 = make_table(["№", "Инцидент", "Критичность", "Статус", "Создан"])
            fill_table(
                t2,
                [
                    [i["id"], i["title"], SEVERITY_RU[i["severity"]], STATUS_RU[i["status"]], i["created_at"]]
                    for i in module.my_incidents()
                ],
            )
            mv.addWidget(t2)
            layout.addWidget(mine)
        look = QGroupBox("Оформление")
        lf = QFormLayout(look)
        self.theme_box = QComboBox()
        for code, name in theme.MODES.items():
            self.theme_box.addItem(name, code)
        self.theme_box.setCurrentIndex(list(theme.MODES).index(theme.mode()))
        self.theme_box.currentIndexChanged.connect(
            lambda _i: theme.apply(QApplication.instance(), self.theme_box.currentData(), save=True))
        lf.addRow("Тема:", self.theme_box)
        hint = QLabel("Тема сохраняется на этом компьютере. «Как в системе» — вслед за темой macOS / Windows.")
        hint.setProperty("muted", True)
        hint.setWordWrap(True)
        lf.addRow(hint)
        layout.addWidget(look)

        buttons = QHBoxLayout()
        change = QPushButton("Сменить пароль")
        change.clicked.connect(lambda: app.open_change_password(self))
        close = QPushButton("Закрыть")
        close.setProperty("secondary", True)
        close.clicked.connect(self.accept)
        buttons.addWidget(change)
        buttons.addStretch()
        buttons.addWidget(close)
        layout.addLayout(buttons)


class ChangePasswordDialog(QDialog):
    """Форма 5. Смена пароля."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Смена пароля")
        self.old, self.new, self.new2 = QLineEdit(), QLineEdit(), QLineEdit()
        for f in (self.old, self.new, self.new2):
            f.setEchoMode(QLineEdit.EchoMode.Password)
            f.setMaxLength(MAX_PASSWORD_LENGTH)
        self.error = QLabel("")
        self.error.setProperty("error", True)  # красный цвет — из темы оформления
        form = QFormLayout(self)
        form.addRow("Текущий пароль:", self.old)
        form.addRow("Новый пароль:", self.new)
        form.addRow("Повтор нового:", self.new2)
        form.addRow(PasswordHint(self.new, module.password_min_length()))
        form.addRow(self.error)
        ok = QPushButton("Сохранить")
        ok.clicked.connect(lambda: self.submit())
        form.addRow(ok)

    @guard
    def submit(self):
        try:
            self.module.change_password(self.old.text(), self.new.text(), self.new2.text())
        except SecurityError as exc:
            self.error.setText(str(exc))
            return
        QMessageBox.information(self, "Смена пароля", "Пароль изменён.")
        self.accept()


class AlertDialog(QDialog):
    """Форма 6. Сообщение сотрудника об инциденте ИБ (роль «Сотрудник»)."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Сообщить об инциденте информационной безопасности")
        self.setMinimumWidth(460)
        self.kind = QComboBox()
        for code, (name, _) in ALERT_TYPES.items():
            self.kind.addItem(name, code)
        self.text = QPlainTextEdit(placeholderText="Что, когда и где произошло (не менее 10 символов)")
        tip = QLabel(
            "Если утерян ноутбук или посторонний видел переписку — сообщите сразу: "
            "специалист по ИБ получит уведомление, а администратор завершит ваши сессии."
        )
        tip.setWordWrap(True)
        tip.setProperty("muted", True)
        send = QPushButton("Отправить в отдел ИБ")
        send.clicked.connect(lambda: self.submit())
        form = QFormLayout(self)
        form.addRow("Что произошло:", self.kind)
        form.addRow("Описание:", self.text)
        form.addRow(tip)
        form.addRow(send)

    @guard
    def submit(self):
        iid = self.module.report_incident(self.kind.currentData(), self.text.toPlainText())
        QMessageBox.information(
            self, "Инцидент зарегистрирован", f"Инцидент №{iid} зарегистрирован, отдел ИБ уведомлён."
        )
        self.accept()
