"""Окна входа, регистрации и справки."""

import sys

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from messenger.common import HELP_SHORTCUT, HELP_SHORTCUT_TEXT, PasswordHint, guard
from security_module.constants import APP_NAME, APP_VERSION, AUTHOR, LOGIN_MAX, LOGIN_MIN
from security_module.passwords import MAX_PASSWORD_LENGTH
from security_module.module import SecurityError, SecurityModule


class LoginWindow(QWidget):
    """Форма 1. Вход в систему по логину и паролю."""

    logged_in = Signal()

    def __init__(self, module: SecurityModule):
        super().__init__()
        self.module = module
        self.setWindowTitle(f"{APP_NAME} v{APP_VERSION} — вход")
        self.setFixedWidth(400)

        title = QLabel("Вход в систему")
        title.setProperty("title", True)
        subtitle = QLabel(
            "Служебная переписка защищена модулем безопасности: "
            "все сообщения проверяются и хранятся в зашифрованном виде."
        )
        subtitle.setProperty("muted", True)
        subtitle.setWordWrap(True)  # раньше текст обрезался по ширине окна
        self.login = QLineEdit(placeholderText="Логин")
        self.password = QLineEdit(placeholderText="Пароль")
        self.login.setMaxLength(LOGIN_MAX)
        self.password.setMaxLength(MAX_PASSWORD_LENGTH)
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.returnPressed.connect(lambda: self.do_login())
        self.message = QLabel("")
        self.message.setProperty("error", True)  # красный цвет — из темы оформления
        self.message.setWordWrap(True)

        btn_login = QPushButton("Войти")
        btn_login.clicked.connect(lambda: self.do_login())
        btn_reg = QPushButton("Регистрация по коду")
        btn_reg.setProperty("secondary", True)
        btn_reg.clicked.connect(lambda: self.do_register())
        btn_help = QPushButton("Справка")
        btn_help.setProperty("secondary", True)
        btn_help.setToolTip(f"Справка по системе ({HELP_SHORTCUT_TEXT})")
        btn_help.setShortcut(QKeySequence(HELP_SHORTCUT))  # F1 в Windows, Cmd+? на Mac — и в окне входа
        btn_help.clicked.connect(lambda: HelpDialog(self).exec())

        buttons = QHBoxLayout()
        buttons.addWidget(btn_reg)
        buttons.addWidget(btn_help)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        for w in (title, subtitle, self.login, self.password, self.message, btn_login):
            layout.addWidget(w)
        layout.addLayout(buttons)
        footer = QLabel(f"Версия {APP_VERSION} · Автор: {AUTHOR}")
        footer.setProperty("muted", True)
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(footer)

    def closeEvent(self, event):
        """Закрытие окна входа (красная кнопка) завершает программу."""
        super().closeEvent(event)
        QApplication.quit()

    def show_message(self, text: str) -> None:
        """Сообщение на форме входа (например, о завершении сессии по таймауту)."""
        self.message.setText(text)

    @guard
    def do_login(self):
        if not self.login.text().strip() or not self.password.text():
            self.message.setText("Введите логин и пароль")
            return
        try:
            self.module.login(self.login.text(), self.password.text())
        except SecurityError as exc:
            self.message.setText(str(exc))
            self.password.clear()
            return
        self.password.clear()
        self.message.clear()
        self.logged_in.emit()

    @guard
    def do_register(self):
        if RegisterDialog(self.module, self).exec() == QDialog.DialogCode.Accepted:
            self.logged_in.emit()


class RegisterDialog(QDialog):
    """Форма 2. Регистрация нового сотрудника по одноразовому инвайт-коду (специальная форма ввода данных)."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Регистрация по инвайт-коду")
        self.setMinimumWidth(420)
        self.code = QLineEdit(placeholderText="Код от администратора, например 7KQ2M9XW4P")
        self.full_name = QLineEdit(placeholderText="Фамилия Имя Отчество")
        self.login = QLineEdit(placeholderText=f"Латиница, {LOGIN_MIN}–{LOGIN_MAX} символа")
        self.login.setMaxLength(LOGIN_MAX)  # больше набрать нельзя
        self.login_count = QLabel("")
        self.login_count.setProperty("muted", True)
        self.login.textChanged.connect(lambda t: self.login_count.setText(f"{len(t)}/{LOGIN_MAX}"))
        self.login.textChanged.emit("")
        self.password = QLineEdit()
        self.password2 = QLineEdit()
        for f in (self.password, self.password2):
            f.setEchoMode(QLineEdit.EchoMode.Password)
            f.setMaxLength(MAX_PASSWORD_LENGTH)
        hint = PasswordHint(self.password, module.password_min_length())
        self.error = QLabel("")
        self.error.setProperty("error", True)  # красный цвет — из темы оформления
        self.error.setWordWrap(True)

        form = QFormLayout()
        form.addRow("Инвайт-код:", self.code)
        form.addRow("ФИО:", self.full_name)
        login_row = QHBoxLayout()
        login_row.addWidget(self.login, 1)
        login_row.addWidget(self.login_count)
        form.addRow("Логин:", login_row)
        form.addRow("Пароль:", self.password)
        form.addRow("Повтор пароля:", self.password2)
        ok = QPushButton("Зарегистрироваться")
        ok.clicked.connect(lambda: self.submit())
        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(hint)
        layout.addWidget(self.error)
        layout.addWidget(ok)

    @guard
    def submit(self):
        try:
            self.module.register(
                self.code.text(), self.full_name.text(), self.login.text(), self.password.text(), self.password2.text()
            )
        except SecurityError as exc:
            self.error.setText(str(exc))  # ошибку показываем прямо на форме, данные не теряются
            return
        self.accept()


class HelpDialog(QDialog):
    """Форма «Справка по системе» с указанием ФИО автора."""

    def __init__(self, parent=None, role: str = ""):
        super().__init__(parent)
        self.setWindowTitle("Справка по системе")
        self.resize(560, 520)
        text = QTextBrowser()
        text.setHtml(f"""
        <h2>{APP_NAME}</h2>
        <p>Версия {APP_VERSION}</p>
        <p>Система обмена служебными сообщениями со встроенным <b>модулем безопасности</b>.</p>
        <h3>Что делает модуль безопасности</h3>
        <ul>
          <li>Вход только для зарегистрированных сотрудников: регистрация по одноразовому инвайт-коду,
              пароль хранится в виде хеша Argon2id, вход блокируется после нескольких неудачных попыток.</li>
          <li>Сессия завершается после периода бездействия и может быть завершена администратором.</li>
          <li>Права доступа определяются ролью: администратор, специалист по ИБ, сотрудник.</li>
          <li>Перед отправкой сообщения и файлы проверяются на сведения ограниченного доступа (паспорт, СНИЛС,
              номера карт, пароли, токены, грифы). Сообщение может быть заблокировано или отправлено
              только после подтверждения.</li>
          <li>Переписка и файлы хранятся на сервере в зашифрованном виде (AES-256-GCM).</li>
          <li>Все события безопасности записываются в журнал, который нельзя изменить.</li>
        </ul>
        <h3>Сотрудник</h3>
        <p>Выберите собеседника или группу слева, введите текст и нажмите «Отправить» или Enter
           (Shift+Enter — новая строка).
           «Файл» — отправить файл. Правая кнопка мыши на сообщении — скачать файл или пожаловаться.
           Меню «Сервис → Сообщить об инциденте» — сообщить об утере ноутбука, фишинге или утечке.</p>
        <h3>Администратор</h3>
        <p>«Сервис → Панель администратора»: пользователи, инвайт-коды, группы, настройки безопасности, отчёты.</p>
        <h3>Специалист по ИБ</h3>
        <p>Вкладка «🛡 Безопасность» главного окна: нарушения («Новые», «В работе», «Закрытые»), журнал аудита,
           статистика; кнопки «Инциденты», «DLP-правила», «Отчёты», «Консоль безопасности».
           О новых нарушениях сообщают всплывающие уведомления и число в названии вкладки.</p>
        <h3>Горячие клавиши</h3>
        <ul>
          <li>{HELP_SHORTCUT_TEXT} — эта справка;</li>
          <li>Enter — отправить сообщение, Shift+Enter — новая строка;</li>
          <li>{"Cmd" if sys.platform == "darwin" else "Ctrl"}+Shift+L — выйти из системы (сменить пользователя);</li>
          <li>{"Cmd+Q" if sys.platform == "darwin" else "Ctrl+Q"} — закрыть программу.</li>
        </ul>
        <hr><p>Автор: <b>{AUTHOR}</b><br>
        ЧОУ ВО «Московский университет им. С.Ю. Витте», 09.03.03 «Прикладная информатика», 2026</p>""")
        close = QPushButton("Закрыть")
        close.clicked.connect(self.accept)
        layout = QVBoxLayout(self)
        layout.addWidget(text)
        layout.addWidget(close)
