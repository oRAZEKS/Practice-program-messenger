"""Контроллер приложения: переключение между окном входа и главным окном, открытие форм."""

import logging
import sys

from PySide6.QtCore import QEvent, QLibraryInfo, QLocale, QObject, Qt, QTranslator
from PySide6.QtGui import QColor, QFont, QKeySequence, QPalette
from PySide6.QtWidgets import QApplication, QMessageBox

from messenger.admin_windows import AdminPanel
from messenger.auth_windows import HelpDialog, LoginWindow
from messenger.common import STYLE, SessionHandler, guard
from messenger.main_window import MainWindow
from messenger.notifications import Notifier
from messenger.security_windows import ReportsWindow, SecurityConsole
from messenger.user_windows import AlertDialog, ChangePasswordDialog, ProfileDialog
from security_module.module import SecurityModule


log = logging.getLogger(__name__)


class QuitShortcut(QObject):
    """Стандартное сочетание закрытия программы (Cmd+Q на macOS, Ctrl+Q в Windows/Linux) в любом окне.

    Меню программы показывается внутри окна, поэтому системное меню macOS с пунктом «Завершить» не создаётся
    и Cmd+Q само по себе не срабатывает — обрабатываем его на уровне всего приложения.
    """

    def eventFilter(self, obj, event):
        if event.type() not in (QEvent.Type.ShortcutOverride, QEvent.Type.KeyPress):
            return False
        # на Mac — и по физической клавише Q (Cmd+Й на русской раскладке тоже закрывает программу)
        mac_q = (sys.platform == "darwin" and event.nativeVirtualKey() == 12
                 and bool(event.modifiers() & Qt.KeyboardModifier.ControlModifier))
        if event.matches(QKeySequence.StandardKey.Quit) or mac_q:
            QApplication.closeAllWindows()
            QApplication.quit()
            return True
        return False


class HelpShortcut(QObject):
    """Справка по сочетанию клавиш при любой раскладке клавиатуры (macOS).

    Клавиша определяется по физическому положению (виртуальный код клавиши «/» рядом с правым Shift),
    а не по символу: на русской раскладке на ней «.», и обычное сочетание Cmd+/ не срабатывало.
    Подходят Cmd+/, Cmd+Shift+/ (Cmd+?) и Cmd+Option+/.
    """

    MAC_SLASH_KEY = 44  # kVK_ANSI_Slash

    def __init__(self, controller: "MessengerApp"):
        super().__init__(QApplication.instance())
        self.controller = controller
        self.opened = False

    def eventFilter(self, obj, event):
        if event.type() not in (QEvent.Type.ShortcutOverride, QEvent.Type.KeyPress):
            return False
        cmd = bool(event.modifiers() & Qt.KeyboardModifier.ControlModifier)  # на macOS Qt называет Cmd «Control»
        if not cmd or event.nativeVirtualKey() != self.MAC_SLASH_KEY:
            return False
        if event.type() == QEvent.Type.ShortcutOverride:
            event.accept()  # не даём сработать обычному сочетанию меню — справку откроем один раз ниже
            return True
        if not self.opened:
            self.opened = True
            try:
                self.controller.open_help(QApplication.activeWindow())
            finally:
                self.opened = False
        return True


class MessengerApp:
    def __init__(self, module: SecurityModule):
        self.module = module
        self.main: MainWindow | None = None
        self.switching_user = False  # True, пока окна закрываются из-за выхода из системы, а не программы
        self.login_window = LoginWindow(module)
        self.login_window.logged_in.connect(self.show_main)
        # Любая форма при завершении сессии вызывает этот обработчик (см. common.guard)
        SessionHandler.callback = self.session_lost

    def start(self) -> None:
        self.login_window.show()

    def show_main(self) -> None:
        try:
            self.main = MainWindow(self.module, self)
        except Exception:  # окно не построилось — не оставляем пользователя без окон
            log.exception("Не удалось открыть главное окно")
            self.module.logout("error")
            self.login_window.show_message("Не удалось открыть главное окно. Подробности — в logs/app.log.")
            return
        self.login_window.hide()
        self.main.show()

    def _close_all(self) -> None:
        """Закрывает главное окно и все открытые формы (после выхода данные не должны оставаться на экране)."""
        self.switching_user = True
        try:
            for w in QApplication.topLevelWidgets():
                if w is not self.login_window and w is not self.main and w.isVisible():
                    w.close()
            if self.main:
                self.main.close()
                self.main.deleteLater()
                self.main = None
        finally:
            self.switching_user = False

    def logout(self) -> None:
        self.module.logout()
        self._close_all()
        self.login_window.show_message("Вы вышли из системы.")
        self.login_window.show()

    def session_lost(self, reason: str) -> None:
        """Сессия завершена (таймаут, блокировка, администратор) — возврат к окну входа."""
        if self.main is None:
            return
        self._close_all()
        self.login_window.show_message(f"{reason}. Войдите снова.")
        self.login_window.show()
        QMessageBox.information(self.login_window, "Сессия завершена", f"{reason}.\nВыполните вход повторно.")

    # ------------------------------------------------------------------ открытие форм
    @guard
    def open_profile(self, parent):
        ProfileDialog(self.module, self, parent).exec()

    @guard
    def open_change_password(self, parent):
        ChangePasswordDialog(self.module, parent).exec()

    @guard
    def open_alert(self, parent):
        AlertDialog(self.module, parent).exec()

    @guard
    def open_admin_panel(self, parent):
        AdminPanel(self.module, self, parent).exec()

    @guard
    def open_security_console(self, parent):
        SecurityConsole(self.module, self, parent).exec()

    @guard
    def open_reports(self, parent):
        ReportsWindow(self.module, parent).exec()

    def open_help(self, parent):
        HelpDialog(parent).exec()


def configure_app(app: QApplication) -> None:
    """Оформление программы: русский язык стандартных кнопок Qt, стиль Fusion, светлая палитра, стили окон."""
    app.setApplicationName("Защищённый корпоративный мессенджер")
    # Единое светлое оформление независимо от тёмной темы macOS / Windows:
    # иначе системная тема накладывается на цвета сообщений и даёт «дымку»
    # Русские надписи стандартных кнопок Qt («ОК», «Отмена» в диалогах ввода и выбора)
    QLocale.setDefault(QLocale(QLocale.Language.Russian, QLocale.Country.Russia))
    translator = QTranslator(app)
    if translator.load("qtbase_ru", QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)):
        app.installTranslator(translator)
    app.setStyle("Fusion")
    # Шрифт: на macOS Qt и так берёт системный San Francisco; в Windows — Segoe UI (Variable на Windows 11),
    # в Linux — Noto Sans / DejaVu Sans. Сглаживание букв — системное.
    if sys.platform == "win32":
        font = QFont()
        font.setFamilies(["Segoe UI Variable Text", "Segoe UI"])
        app.setFont(font)
    elif sys.platform.startswith("linux"):
        font = QFont()
        font.setFamilies(["Noto Sans", "DejaVu Sans"])
        app.setFont(font)
    palette = QPalette()
    for role, color in ((QPalette.ColorRole.Window, "#F5F7FA"), (QPalette.ColorRole.Base, "#FFFFFF"),
                        (QPalette.ColorRole.AlternateBase, "#F6F8FB"), (QPalette.ColorRole.Text, "#1F2937"),
                        (QPalette.ColorRole.WindowText, "#1F2937"), (QPalette.ColorRole.ButtonText, "#1F2937"),
                        (QPalette.ColorRole.Button, "#EEF1F5"), (QPalette.ColorRole.ToolTipBase, "#FFFFFF"),
                        (QPalette.ColorRole.ToolTipText, "#1F1F1F"), (QPalette.ColorRole.PlaceholderText, "#8C8C8C"),
                        (QPalette.ColorRole.Highlight, "#3767B1"), (QPalette.ColorRole.HighlightedText, "#FFFFFF")):
        palette.setColor(role, QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(STYLE)


def run(module: SecurityModule) -> int:
    app = QApplication.instance() or QApplication([])
    configure_app(app)
    # Программа завершается явно: закрытием окна входа или главного окна (см. closeEvent).
    # Автоматический выход «после закрытия последнего окна» отключён: при смене пользователя главное окно
    # закрывается раньше, чем открывается окно входа, и Qt мог завершить программу.
    app.setQuitOnLastWindowClosed(False)
    quit_shortcut = QuitShortcut(app)
    app.installEventFilter(quit_shortcut)
    controller = MessengerApp(module)
    help_shortcut = None
    if sys.platform == "darwin":
        help_shortcut = HelpShortcut(controller)
        app.installEventFilter(help_shortcut)
    controller.start()
    code = app.exec()
    if module.user:
        module.logout("app_closed")  # закрытие программы завершает сессию
    # Явная уборка объектов Qt до завершения Python: иначе на macOS порядок уничтожения окон, значка
    # в строке меню и самого приложения может привести к аварийному завершению (Segmentation fault).
    app.removeEventFilter(quit_shortcut)
    if help_shortcut:
        app.removeEventFilter(help_shortcut)
    if Notifier.tray:
        Notifier.tray.hide()
        Notifier.tray.deleteLater()
        Notifier.tray = None
    if controller.main:
        controller.main.timer.stop()
        controller.main.deleteLater()
    controller.login_window.deleteLater()
    app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    app.processEvents()
    return code
