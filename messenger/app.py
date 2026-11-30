"""Контроллер приложения: переключение между окном входа и главным окном, открытие форм."""

import logging

from PySide6.QtCore import QEvent, QLibraryInfo, QLocale, QObject, QTranslator
from PySide6.QtGui import QColor, QKeySequence, QPalette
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
        if event.type() in (QEvent.Type.ShortcutOverride, QEvent.Type.KeyPress) and \
                event.matches(QKeySequence.StandardKey.Quit):
            QApplication.closeAllWindows()
            QApplication.quit()
            return True
        return False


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


def run(module: SecurityModule) -> int:
    app = QApplication.instance() or QApplication([])
    app.setApplicationName("Защищённый корпоративный мессенджер")
    # Единое светлое оформление независимо от тёмной темы macOS / Windows:
    # иначе системная тема накладывается на цвета сообщений и даёт «дымку»
    # Русские надписи стандартных кнопок Qt («ОК», «Отмена» в диалогах ввода и выбора)
    QLocale.setDefault(QLocale(QLocale.Language.Russian, QLocale.Country.Russia))
    translator = QTranslator(app)
    if translator.load("qtbase_ru", QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)):
        app.installTranslator(translator)
    app.setStyle("Fusion")
    palette = QPalette()
    for role, color in ((QPalette.ColorRole.Window, "#F7F7F7"), (QPalette.ColorRole.Base, "#FFFFFF"),
                        (QPalette.ColorRole.AlternateBase, "#F2F2F2"), (QPalette.ColorRole.Text, "#1F1F1F"),
                        (QPalette.ColorRole.WindowText, "#1F1F1F"), (QPalette.ColorRole.ButtonText, "#1F1F1F"),
                        (QPalette.ColorRole.Button, "#E7E6E6"), (QPalette.ColorRole.ToolTipBase, "#FFFFFF"),
                        (QPalette.ColorRole.ToolTipText, "#1F1F1F"), (QPalette.ColorRole.PlaceholderText, "#8C8C8C"),
                        (QPalette.ColorRole.Highlight, "#2F5496"), (QPalette.ColorRole.HighlightedText, "#FFFFFF")):
        palette.setColor(role, QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(STYLE)
    # Программа завершается явно: закрытием окна входа или главного окна (см. closeEvent).
    # Автоматический выход «после закрытия последнего окна» отключён: при смене пользователя главное окно
    # закрывается раньше, чем открывается окно входа, и Qt мог завершить программу.
    app.setQuitOnLastWindowClosed(False)
    quit_shortcut = QuitShortcut(app)
    app.installEventFilter(quit_shortcut)
    controller = MessengerApp(module)
    controller.start()
    code = app.exec()
    if module.user:
        module.logout("app_closed")  # закрытие программы завершает сессию
    # Явная уборка объектов Qt до завершения Python: иначе на macOS порядок уничтожения окон, значка
    # в строке меню и самого приложения может привести к аварийному завершению (Segmentation fault).
    app.removeEventFilter(quit_shortcut)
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
