"""Общие элементы интерфейса: стиль, обработка ошибок, заполнение таблиц, форматирование."""

import functools
import logging
from datetime import date, datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QMessageBox, QTableWidget, QTableWidgetItem, QWidget

from security_module.db import DatabaseError
from security_module.module import SecurityError, SessionExpired

log = logging.getLogger(__name__)

# Единый стиль приложения (Qt Style Sheets)
STYLE = """
QWidget { font-size: 13px; }
QPushButton { padding: 6px 14px; border-radius: 4px; background: #2F5496; color: white; border: none; }
QPushButton:hover { background: #3A64B0; }
QPushButton:disabled { background: #A6A6A6; }
QPushButton[secondary="true"] { background: #E7E6E6; color: #222; }
QPushButton[danger="true"] { background: #C00000; }
QLineEdit, QPlainTextEdit, QComboBox, QDateEdit, QSpinBox {
    padding: 5px; border: 1px solid #BFBFBF; border-radius: 4px; }
QListWidget, QTableWidget, QTextBrowser { border: 1px solid #D9D9D9; }
QHeaderView::section { background: #D9E2F3; padding: 4px; border: none; font-weight: bold; }
QLabel[title="true"] { font-size: 18px; font-weight: bold; color: #1F3864; }
QLabel[muted="true"] { color: #7F7F7F; }
QLabel[stat="true"] { font-size: 22px; font-weight: bold; color: #2F5496; }
"""


class SessionHandler:
    """Куда передать управление при завершении сессии (устанавливается приложением)."""

    callback = None


def guard(fn):
    """Декоратор для обработчиков кнопок: показывает ошибки модуля безопасности пользователю.

    SessionExpired — сессия завершена (таймаут, блокировка, выход администратором): возврат к окну входа.
    SecurityError — понятная ошибка (нет прав, неверные данные): предупреждение.
    DatabaseError — нет связи с сервером БД.
    """

    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        try:
            return fn(self, *args, **kwargs)
        except SessionExpired as exc:
            if SessionHandler.callback:
                SessionHandler.callback(str(exc))
        except SecurityError as exc:
            QMessageBox.warning(self if isinstance(self, QWidget) else None, "Модуль безопасности", str(exc))
        except DatabaseError as exc:
            QMessageBox.critical(self if isinstance(self, QWidget) else None, "Сервер недоступен", str(exc))
        except Exception as exc:  # непредвиденная ошибка: запись в лог и сообщение пользователю
            log.exception("Ошибка интерфейса")
            QMessageBox.critical(
                self if isinstance(self, QWidget) else None,
                "Ошибка",
                f"Произошла ошибка: {exc}\nПодробности записаны в журнал приложения.",
            )

    return wrapper


def fmt(value) -> str:
    """Приведение значения к строке для отображения в таблицах."""
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "да" if value else "нет"
    if isinstance(value, datetime):
        return value.astimezone().strftime("%d.%m.%Y %H:%M")
    if isinstance(value, date):
        return value.strftime("%d.%m.%Y")
    return str(value)


def make_table(headers: list[str], stretch_last: bool = True) -> QTableWidget:
    """Таблица только для чтения с выделением строк целиком."""
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.verticalHeader().setVisible(False)
    table.setAlternatingRowColors(True)
    header = table.horizontalHeader()
    header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    if stretch_last:
        header.setStretchLastSection(True)
    return table


def fill_table(table: QTableWidget, rows: list[list], keys: list | None = None) -> None:
    """Заполняет таблицу; keys — идентификаторы строк (сохраняются в первой ячейке)."""
    table.setRowCount(0)
    for r, row in enumerate(rows):
        table.insertRow(r)
        for c, value in enumerate(row):
            item = QTableWidgetItem(fmt(value))
            if c == 0 and keys is not None:
                item.setData(Qt.ItemDataRole.UserRole, keys[r])
            table.setItem(r, c, item)


def selected_key(table: QTableWidget):
    """Идентификатор выбранной строки или None."""
    row = table.currentRow()
    if row < 0 or table.item(row, 0) is None:
        return None
    return table.item(row, 0).data(Qt.ItemDataRole.UserRole)


def ask_yes(parent, title: str, text: str) -> bool:
    """Вопрос с кнопками «Да» / «Нет» (надписи заданы явно, не зависят от языка системы)."""
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Question)
    box.setWindowTitle(title)
    box.setText(text)
    yes = box.addButton("Да", QMessageBox.ButtonRole.YesRole)
    no = box.addButton("Нет", QMessageBox.ButtonRole.NoRole)
    box.setDefaultButton(no)  # по умолчанию — безопасный вариант
    box.setEscapeButton(no)
    box.exec()
    return box.clickedButton() is yes
