"""Общие элементы интерфейса: стиль, обработка ошибок, заполнение таблиц, форматирование."""

import functools
import logging
from datetime import date, datetime

import sys

from PySide6.QtCore import QEasingCurve, QEvent, QObject, QPropertyAnimation, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QLabel,
    QMessageBox,
    QScroller,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from security_module.db import DatabaseError
from security_module.module import SecurityError, SessionExpired
from security_module.passwords import password_checks

log = logging.getLogger(__name__)

# Единый стиль приложения (Qt Style Sheets)
# Оформление: спокойные цвета, скругления, крупнее шрифт и больше «воздуха» — чтобы меньше уставали глаза.
# Основной цвет — приглушённый синий, текст — тёмно-серый вместо чистого чёрного.
STYLE = """
QWidget { font-size: 14px; }
QPushButton { padding: 7px 16px; border-radius: 8px; background: #3767B1; color: white; border: none;
    font-weight: 600; }
QPushButton:hover { background: #2F5A9C; }
QPushButton:pressed { background: #284E87; }
QPushButton:disabled { background: #B8BEC6; color: #F3F4F6; }
QPushButton[secondary="true"] { background: #EEF1F5; color: #1F2937; border: 1px solid #D5DBE3; }
QPushButton[secondary="true"]:hover { background: #E3E8EF; }
QPushButton[danger="true"] { background: #D64545; }
QPushButton[danger="true"]:hover { background: #BF3B3B; }
QPushButton[accent="true"] { background: #2E9E5B; }
QPushButton[accent="true"]:hover { background: #26864D; }
QPushButton[accent="true"]:pressed { background: #1F6F40; }
QPushButton[accent="true"]:disabled { background: #B8BEC6; }
QListWidget#chat { background: #EEF2EF; border: 1px solid #DCE3DE; border-radius: 10px; }
QLineEdit, QPlainTextEdit, QComboBox, QDateEdit, QDateTimeEdit, QSpinBox {
    padding: 6px 8px; border: 1px solid #D0D5DD; border-radius: 8px; background: #FFFFFF;
    selection-background-color: #C9DAF3; selection-color: #1F2937; }
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QDateEdit:focus, QDateTimeEdit:focus, QSpinBox:focus {
    border: 1px solid #3767B1; }
QListWidget, QTableWidget, QTextBrowser { border: 1px solid #E1E5EA; border-radius: 8px; background: #FFFFFF; }
QListWidget::item { padding: 6px 6px; border-radius: 6px; }
QListWidget::item:hover { background: #F1F5FA; }
QListWidget::item:selected { background: #E3ECF8; color: #1F2937; }
QTableWidget { gridline-color: #EEF1F4; selection-background-color: #E3ECF8; selection-color: #1F2937; }
QHeaderView::section { background: #F1F4F8; color: #374151; padding: 6px 8px; border: none;
    border-bottom: 1px solid #E1E5EA; font-weight: 600; }
QTabWidget::pane { border: 1px solid #E1E5EA; border-radius: 8px; top: -1px; background: #FFFFFF; }
QTabBar::tab { background: transparent; color: #4B5563; padding: 8px 14px; border: none;
    border-bottom: 2px solid transparent; }
QTabBar::tab:hover { color: #1F2937; }
QTabBar::tab:selected { color: #1F3864; border-bottom: 2px solid #3767B1; font-weight: 600; }
QScrollBar:vertical { width: 10px; background: transparent; margin: 0; }
QScrollBar:horizontal { height: 10px; background: transparent; margin: 0; }
QScrollBar::handle:vertical { background: #C7CDD4; border-radius: 4px; min-height: 32px; margin: 2px; }
QScrollBar::handle:horizontal { background: #C7CDD4; border-radius: 4px; min-width: 32px; margin: 2px; }
QScrollBar::handle:hover { background: #A9B1BB; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QToolTip { background: #1F2937; color: #FFFFFF; border: none; padding: 6px 8px; border-radius: 6px; }
QLabel[title="true"] { font-size: 19px; font-weight: 600; color: #1F2937; }
QLabel[muted="true"] { color: #6B7280; }
QLabel[stat="true"] { font-size: 24px; font-weight: 600; color: #3767B1; }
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
    smooth_scrolling(table)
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


def question_box(parent, title: str, text: str) -> tuple[QMessageBox, object]:
    """Окно вопроса с кнопками «Да» / «Нет» (надписи заданы явно, не зависят от языка системы)."""
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Question)
    box.setWindowTitle(title)
    box.setText(text)
    yes = box.addButton("Да", QMessageBox.ButtonRole.YesRole)
    no = box.addButton("Нет", QMessageBox.ButtonRole.NoRole)
    box.setDefaultButton(no)  # по умолчанию — безопасный вариант
    box.setEscapeButton(no)
    return box, yes


def ask_yes(parent, title: str, text: str) -> bool:
    box, yes = question_box(parent, title, text)
    box.exec()
    return box.clickedButton() is yes


# ------------------------------------------------------------------ горячие клавиши
# Справка: в Windows — F1, на macOS — Cmd+/ (клавиша «/» рядом с правым Shift; можно с Shift или Option).
# На Mac сочетание обрабатывает HelpShortcut в app.py по физической клавише — работает при любой раскладке.
# Qt на macOS сам читает «Ctrl» как клавишу Cmd.
HELP_SHORTCUT = "Ctrl+/" if sys.platform == "darwin" else "F1"
HELP_SHORTCUT_TEXT = "Cmd+/ (при любой раскладке)" if sys.platform == "darwin" else "F1"


# ------------------------------------------------------------------ плавная прокрутка
SCROLL_STEP_PX = 120  # на сколько точек прокручивает один «щелчок» колёсика мыши
SCROLL_ANIM_MS = 220


def smooth_scrolling(view) -> None:
    """Плавная прокрутка любой области (список, таблица, страница):

    - прокрутка по пикселям, а не по строкам — тачпад Mac (два пальца, инерция) двигает плавно;
    - колёсико мыши — с короткой анимацией вместо рывков на целую строку;
    - сенсорный экран — прокрутка пальцем с инерцией (QScroller).
    """
    if isinstance(view, QAbstractItemView):
        view.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        view.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        view.verticalScrollBar().setSingleStep(24)
    if sys.platform != "darwin":
        # Сенсорных экранов у Mac нет, а включённые жесты касания заставляют macOS присылать окну события
        # касаний трекпада параллельно с прокруткой — на краях страницы прокрутка от этого подвисала.
        QScroller.grabGesture(view.viewport(), QScroller.ScrollerGestureType.TouchGesture)
    view.viewport().installEventFilter(_WheelAnimator(view))


class _WheelAnimator(QObject):
    """Анимирует прокрутку колёсиком мыши; события тачпада (с точным смещением в точках) не трогает."""

    def __init__(self, view):
        super().__init__(view)
        self.view = view
        self.anim = QPropertyAnimation(view.verticalScrollBar(), b"value", self)
        self.anim.setDuration(SCROLL_ANIM_MS)
        self.anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.target = None

    def eventFilter(self, obj, event):
        if event.type() != QEvent.Type.Wheel:
            return False
        delta = event.angleDelta().y()
        # Жесты тачпада (и инерция после них) приходят частыми мелкими событиями с фазой прокрутки,
        # точным смещением в точках или «нецелым» шагом колёсика. Их нельзя анимировать: каждая новая
        # анимация перезапускала предыдущую, и прокрутка дёргалась. Такие события отдаём Qt как есть.
        trackpad = (event.phase() != Qt.ScrollPhase.NoScrollPhase or not event.pixelDelta().isNull()
                    or delta % 120 != 0)
        if trackpad and event.modifiers() == Qt.KeyboardModifier.NoModifier:
            if self.anim.state() == QPropertyAnimation.State.Running:
                self.anim.stop()  # жест после колёсика — останавливаем анимацию, чтобы не спорить с ним
            self.target = None
            return self.scroll_by_pixels(event)
        if trackpad or not delta or event.modifiers() != Qt.KeyboardModifier.NoModifier:
            if self.anim.state() == QPropertyAnimation.State.Running:
                self.anim.stop()
            self.target = None
            return False
        bar = self.view.verticalScrollBar()
        running = self.anim.state() == QPropertyAnimation.State.Running
        start = self.target if running and self.target is not None else bar.value()
        self.target = max(bar.minimum(), min(bar.maximum(), int(start - delta / 120 * SCROLL_STEP_PX)))
        self.anim.stop()
        self.anim.setStartValue(bar.value())
        self.anim.setEndValue(self.target)
        self.anim.start()
        return True

    def scroll_by_pixels(self, event) -> bool:
        """Жест тачпада: сдвигаем полосы прокрутки ровно на смещение жеста и всегда «съедаем» событие.

        Если отдать событие Qt, то на самом верху или внизу страницы полоса прокрутки не может сдвинуться,
        событие уходит родительским окнам, и вся инерционная «хвостовая» часть жеста обрабатывается
        впустую — прокрутка подвисала, пока инерция не закончится.
        """
        pixels = event.pixelDelta()
        if pixels.isNull():  # тачпад без точного смещения — переводим «щелчки» в точки
            angle = event.angleDelta()
            dx, dy = angle.x() / 120 * SCROLL_STEP_PX / 3, angle.y() / 120 * SCROLL_STEP_PX / 3
        else:
            dx, dy = pixels.x(), pixels.y()
        if dy:
            bar = self.view.verticalScrollBar()
            bar.setValue(bar.value() - round(dy))
        if dx:
            bar = self.view.horizontalScrollBar()
            bar.setValue(bar.value() - round(dx))
        return True


# ------------------------------------------------------------------ подсказка о сложности пароля
class PasswordHint(QLabel):
    """Требования к паролю с отметками ✓ / ✗, обновляются при вводе (как на современных сайтах)."""

    def __init__(self, field, min_length: int = 8, parent=None):
        super().__init__(parent)
        self.min_length = min_length
        self.setTextFormat(Qt.TextFormat.RichText)
        self.setWordWrap(True)
        field.textChanged.connect(self.update_for)
        self.update_for("")

    def update_for(self, password: str):
        lines = []
        for label, ok in password_checks(password, self.min_length):
            if not password:
                lines.append(f"<span style='color:#7F7F7F'>• {label}</span>")
            elif ok:
                lines.append(f"<span style='color:#548235'>✓ {label}</span>")
            else:
                lines.append(f"<span style='color:#C00000'>✗ {label}</span>")
        self.setText("Пароль:<br>" + "<br>".join(lines))
