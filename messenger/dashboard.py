"""Форма 18. «Статистика» — панель мониторинга в стиле Grafana.

Показатели и графики за выбранный интервал (последние сутки / 7 / 30 / 90 дней или свой период),
автообновление и сохранение панели в PNG. Графики рисует security_module.dashboard_charts.
"""

import os
from datetime import datetime, timedelta
from pathlib import Path

os.environ.setdefault("QT_API", "pyside6")  # matplotlib должен использовать тот же Qt, что и программа

from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg  # noqa: E402
from matplotlib.figure import Figure  # noqa: E402
from PySide6.QtCore import QDate, QDateTime, Qt, QTime, QTimer  # noqa: E402
from PySide6.QtWidgets import (  # noqa: E402
    QComboBox,
    QDateTimeEdit,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from messenger.common import guard, smooth_scrolling  # noqa: E402
from security_module.dashboard_charts import (  # noqa: E402
    BG,
    BORDER,
    MUTED,
    PANEL,
    TEXT,
    layout_height,
    render_dashboard,
)
from security_module.module import SecurityModule  # noqa: E402

RANGES = [
    ("Последние 15 минут", timedelta(minutes=15)),
    ("Последний час", timedelta(hours=1)),
    ("Последние 6 часов", timedelta(hours=6)),
    ("Последние 24 часа", timedelta(days=1)),
    ("Последние 7 дней", timedelta(days=7)),
    ("Последние 30 дней", timedelta(days=30)),
    ("Последние 90 дней", timedelta(days=90)),
    ("Последние 12 месяцев", timedelta(days=365)),
    ("Свой период…", None),
]
DEFAULT_RANGE = 4  # 7 дней
DPI = 100  # логических точек на дюйм: размеры панелей в dashboard_charts заданы в дюймах
STEPS = [("Шаг: авто", "auto"), ("Шаг: минута", "minute"), ("Шаг: час", "hour"), ("Шаг: день", "day"),
         ("Шаг: неделя", "week"), ("Шаг: месяц", "month")]
REFRESH = [("Автообновление: выкл", 0), ("каждые 10 с", 10), ("каждые 30 с", 30), ("каждую минуту", 60)]

DARK = f"""
QWidget#dashboard {{ background: {BG}; }}
QWidget#dashboard QLabel {{ color: {TEXT}; }}
QWidget#dashboard QComboBox, QWidget#dashboard QDateTimeEdit {{
    background: {PANEL}; color: {TEXT}; border: 1px solid {BORDER}; border-radius: 3px; padding: 4px 8px; }}
QWidget#dashboard QComboBox QAbstractItemView {{ background: {PANEL}; color: {TEXT};
    selection-background-color: #3274D9; }}
QWidget#dashboard QPushButton {{ background: {PANEL}; color: {TEXT}; border: 1px solid {BORDER};
    border-radius: 3px; padding: 5px 12px; }}
QWidget#dashboard QPushButton:hover {{ border-color: #6E9FFF; }}
"""


def qdatetime(value: datetime) -> QDateTime:
    return QDateTime(QDate(value.year, value.month, value.day), QTime(value.hour, value.minute))


class Canvas(FigureCanvasQTAgg):
    """Холст графиков, который не забирает себе прокрутку: колёсико и жесты тачпада уходят
    области прокрутки (иначе страница не листалась, пока курсор над графиками)."""

    def wheelEvent(self, event):
        event.ignore()


class DashboardPage(QWidget):
    def __init__(self, module: SecurityModule, parent=None, load: bool = True):
        super().__init__(parent)
        self.module = module
        self.data: dict | None = None
        self.setObjectName("dashboard")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)  # тёмный фон и у верхней строки
        self.setStyleSheet(DARK)

        self.range = QComboBox()
        for name, delta in RANGES:
            self.range.addItem(name, delta)
        self.range.setCurrentIndex(DEFAULT_RANGE)
        self.range.currentIndexChanged.connect(lambda _: self.range_changed())
        # Свой период — с точностью до минуты
        now = datetime.now().replace(second=0, microsecond=0)
        self.date_from = QDateTimeEdit(qdatetime(now - timedelta(days=1)))
        self.date_to = QDateTimeEdit(qdatetime(now))
        for d in (self.date_from, self.date_to):
            d.setCalendarPopup(True)
            d.setDisplayFormat("dd.MM.yyyy HH:mm")
            d.setVisible(False)
        self.apply_custom = QPushButton("Применить")
        self.apply_custom.clicked.connect(lambda: self.reload())
        self.apply_custom.setVisible(False)
        self.step = QComboBox()
        for name, code in STEPS:
            self.step.addItem(name, code)
        self.step.setToolTip("Шаг графиков «по времени»: каждая точка — минута, час, день, неделя или месяц")
        self.step.currentIndexChanged.connect(lambda _: self.reload())
        self.refresh_box = QComboBox()
        for name, sec in REFRESH:
            self.refresh_box.addItem(name, sec)
        self.refresh_box.currentIndexChanged.connect(lambda _: self.set_auto_refresh())
        btn_refresh = QPushButton("⟳ Обновить")
        btn_refresh.clicked.connect(lambda: self.reload())
        btn_png = QPushButton("Сохранить PNG…")
        btn_png.clicked.connect(lambda: self.save_png())
        self.updated = QLabel("")
        self.updated.setStyleSheet(f"color: {MUTED};")

        bar = QHBoxLayout()
        title = QLabel("📈 Статистика безопасности")
        title.setStyleSheet(f"color: {TEXT}; font-size: 16px; font-weight: bold;")
        bar.addWidget(title)
        bar.addStretch()
        bar.addWidget(self.updated)
        for w in (self.range, self.date_from, self.date_to, self.apply_custom, self.step, self.refresh_box,
                  btn_refresh, btn_png):
            bar.addWidget(w)

        # Холст с фиксированной высотой рядов внутри прокрутки: панели не сжимаются и подписи не налезают
        # друг на друга; на экранах Retina matplotlib сам рисует с удвоенной плотностью пикселей.
        self.figure = Figure(facecolor=BG, dpi=DPI)
        self.canvas = Canvas(self.figure)
        self.scroll = QScrollArea()
        self.scroll.setWidget(self.canvas)
        self.scroll.setWidgetResizable(False)
        self.scroll.setStyleSheet(f"QScrollArea {{ background: {BG}; border: none; }}")
        self.scroll.viewport().setStyleSheet(f"background: {BG};")
        smooth_scrolling(self.scroll)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.addLayout(bar)
        layout.addWidget(self.scroll, 1)

        self.auto = QTimer(self)
        self.auto.timeout.connect(lambda: self.reload(touch=False))
        self.redraw_timer = QTimer(self)  # перерисовка после изменения размера окна (не на каждый пиксель)
        self.redraw_timer.setSingleShot(True)
        self.redraw_timer.timeout.connect(lambda: self.draw())
        if load:
            self.reload()

    def interval(self) -> tuple[datetime, datetime]:
        delta = self.range.currentData()
        if delta is not None:
            end = datetime.now().astimezone()
            return end - delta, end
        start = self.date_from.dateTime().toPython().astimezone()
        end = self.date_to.dateTime().toPython().astimezone()
        return start, end

    def range_changed(self):
        custom = self.range.currentData() is None
        for w in (self.date_from, self.date_to, self.apply_custom):
            w.setVisible(custom)
        if not custom:
            self.reload()  # свой период применяется кнопкой «Применить», когда обе даты выбраны

    def set_auto_refresh(self):
        sec = self.refresh_box.currentData()
        self.auto.stop()
        if sec:
            self.auto.start(sec * 1000)

    @guard
    def reload(self, touch: bool = True):
        """Загрузка данных; автообновление вызывает с touch=False — сессия от этого не продлевается."""
        if not self.module.user:
            self.auto.stop()
            return
        start, end = self.interval()
        self.data = self.module.dashboard_stats(start, end, touch=touch, bucket=self.step.currentData())
        bucket_ru = {"minute": "минута", "hour": "час", "day": "день", "week": "неделя", "month": "месяц"}
        self.updated.setText(f"шаг — {bucket_ru[self.data['bucket']]} · обновлено {datetime.now():%H:%M:%S}")
        self.draw()

    def fit_canvas(self):
        """Ширина холста — по ширине окна, высота — сколько нужно раскладке (лишнее прокручивается)."""
        width = max(700, self.scroll.viewport().width())
        height = int(layout_height(width / DPI) * DPI)
        if (self.canvas.width(), self.canvas.height()) != (width, height):
            self.canvas.setFixedSize(width, height)

    def draw(self):
        self.fit_canvas()
        if self.data:
            render_dashboard(self.figure, self.data)
            self.canvas.draw_idle()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.redraw_timer.start(150)

    def hideEvent(self, event):
        self.auto.stop()  # автообновление только пока страница на экране
        super().hideEvent(event)

    def showEvent(self, event):
        super().showEvent(event)
        self.set_auto_refresh()

    def save_png(self):
        if not self.data:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить панель", f"statistics_{datetime.now():%Y%m%d_%H%M}.png",
                                              "PNG (*.png)")
        if path:
            self.figure.savefig(path, facecolor=BG, dpi=200)  # чёткая картинка для отчёта
            QMessageBox.information(self, "Статистика", f"Панель сохранена: {Path(path).name}")
