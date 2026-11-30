"""Форма 18. «Статистика» — панель мониторинга в стиле Grafana.

Показатели и графики за выбранный интервал (последние сутки / 7 / 30 / 90 дней или свой период),
автообновление и сохранение панели в PNG. Графики рисует security_module.dashboard_charts.
"""

import os
from datetime import date, datetime, time, timedelta
from pathlib import Path

os.environ.setdefault("QT_API", "pyside6")  # matplotlib должен использовать тот же Qt, что и программа

from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg  # noqa: E402
from matplotlib.figure import Figure  # noqa: E402
from PySide6.QtCore import QDate, QTimer  # noqa: E402
from PySide6.QtWidgets import (  # noqa: E402
    QComboBox,
    QDateEdit,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from messenger.common import guard  # noqa: E402
from security_module.dashboard_charts import BG, BORDER, MUTED, PANEL, TEXT, render_dashboard  # noqa: E402
from security_module.module import SecurityModule  # noqa: E402

RANGES = [
    ("Последние 24 часа", timedelta(days=1)),
    ("Последние 7 дней", timedelta(days=7)),
    ("Последние 30 дней", timedelta(days=30)),
    ("Последние 90 дней", timedelta(days=90)),
    ("Свой период…", None),
]
REFRESH = [("Автообновление: выкл", 0), ("каждые 10 с", 10), ("каждые 30 с", 30), ("каждую минуту", 60)]

DARK = f"""
QWidget#dashboard {{ background: {BG}; }}
QWidget#dashboard QLabel {{ color: {TEXT}; }}
QWidget#dashboard QComboBox, QWidget#dashboard QDateEdit {{
    background: {PANEL}; color: {TEXT}; border: 1px solid {BORDER}; border-radius: 3px; padding: 4px 8px; }}
QWidget#dashboard QComboBox QAbstractItemView {{ background: {PANEL}; color: {TEXT};
    selection-background-color: #3274D9; }}
QWidget#dashboard QPushButton {{ background: {PANEL}; color: {TEXT}; border: 1px solid {BORDER};
    border-radius: 3px; padding: 5px 12px; }}
QWidget#dashboard QPushButton:hover {{ border-color: #6E9FFF; }}
"""


class DashboardPage(QWidget):
    def __init__(self, module: SecurityModule, parent=None, load: bool = True):
        super().__init__(parent)
        self.module = module
        self.data: dict | None = None
        self.setObjectName("dashboard")
        self.setStyleSheet(DARK)

        self.range = QComboBox()
        for name, delta in RANGES:
            self.range.addItem(name, delta)
        self.range.setCurrentIndex(1)
        self.range.currentIndexChanged.connect(lambda _: self.range_changed())
        today = date.today()
        week_ago = today - timedelta(days=6)
        self.date_from = QDateEdit(QDate(week_ago.year, week_ago.month, week_ago.day))
        self.date_to = QDateEdit(QDate(today.year, today.month, today.day))
        for d in (self.date_from, self.date_to):
            d.setCalendarPopup(True)
            d.setDisplayFormat("dd.MM.yyyy")
            d.setVisible(False)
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
        for w in (self.range, self.date_from, self.date_to, self.refresh_box, btn_refresh, btn_png):
            bar.addWidget(w)

        self.figure = Figure(facecolor=BG)
        self.canvas = FigureCanvasQTAgg(self.figure)
        self.canvas.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.canvas.setMinimumSize(900, 560)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.addLayout(bar)
        layout.addWidget(self.canvas, 1)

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
        start = datetime.combine(self.date_from.date().toPython(), time.min).astimezone()
        end = datetime.combine(self.date_to.date().toPython() + timedelta(days=1), time.min).astimezone()
        return start, end

    def range_changed(self):
        custom = self.range.currentData() is None
        self.date_from.setVisible(custom)
        self.date_to.setVisible(custom)
        self.reload()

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
        self.data = self.module.dashboard_stats(start, end, touch=touch)
        self.updated.setText(f"обновлено {datetime.now():%H:%M:%S}")
        self.draw()

    def draw(self):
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
            self.figure.savefig(path, facecolor=BG, dpi=130)
            QMessageBox.information(self, "Статистика", f"Панель сохранена: {Path(path).name}")
