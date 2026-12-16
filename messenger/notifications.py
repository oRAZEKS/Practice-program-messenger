"""Всплывающие уведомления в стиле современных настольных приложений.

Внутри окна — карточки в правом нижнем углу (плавное появление, автоскрытие, щелчок открывает
переписку или нарушение). Когда окно программы не активно — дополнительно системное уведомление
и привлечение внимания к значку программы в Dock / панели задач.

Безопасность: текст сообщений в уведомления не попадает (ни во всплывающие карточки, ни в системный
центр уведомлений, где он мог бы сохраниться вне программы) — показывается только отправитель и число
новых сообщений.
"""

import logging
import subprocess
import sys

from PySide6.QtCore import QEasingCurve, QObject, QPoint, QPropertyAnimation, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from messenger import theme

# вид уведомления: (цвет полосы и значка, значок)
KINDS = {
    "message": ("#2F5496", "✉"),
    "success": ("#2E7D32", "✓"),
    "warning": ("#ED7D31", "!"),
    "danger": ("#C00000", "⚠"),
    "info": ("#5B9BD5", "i"),
}
log = logging.getLogger(__name__)
APP_TITLE = "Защищённый мессенджер"
SHOW_MS = 8000  # сколько уведомление видно (пока курсор над ним — не скрывается)
MAX_TOASTS = 4
MARGIN = 16


def app_icon() -> QIcon:
    """Значок программы (щит) — рисуется в коде, отдельный файл не нужен."""
    pix = QPixmap(64, 64)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    path = QPainterPath()
    path.moveTo(32, 4)
    path.lineTo(56, 13)
    path.cubicTo(56, 38, 46, 52, 32, 60)
    path.cubicTo(18, 52, 8, 38, 8, 13)
    path.closeSubpath()
    p.fillPath(path, QColor("#2F5496"))
    p.setPen(QColor("white"))
    f = QFont()
    f.setPixelSize(26)
    f.setBold(True)
    p.setFont(f)
    p.drawText(pix.rect().adjusted(0, -2, 0, 0), Qt.AlignmentFlag.AlignCenter, "✓")
    p.end()
    return QIcon(pix)


class Toast(QWidget):
    """Одна карточка уведомления."""

    clicked = Signal()
    closed = Signal()

    def __init__(self, parent: QWidget, title: str, text: str, kind: str = "info"):
        super().__init__(parent)
        color, glyph = KINDS.get(kind, KINDS["info"])
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedWidth(340)

        card = QFrame(self)
        card.setObjectName("toastCard")
        card.setStyleSheet(
            f"""#toastCard {{ background: {theme.color('toast_bg')}; border: 1px solid {theme.color('toast_border')};
                             border-left: 4px solid {color};
                             border-radius: 10px; }}
                QLabel {{ background: transparent; border: none; }}"""
        )
        shadow = QGraphicsDropShadowEffect(card)
        shadow.setBlurRadius(24)
        shadow.setOffset(0, 4)
        shadow.setColor(QColor(0, 0, 0, 60))
        card.setGraphicsEffect(shadow)

        badge = QLabel(glyph)
        badge.setFixedSize(32, 32)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        badge.setStyleSheet(
            f"background: {color}; color: white; border-radius: 16px; font-size: 15px; font-weight: bold;"
        )
        head = QLabel(title)
        head.setTextFormat(Qt.TextFormat.PlainText)  # заголовок и текст уведомления — не HTML
        head.setStyleSheet(f"font-weight: bold; font-size: 13px; color: {theme.color('toast_title')};")
        body = QLabel(text)
        body.setTextFormat(Qt.TextFormat.PlainText)
        body.setWordWrap(True)
        body.setStyleSheet(f"color: {theme.color('toast_text')}; font-size: 12px;")
        close = QPushButton("✕")
        close.setFixedSize(22, 22)
        close.setCursor(Qt.CursorShape.ArrowCursor)
        close.setToolTip("Закрыть")
        close.setStyleSheet(
            f"QPushButton {{ background: transparent; color: {theme.color('muted')}; padding: 0; font-size: 12px; }}"
            f"QPushButton:hover {{ color: {theme.color('text')}; background: {theme.color('hover')};"
            " border-radius: 11px; }"
        )
        close.clicked.connect(lambda: self.dismiss("закрыто крестиком"))

        texts = QVBoxLayout()
        texts.setSpacing(2)
        texts.addWidget(head)
        if text:
            texts.addWidget(body)
        row = QHBoxLayout(card)
        row.setContentsMargins(12, 10, 8, 10)
        row.setSpacing(10)
        row.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
        row.addLayout(texts, 1)
        row.addWidget(close, 0, Qt.AlignmentFlag.AlignTop)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(8, 6, 8, 10)  # место под тень
        outer.addWidget(card)
        self.adjustSize()

        # Анимация только положением (выезд справа и уезд вправо). Прозрачность через QGraphicsOpacityEffect
        # не используется: вместе с тенью карточки на macOS она даёт исчезающие или пустые уведомления.
        self.slide = QPropertyAnimation(self, b"pos", self)
        self.slide.setDuration(280)
        self.slide.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(lambda: self.dismiss())
        self.closing = False
        self.title = title

    def appear(self, target: QPoint) -> None:
        start = QPoint(self.parentWidget().width(), target.y())  # из-за правого края окна
        self.move(start)
        self.show()
        self.raise_()
        self._animate(start, target)
        self.timer.start(SHOW_MS)
        log.info("Уведомление показано: %s", self.title)

    def _animate(self, start: QPoint, end: QPoint, done=None) -> None:
        self.slide.stop()
        try:
            self.slide.finished.disconnect()
        except (RuntimeError, TypeError):
            pass
        self.slide.setStartValue(start)
        self.slide.setEndValue(end)
        if done:
            self.slide.finished.connect(done)
        self.slide.start()

    def move_to(self, target: QPoint) -> None:
        """Плавный сдвиг, когда соседнее уведомление закрылось."""
        if not self.closing:
            self._animate(self.pos(), target)

    def dismiss(self, reason: str = "время показа истекло") -> None:
        if self.closing:
            return
        log.info("Уведомление скрыто (%s): %s", reason, self.title)
        self.closing = True
        self.timer.stop()
        self._animate(self.pos(), QPoint(self.parentWidget().width() + 20, self.y()), self._finish)

    def _finish(self) -> None:
        self.hide()
        self.closed.emit()
        self.deleteLater()

    # пока курсор над уведомлением, оно не исчезает
    def enterEvent(self, event):
        self.timer.stop()
        super().enterEvent(event)

    def leaveEvent(self, event):
        if not self.closing:
            self.timer.start(2500)
        super().leaveEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
            self.dismiss("щелчок")
        super().mouseReleaseEvent(event)


def _applescript_str(value: str) -> str:
    """Строка для AppleScript: кавычки и обратные слэши экранируются, переводы строк убираются."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'


def system_notification(title: str, text: str) -> None:
    """Системное уведомление ОС (Центр уведомлений macOS / уведомления Windows).

    На macOS уведомление программы на Python через QSystemTrayIcon не показывается (интерпретатор не
    является «приложением» с разрешением на уведомления), поэтому используется штатная команда
    osascript «display notification». При первом уведомлении macOS может спросить разрешение.
    """
    if sys.platform == "darwin":
        script = (f"display notification {_applescript_str(text)} with title {_applescript_str(APP_TITLE)} "
                  f"subtitle {_applescript_str(title)} sound name \"Glass\"")
        try:
            subprocess.Popen(["osascript", "-e", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            log.info("Системное уведомление macOS: %s", title)
        except OSError as exc:
            log.warning("Системное уведомление не отправлено: %s", exc)
    elif Notifier.tray:
        Notifier.tray.showMessage(title, text, QSystemTrayIcon.MessageIcon.Information, SHOW_MS)
        log.info("Системное уведомление: %s", title)


class Notifier(QObject):
    """Стопка уведомлений в правом нижнем углу окна + системные уведомления."""

    tray: QSystemTrayIcon | None = None  # один значок на всё приложение (не пересоздаётся при смене пользователя)

    def __init__(self, window: QWidget):
        super().__init__(window)
        self.host = window
        self.toasts: list[Toast] = []
        if Notifier.tray is None and QSystemTrayIcon.isSystemTrayAvailable():
            Notifier.tray = QSystemTrayIcon(app_icon(), QApplication.instance())
            Notifier.tray.setToolTip("Защищённый корпоративный мессенджер")
        if Notifier.tray:
            try:
                Notifier.tray.messageClicked.disconnect()
            except (RuntimeError, TypeError):
                pass
            Notifier.tray.messageClicked.connect(self._bring_to_front)
            Notifier.tray.show()

    def notify(self, title: str, text: str = "", kind: str = "info", on_click=None, system: bool = True) -> None:
        if len(self.toasts) >= MAX_TOASTS:
            self.toasts[0].dismiss("слишком много уведомлений")
        toast = Toast(self.host, title, text, kind)
        if on_click:
            toast.clicked.connect(on_click)
        toast.closed.connect(lambda t=toast: self._remove(t))
        self.toasts.append(toast)
        toast.appear(self._position(len(self.toasts) - 1, toast))
        if system and not self.host.isActiveWindow():
            QApplication.alert(self.host)  # Dock / панель задач: программа требует внимания
            system_notification(title, text)

    def _position(self, index: int, toast: Toast) -> QPoint:
        """Координаты карточки: снизу вверх от правого нижнего угла (над строкой состояния)."""
        bottom = self.host.height() - MARGIN
        status = getattr(self.host, "statusBar", None)
        if status:
            bottom -= status().height()
        for t in self.toasts[:index]:
            bottom -= t.height()
        return QPoint(self.host.width() - toast.width() - MARGIN, bottom - toast.height())

    def relayout(self, animate: bool = False) -> None:
        """Вызывается главным окном при изменении размера — уведомления остаются в углу."""
        self._relayout(animate)

    def _relayout(self, animate: bool = True) -> None:
        for i, t in enumerate(self.toasts):
            target = self._position(i, t)
            if animate:
                t.move_to(target)
            else:
                # окно изменило размер (в том числе при первом показе): незаконченный выезд останавливаем,
                # иначе анимация довозила карточку к старому месту и уведомления налезали друг на друга
                t.slide.stop()
                if not t.closing:
                    t.move(target)

    def _remove(self, toast: Toast) -> None:
        if toast in self.toasts:
            self.toasts.remove(toast)
            self._relayout()

    def _bring_to_front(self) -> None:
        self.host.showNormal()
        self.host.raise_()
        self.host.activateWindow()

    def shutdown(self) -> None:
        """Выход из системы / закрытие окна: уведомления убираются сразу, без анимации."""
        for t in self.toasts:
            t.closing = True
            t.timer.stop()
            t.slide.stop()
            t.hide()
            t.deleteLater()
        self.toasts.clear()
        if Notifier.tray:
            try:
                Notifier.tray.messageClicked.disconnect()
            except (RuntimeError, TypeError):
                pass
            Notifier.tray.hide()
