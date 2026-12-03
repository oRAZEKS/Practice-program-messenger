"""Просмотр фото из переписки: масштаб, перемещение, листание фото и сохранение.

Управление (как в обычных просмотрщиках):
- колёсико или жест тачпада двумя пальцами — перемещение по увеличенному фото;
- Cmd/Ctrl + колёсико, щипок на тачпаде, кнопки «−» «+», клавиши «+» «−» — масштаб;
- перетаскивание мышью — перемещение; двойной щелчок — «по размеру окна» ↔ «100 %»;
- «0» — по размеру окна, «1» — 100 %; ← → — предыдущее и следующее фото переписки; Esc — закрыть.
"""

from collections.abc import Callable

from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QColor, QImage, QKeySequence, QPainter, QPixmap, QShortcut
from PySide6.QtWidgets import (
    QDialog,
    QGraphicsPixmapItem,
    QGraphicsScene,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
)

BG = "#1E1E1E"
ZOOM_STEP = 1.25
ZOOM_MIN, ZOOM_MAX = 0.05, 16.0


class PhotoView(QGraphicsView):
    """Область с фото: масштаб относительно курсора, перемещение перетаскиванием."""

    def __init__(self, viewer: "PhotoViewer"):
        super().__init__()
        self.viewer = viewer
        self.setScene(QGraphicsScene(self))
        self.photo = QGraphicsPixmapItem()
        self.photo.setTransformationMode(Qt.TransformationMode.SmoothTransformation)
        self.scene().addItem(self.photo)
        self.setRenderHints(QPainter.RenderHint.Antialiasing | QPainter.RenderHint.SmoothPixmapTransform)
        self.setBackgroundBrush(QColor(BG))
        self.setFrameShape(QGraphicsView.Shape.NoFrame)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setResizeAnchor(QGraphicsView.ViewportAnchor.AnchorViewCenter)
        self.fit_mode = True  # фото подстраивается под окно, пока пользователь сам не изменил масштаб

    def set_image(self, image: QImage):
        self.photo.setPixmap(QPixmap.fromImage(image))
        self.scene().setSceneRect(self.photo.boundingRect())
        self.fit()

    def zoom_level(self) -> float:
        return self.transform().m11()

    def set_zoom(self, level: float):
        level = max(ZOOM_MIN, min(ZOOM_MAX, level))
        factor = level / self.zoom_level()
        self.scale(factor, factor)
        self.viewer.show_zoom()

    def zoom_by(self, factor: float):
        self.fit_mode = False
        self.set_zoom(self.zoom_level() * factor)

    def fit(self):
        """По размеру окна, но не крупнее исходного размера (маленькое фото не растягивается)."""
        self.fit_mode = True
        rect = self.photo.boundingRect()
        if rect.isEmpty():
            return
        view = self.viewport().size()
        level = min(1.0, view.width() / rect.width(), view.height() / rect.height())
        self.resetTransform()
        self.set_zoom(level)
        self.centerOn(self.photo)

    def actual_size(self):
        self.fit_mode = False
        self.set_zoom(1.0)

    def wheelEvent(self, event):
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier:  # на Mac это Cmd
            steps = event.angleDelta().y() / 120
            if steps:
                self.zoom_by(ZOOM_STEP ** steps)
            event.accept()
            return
        super().wheelEvent(event)  # обычная прокрутка двигает увеличенное фото

    def viewportEvent(self, event):
        # Щипок двумя пальцами на тачпаде Mac
        if event.type() == QEvent.Type.NativeGesture and event.gestureType() == Qt.NativeGestureType.ZoomNativeGesture:
            self.zoom_by(1.0 + event.value())
            return True
        return super().viewportEvent(event)

    def mouseDoubleClickEvent(self, event):
        if self.fit_mode:
            self.actual_size()
        else:
            self.fit()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self.fit_mode:
            self.fit()


class PhotoViewer(QDialog):
    """Окно просмотра фото переписки.

    photos — сообщения с фото (по порядку), index — какое открыть,
    load(r) — расшифрованное фото сообщения, save(r) — сохранить файл (через модуль безопасности).
    """

    def __init__(self, photos: list[dict], index: int, load: Callable[[dict], QImage | None],
                 save: Callable[[dict], None], parent=None):
        super().__init__(parent)
        self.photos, self.index, self.load, self.save = photos, index, load, save
        self.setStyleSheet(f"QDialog {{ background: {BG}; }} QLabel {{ color: #DDDDDD; }}")
        self.view = PhotoView(self)

        self.caption = QLabel()
        self.counter = QLabel()
        self.zoom_label = QLabel()
        self.zoom_label.setMinimumWidth(50)
        self.btn_prev = QPushButton("◀")
        self.btn_next = QPushButton("▶")
        btn_out = QPushButton("−")
        btn_in = QPushButton("+")
        btn_fit = QPushButton("По размеру окна")
        btn_real = QPushButton("100 %")
        btn_save = QPushButton("Сохранить…")
        btn_close = QPushButton("Закрыть")
        self.btn_prev.setToolTip("Предыдущее фото (←)")
        self.btn_next.setToolTip("Следующее фото (→)")
        btn_out.setToolTip("Уменьшить (−, Cmd/Ctrl + колёсико, щипок)")
        btn_in.setToolTip("Увеличить (+, Cmd/Ctrl + колёсико, щипок)")
        btn_fit.setToolTip("Клавиша 0 или двойной щелчок по фото")
        btn_real.setToolTip("Клавиша 1 или двойной щелчок по фото")
        self.btn_prev.clicked.connect(lambda: self.step(-1))
        self.btn_next.clicked.connect(lambda: self.step(1))
        btn_out.clicked.connect(lambda: self.view.zoom_by(1 / ZOOM_STEP))
        btn_in.clicked.connect(lambda: self.view.zoom_by(ZOOM_STEP))
        btn_fit.clicked.connect(lambda: self.view.fit())
        btn_real.clicked.connect(lambda: self.view.actual_size())
        btn_save.clicked.connect(lambda: self.save(self.photos[self.index]))
        btn_close.clicked.connect(lambda: self.close())

        bar = QHBoxLayout()
        bar.addWidget(self.btn_prev)
        bar.addWidget(self.counter)
        bar.addWidget(self.btn_next)
        bar.addSpacing(12)
        bar.addWidget(self.caption, 1)
        for w in (btn_out, self.zoom_label, btn_in, btn_fit, btn_real, btn_save, btn_close):
            bar.addWidget(w)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 8)
        layout.addWidget(self.view, 1)
        layout.addLayout(bar)
        bar.setContentsMargins(10, 0, 10, 0)

        keys = {
            "Left": lambda: self.step(-1), "Right": lambda: self.step(1),
            "+": lambda: self.view.zoom_by(ZOOM_STEP), "=": lambda: self.view.zoom_by(ZOOM_STEP),
            "-": lambda: self.view.zoom_by(1 / ZOOM_STEP),
            "0": lambda: self.view.fit(), "1": lambda: self.view.actual_size(),
        }
        for key, action in keys.items():
            QShortcut(QKeySequence(key), self, activated=action)

        if parent and parent.screen():
            avail = parent.screen().availableGeometry()
            self.resize(int(avail.width() * 0.8), int(avail.height() * 0.85))
        else:
            self.resize(1200, 800)
        self.show_photo()

    def show_photo(self):
        r = self.photos[self.index]
        image = self.load(r)
        if image is not None:
            self.view.set_image(image)
        self.setWindowTitle(r["file_name"])
        sender = r.get("sender") or ""
        self.caption.setText(f"{r['file_name']} · {sender}")
        self.counter.setText(f"{self.index + 1} / {len(self.photos)}")
        self.btn_prev.setEnabled(self.index > 0)
        self.btn_next.setEnabled(self.index < len(self.photos) - 1)

    def step(self, delta: int):
        new = self.index + delta
        if 0 <= new < len(self.photos):
            self.index = new
            self.show_photo()

    def show_zoom(self):
        self.zoom_label.setText(f"{round(self.view.zoom_level() * 100)} %")
