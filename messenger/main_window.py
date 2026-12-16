"""Главное окно мессенджера: список собеседников и групп, переписка, отправка сообщений и файлов."""

from pathlib import Path

from PySide6.QtCore import QPointF, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import (
    QAction,
    QActionGroup,
    QColor,
    QCursor,
    QFont,
    QFontMetrics,
    QImage,
    QKeyEvent,
    QKeySequence,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
)
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QStyledItemDelegate,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from messenger import theme
from messenger.common import HELP_SHORTCUT, ask_yes, fmt, guard, smooth_scrolling
from messenger.dashboard import DashboardPage
from messenger.notifications import Notifier
from messenger.photo_viewer import PhotoViewer
from messenger.security_windows import (
    AuditPage,
    IncidentsWindow,
    RulesWindow,
    ViolationsPage,
    violation_cells,
)
from security_module.constants import APP_NAME, APP_VERSION, ROLE_RU
from security_module.extract import is_image_name
from security_module.module import SecurityError, SecurityModule, SessionExpired

STAGE_TABS = {"new": "⚠ Новые", "in_work": "🔧 В работе", "closed": "✅ Закрытые"}
DONE_RU = {"block": "заблокировано", "warn": "отправлено с предупреждением", "log": "записано в журнал"}
POLL_MS = 3000  # период фонового обновления переписки, мс
TICK_SIZE = QSize(20, 14)
IMAGE_ROLE = Qt.ItemDataRole.UserRole + 1  # миниатюра картинки у сообщения с фото
MINE_ROLE = Qt.ItemDataRole.UserRole + 2  # своё сообщение (пузырь справа)
TICK_ROLE = Qt.ItemDataRole.UserRole + 3  # отметка своего сообщения: "sent" — доставлено, "read" — прочитано
THUMB_W, THUMB_H = 300, 220  # наибольший размер миниатюры в переписке, точки


def tick_icon(read: bool) -> QPixmap:
    """Отметка у своего сообщения: одна галочка — доставлено, две галочки «одна в другой» — прочитано.

    Рисуется вектором с двойной плотностью пикселей, чтобы на экранах Retina линии были чёткими.
    """
    ratio = 2
    pix = QPixmap(TICK_SIZE.width() * ratio, TICK_SIZE.height() * ratio)
    pix.setDevicePixelRatio(ratio)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(theme.color("tick_read" if read else "tick_sent")), 1.7)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    # первая галочка: короткий штрих вниз и длинный вверх
    first = QPainterPath(QPointF(2, 7.5))
    first.lineTo(5.5, 11)
    first.lineTo(12.5, 3)
    p.drawPath(first)
    if read:
        # вторая галочка сдвинута вправо; её короткий штрих прячется под первой — получается «галочка в галочке»
        second = QPainterPath(QPointF(8.5, 9.5))
        second.lineTo(10, 11)
        second.lineTo(17, 3)
        p.drawPath(second)
    p.end()
    return pix


class MessageDelegate(QStyledItemDelegate):
    """Сообщение в переписке — «пузырь» со скруглёнными углами, как в современных мессенджерах.

    - пузырь по ширине текста (не шире 72 % окна): свои — справа, мятные; чужие — слева, белые;
    - сверху мелким серым шрифтом — кто и когда, у своих в личной переписке — галочки доставки/прочтения;
    - ниже — текст сообщения обычным шрифтом; у фото — миниатюра со скруглёнными углами.
    Высота строки считается здесь же (sizeHint), поэтому при изменении ширины окна пузыри перестраиваются.
    """

    PAD_X, PAD_Y, GAP, MARGIN, RADIUS = 12, 8, 4, 10, 12

    def __init__(self, view):
        super().__init__(view)
        self.view = view
        self.ticks: dict[tuple[str, bool], QPixmap] = {}  # галочки, нарисованные цветами каждой темы

    def tick_pixmap(self, read: bool) -> QPixmap:
        key = (theme.current(), read)
        if key not in self.ticks:
            self.ticks[key] = tick_icon(read)
        return self.ticks[key]

    @staticmethod
    def thumb_size(pix: QPixmap) -> QSize:
        ratio = pix.devicePixelRatio()
        return QSize(round(pix.width() / ratio), round(pix.height() / ratio))

    def fonts(self) -> tuple[QFont, QFont]:
        body = QFont(self.view.font())
        head = QFont(body)
        if body.pixelSize() > 0:  # размер задан стилем в пикселях (font-size: 14px)
            head.setPixelSize(max(9, round(body.pixelSize() * 0.85)))
        else:
            head.setPointSizeF(max(8.0, body.pointSizeF() * 0.85))
        return head, body

    def layout(self, rect: QRect, index) -> dict:
        """Где что рисуется внутри строки списка: пузырь, подпись, галочки, текст, фото."""
        head_font, body_font = self.fonts()
        hfm, bfm = QFontMetrics(head_font), QFontMetrics(body_font)
        header, _, body = (index.data(Qt.ItemDataRole.DisplayRole) or "").partition("\n")
        tick = index.data(TICK_ROLE)
        tick_w = TICK_SIZE.width() + 4 if tick else 0
        pix = index.data(IMAGE_ROLE)
        thumb = self.thumb_size(pix) if pix else QSize(0, 0)
        mine = bool(index.data(MINE_ROLE))

        inner_max = max(180, int(rect.width() * 0.72)) - 2 * self.PAD_X
        header = hfm.elidedText(header, Qt.TextElideMode.ElideRight, inner_max - tick_w)
        header_w = hfm.horizontalAdvance(header) + tick_w
        flags = int(Qt.TextFlag.TextWordWrap) | int(Qt.AlignmentFlag.AlignLeft)
        body_box = bfm.boundingRect(QRect(0, 0, inner_max, 100_000), flags, body) if body else QRect()
        inner_w = max(header_w, body_box.width(), thumb.width())

        height = self.PAD_Y + hfm.height()
        if body:
            height += self.GAP + body_box.height()
        if pix:
            height += self.GAP + 2 + thumb.height()
        height += self.PAD_Y
        width = inner_w + 2 * self.PAD_X
        x = rect.right() - self.MARGIN - width + 1 if mine else rect.left() + self.MARGIN
        bubble = QRect(x, rect.top() + 2, width, height)
        left, y = x + self.PAD_X, bubble.top() + self.PAD_Y
        head_rect = QRect(left, y, inner_w, hfm.height())
        y += hfm.height()
        body_rect = QRect()
        if body:
            body_rect = QRect(left, y + self.GAP, inner_w, body_box.height())
            y = body_rect.bottom() + 1
        thumb_rect = QRect()
        if pix:
            tx = left + inner_w - thumb.width() if mine else left
            thumb_rect = QRect(tx, y + self.GAP + 2, thumb.width(), thumb.height())
        return {"bubble": bubble, "head": head_rect, "header": header, "body": body_rect, "text": body,
                "thumb": thumb_rect, "pix": pix, "tick": tick, "mine": mine,
                "fonts": (head_font, body_font), "flags": flags, "row_h": height + 4}

    def sizeHint(self, option, index):
        width = self.view.viewport().width()
        return QSize(width - 2, self.layout(QRect(0, 0, width, 0), index)["row_h"])

    def paint(self, painter, option, index):
        g = self.layout(option.rect, index)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        painter.setBrush(QColor(theme.color("my_bubble" if g["mine"] else "their_bubble")))
        painter.setPen(QPen(QColor(theme.color("my_border" if g["mine"] else "their_border")), 1))
        painter.drawRoundedRect(g["bubble"].toRectF().adjusted(0.5, 0.5, -0.5, -0.5), self.RADIUS, self.RADIUS)

        head_font, body_font = g["fonts"]
        painter.setFont(head_font)
        painter.setPen(QColor(theme.color("meta")))
        painter.drawText(g["head"], int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter), g["header"])
        if g["tick"]:
            h = g["head"]
            pix = self.tick_pixmap(g["tick"] == "read")
            painter.drawPixmap(QRect(h.right() - TICK_SIZE.width() + 1, h.center().y() - TICK_SIZE.height() // 2,
                                     TICK_SIZE.width(), TICK_SIZE.height()), pix)
        if g["text"]:
            painter.setFont(body_font)
            painter.setPen(QColor(theme.color("body")))
            painter.drawText(g["body"], g["flags"], g["text"])
        if g["pix"]:
            clip = QPainterPath()
            clip.addRoundedRect(g["thumb"].toRectF(), 8, 8)
            painter.setClipPath(clip)  # скруглённые углы, как у фото в мессенджерах
            painter.drawPixmap(g["thumb"], g["pix"])
        painter.restore()


class MessageInput(QPlainTextEdit):
    """Поле ввода сообщения: Enter — отправить, Shift+Enter — перенос строки (как в привычных мессенджерах)."""
    submitted = Signal()

    def keyPressEvent(self, event: QKeyEvent):
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and \
                not event.modifiers() & Qt.KeyboardModifier.ShiftModifier:
            self.submitted.emit()
            return
        super().keyPressEvent(event)


class MainWindow(QMainWindow):
    """Форма 3. Главное окно системы обмена сообщениями."""

    def __init__(self, module: SecurityModule, app):
        super().__init__()
        self.module = module
        self.app = app  # контроллер приложения: открывает остальные окна
        self.current: tuple[str, int, str] | None = None  # (тип, id, название) открытой переписки
        self.shown_state = None  # (последнее сообщение, число прочитанных своих) — чтобы не перерисовывать зря
        self.last_violation = module.last_violation_id() if module.has("audit.view") else 0
        self.new_violations = 0

        user = module.user
        self.setWindowTitle(f"{APP_NAME} v{APP_VERSION} — {user['full_name']} ({ROLE_RU[user['role']]})")
        self.resize(1000, 650)
        self._build_menu()

        # ---- левая панель: поиск и список собеседников / групп
        self.search = QLineEdit(placeholderText="Поиск собеседника…")
        self.search.textChanged.connect(lambda: self.render_contacts())
        self.contacts = QListWidget()
        smooth_scrolling(self.contacts)
        self.contacts.currentItemChanged.connect(lambda cur, prev: self.open_chat(cur))
        left = QWidget()
        lv = QVBoxLayout(left)
        lv.setContentsMargins(0, 0, 0, 0)
        lv.addWidget(QLabel("<b>Собеседники и группы</b>"))
        lv.addWidget(self.search)
        lv.addWidget(self.contacts)

        # ---- правая панель: переписка и поле ввода
        self.header = QLabel("Выберите собеседника слева")
        self.header.setTextFormat(Qt.TextFormat.PlainText)  # имя собеседника или группы — не HTML
        self.header.setProperty("title", True)
        self.messages = QListWidget()
        self.messages.setObjectName("chat")  # мягкий серо-зелёный фон переписки (стиль — в common.STYLE)
        smooth_scrolling(self.messages)
        self.messages.setWordWrap(True)
        self.messages.setSpacing(4)
        # Сообщения не выделяются при щелчке: выделение накладывало полупрозрачную подсветку на «пузырь».
        # Контекстное меню и двойной щелчок по файлу работают без выделения.
        self.messages.setSelectionMode(QListWidget.SelectionMode.NoSelection)
        self.messages.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.messages.setItemDelegate(MessageDelegate(self.messages))
        self.messages.setResizeMode(QListWidget.ResizeMode.Adjust)  # пузыри перестраиваются по ширине окна
        self.messages.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.images: dict[int, QImage | None] = {}  # расшифрованные фото переписки (None — показать нельзя)
        self.viewer_open = False
        self.messages.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.messages.customContextMenuRequested.connect(self.message_menu)
        self.messages.itemClicked.connect(self.open_photo_at_click)
        self.messages.itemDoubleClicked.connect(self.download_item)
        self.input = MessageInput(placeholderText="Сообщение… (Enter — отправить, Shift+Enter — новая строка)")
        self.input.setFixedHeight(80)
        self.input.submitted.connect(lambda: self.send())
        self.btn_send = QPushButton("Отправить")
        self.btn_send.setProperty("accent", True)  # главная кнопка окна — зелёная
        self.btn_send.clicked.connect(lambda: self.send())
        self.btn_file = QPushButton("📎 Файл")
        self.btn_file.setProperty("secondary", True)
        self.btn_file.clicked.connect(lambda: self.send_file())
        buttons = QVBoxLayout()
        buttons.addWidget(self.btn_send)
        buttons.addWidget(self.btn_file)
        bottom = QHBoxLayout()
        bottom.addWidget(self.input)
        bottom.addLayout(buttons)
        right = QWidget()
        rv = QVBoxLayout(right)
        rv.setContentsMargins(0, 0, 0, 0)
        rv.addWidget(self.header)
        rv.addWidget(self.messages)
        rv.addLayout(bottom)

        splitter = QSplitter()
        splitter.addWidget(left)
        splitter.addWidget(right)
        splitter.setSizes([280, 720])

        # ---- верхняя строка: текущий пользователь и версия программы
        top = QHBoxLayout()
        who = QLabel(f"👤 {user['full_name']} · {ROLE_RU[user['role']]}")
        version = QLabel(f"Версия {APP_VERSION}")
        version.setProperty("muted", True)
        version.setToolTip("Версия программы; изменения описаны в файле CHANGELOG.md")
        btn_logout = QPushButton("Выйти")
        btn_logout.setProperty("secondary", True)
        btn_logout.setToolTip("Завершить сеанс и вернуться к окну входа")
        btn_logout.clicked.connect(lambda: self.app.logout())
        top.addWidget(who)
        top.addStretch()
        top.addWidget(version)
        top.addWidget(btn_logout)
        central = QWidget()
        cv = QVBoxLayout(central)
        cv.addLayout(top)
        self.tabs: QTabWidget | None = None
        self.stage_counts: dict | None = None  # числа на вкладках этапов — чтобы не перерисовывать зря
        if module.has("audit.view"):
            # Специалисту по ИБ нарушения и журнал аудита доступны сразу — отдельной вкладкой главного окна
            self.tabs = QTabWidget()
            self.tabs.addTab(splitter, "💬 Переписка")
            self.tabs.addTab(self._build_security_tab(), "🛡 Безопасность")
            self.tabs.currentChanged.connect(lambda i: self.security_tab_opened() if i == 1 else None)
            cv.addWidget(self.tabs, 1)
        else:
            cv.addWidget(splitter, 1)
        self.setCentralWidget(central)
        self.set_input_enabled(False)

        self.status = QLabel("")
        self.statusBar().addPermanentWidget(self.status)
        self.statusBar().showMessage("Переписка защищена: DLP-контроль, шифрование AES-256-GCM, журнал аудита")

        self.notifier = Notifier(self)
        self.prev_unread: dict | None = None  # непрочитанные на прошлом обновлении — чтобы заметить новые
        self.contact_rows: list[dict] = []
        self.refresh_contacts(touch=True)
        # Фоновое обновление: новые сообщения и (для специалиста по ИБ) новые нарушения
        self.timer = QTimer(self)
        self.timer.timeout.connect(lambda: self.poll())
        self.timer.start(POLL_MS)

    # ------------------------------------------------------------------ меню
    def _build_menu(self):
        m = self.module
        # На macOS Qt по умолчанию переносит меню в общую строку меню вверху экрана — там его трудно найти
        # и оно не попадает на снимок окна. Показываем меню внутри окна на всех системах одинаково.
        self.menuBar().setNativeMenuBar(False)
        file_menu = self.menuBar().addMenu("Файл")
        self._action(file_menu, "Личный кабинет", lambda: self.app.open_profile(self), "Ctrl+P")
        self._action(file_menu, "Сменить пароль", lambda: self.app.open_change_password(self))
        file_menu.addSeparator()
        self._action(file_menu, "Выйти из системы", lambda: self.app.logout(), "Ctrl+Shift+L")

        service = self.menuBar().addMenu("Сервис")
        if m.has("users.manage"):
            self._action(service, "Панель администратора", lambda: self.app.open_admin_panel(self))
        if m.has("audit.view"):
            self.console_action = self._action(service, "Консоль безопасности", lambda: self.open_console())
        if m.has("complaint.create"):
            self._action(service, "Сообщить об инциденте ИБ…", lambda: self.app.open_alert(self))
        if m.allowed_reports():
            self._action(service, "Отчёты", lambda: self.app.open_reports(self))

        view = self.menuBar().addMenu("Вид")
        themes = view.addMenu("Тема оформления")
        group = QActionGroup(self)
        self.theme_actions: dict[str, QAction] = {}
        for code, name in theme.MODES.items():
            action = QAction(name, self, checkable=True)
            action.setMenuRole(QAction.MenuRole.NoRole)
            action.triggered.connect(lambda _checked=False, c=code: self.choose_theme(c))
            group.addAction(action)
            themes.addAction(action)
            self.theme_actions[code] = action
        self.theme_actions[theme.mode()].setChecked(True)
        theme.changed.connect(self.on_theme_changed)

        help_menu = self.menuBar().addMenu("Справка")
        self._action(help_menu, "Справка по системе", lambda: self.app.open_help(self), HELP_SHORTCUT)

    def choose_theme(self, code: str):
        theme.apply(QApplication.instance(), code, save=True)

    def on_theme_changed(self, _name: str):
        """Тема сменилась (из меню, личного кабинета или вместе с системой) — перерисовать переписку."""
        if theme.mode() in self.theme_actions:
            self.theme_actions[theme.mode()].setChecked(True)
        self.messages.viewport().update()

    def _action(self, menu: QMenu, text: str, slot, shortcut: str | None = None) -> QAction:
        action = QAction(text, self)
        # На macOS Qt по названию переносит пункты вроде «Выйти»/«Настройки» в меню приложения «Python» —
        # запрещаем, чтобы все пункты оставались в меню окна.
        action.setMenuRole(QAction.MenuRole.NoRole)
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        action.triggered.connect(slot)
        menu.addAction(action)
        return action

    def _build_security_tab(self) -> QWidget:
        """Вкладка специалиста по ИБ: нарушения и журнал аудита + быстрый переход к остальным функциям."""
        m = self.module
        quick = QHBoxLayout()
        for text, slot in (
            ("🚨 Инциденты", lambda: self.open_incidents()),
            ("🛡 DLP-правила", lambda: RulesWindow(m, self).exec()),
            ("📊 Отчёты", lambda: self.app.open_reports(self)),
            ("Консоль безопасности…", lambda: self.open_console()),
        ):
            btn = QPushButton(text)
            btn.setProperty("secondary", True)
            btn.clicked.connect(slot)
            quick.addWidget(btn)
        quick.addStretch()
        # Нарушения разнесены по этапам разбора: новые → в работе → закрытые (каждое — только на одной вкладке)
        self.violation_pages = {stage: ViolationsPage(m, load=False, stage=stage) for stage in STAGE_TABS}
        self.violations_page = self.violation_pages["new"]
        for page in self.violation_pages.values():
            page.stage_changed.connect(lambda: self.update_stage_titles())
        self.audit_page = AuditPage(m, load=False)
        self.security_pages = QTabWidget()
        for stage, page in self.violation_pages.items():
            self.security_pages.addTab(page, STAGE_TABS[stage])
        self.security_pages.addTab(self.audit_page, "📜 Журнал аудита")
        self.stats_page = DashboardPage(m, load=False)
        self.security_pages.addTab(self.stats_page, "📈 Статистика")
        self.security_pages.currentChanged.connect(lambda _: self.security_tab_opened())
        tab = QWidget()
        tv = QVBoxLayout(tab)
        tv.addLayout(quick)
        tv.addWidget(self.security_pages, 1)
        return tab

    def security_tab_opened(self):
        """Данные вкладки загружаются при её открытии; счётчик новых нарушений сбрасывается."""
        page = self.security_pages.currentWidget()
        if page is self.audit_page:
            self.audit_page.reload(reset=True)
        else:
            page.reload()
            if page is self.violations_page:
                self.reset_violation_counter()
        self.update_stage_titles()

    @guard
    def update_stage_titles(self):
        """Названия вкладок с числом нарушений: «⚠ Новые (3)», «🔧 В работе (1)», «✅ Закрытые (5)».

        Вызывается при каждом фоновом обновлении (раз в 3 с), поэтому числа меняются сразу, когда
        нарушение берут в работу или закрывают — в этом окне, в консоли или на другом компьютере.
        Если изменилось число на открытой сейчас вкладке этапа, её таблица тоже обновляется.
        """
        counts = dict(self.module.violation_counts(touch=False))
        if counts == self.stage_counts:
            return
        before, self.stage_counts = self.stage_counts, counts
        for i, stage in enumerate(STAGE_TABS):
            self.security_pages.setTabText(i, f"{STAGE_TABS[stage]} ({counts[stage]})")
        page = self.security_pages.currentWidget()
        if before is not None and self.tabs and self.tabs.currentIndex() == 1:
            for stage, stage_page in self.violation_pages.items():
                if stage_page is page and before.get(stage) != counts[stage]:
                    page.reload()

    def open_incidents(self):
        IncidentsWindow(self.module, self).exec()
        self.update_stage_titles()  # инциденты могли взять в работу или закрыть — числа на вкладках сразу

    def reset_violation_counter(self):
        self.new_violations = 0
        self.console_action.setText("Консоль безопасности")
        self.status.setText("")
        if self.tabs:
            self.tabs.setTabText(1, "🛡 Безопасность")

    def open_console(self):
        self.reset_violation_counter()
        self.app.open_security_console(self)

    # ------------------------------------------------------------------ собеседники
    @guard
    def refresh_contacts(self, touch: bool = False):
        self.contact_rows = self.module.contacts(touch=touch)
        self.notify_new_messages()
        self.render_contacts()

    def notify_new_messages(self):
        """Уведомление о новых сообщениях: от кого и сколько (текст сообщения не показывается)."""
        unread = {(c["kind"], c["id"]): c["unread"] for c in self.contact_rows}
        if self.prev_unread is not None:
            opened = self.current[:2] if self.current else None
            for c in self.contact_rows:
                key = (c["kind"], c["id"])
                added = c["unread"] - self.prev_unread.get(key, 0)
                if added <= 0 or (key == opened and self.isActiveWindow()):
                    continue  # переписка открыта перед глазами — уведомлять не о чем
                title = ("Группа #" if c["kind"] == "g" else "") + c["title"]
                text = plural(c["unread"], "новое сообщение", "новых сообщения", "новых сообщений")
                self.notifier.notify(title, text, "message", on_click=lambda k=key: self.select_contact(k))
        else:
            total, chats = sum(unread.values()), sum(1 for n in unread.values() if n)
            if total:  # при входе — сводка о том, что пришло, пока пользователя не было
                self.notifier.notify(
                    "С возвращением!",
                    f"{plural(total, 'непрочитанное сообщение', 'непрочитанных сообщения', 'непрочитанных сообщений')}"
                    f" в {plural(chats, 'переписке', 'переписках', 'переписках')}",
                    "message", system=False,
                )
        self.prev_unread = unread

    def select_contact(self, key: tuple[str, int]):
        """Открыть переписку по щелчку на уведомлении."""
        self.notifier._bring_to_front()
        if self.tabs:
            self.tabs.setCurrentIndex(0)
        if self.search.text():
            self.search.clear()
        for i in range(self.contacts.count()):
            item = self.contacts.item(i)
            if tuple(item.data(Qt.ItemDataRole.UserRole)[:2]) == key:
                self.contacts.setCurrentItem(item)
                return

    def render_contacts(self):
        """Перерисовка списка: у собеседников с непрочитанными сообщениями — «● N» и полужирный шрифт.

        Число непрочитанных хранится в БД, поэтому сохраняется после выхода и повторного входа.
        """
        selected = self.current[:2] if self.current else None
        query = self.search.text().strip().lower()
        self.contacts.blockSignals(True)
        self.contacts.clear()
        for c in self.contact_rows:
            if query and query not in c["title"].lower():
                continue
            key = (c["kind"], c["id"])
            unread = c["unread"] if key != selected else 0
            title = ("👥 #" if c["kind"] == "g" else "👤 ") + c["title"] + (f"  ● {unread}" if unread else "")
            item = QListWidgetItem(title)
            item.setData(Qt.ItemDataRole.UserRole, (c["kind"], c["id"], c["title"]))
            if unread:
                f = item.font()
                f.setBold(True)
                item.setFont(f)
            self.contacts.addItem(item)
            if key == selected:
                self.contacts.setCurrentItem(item)
        self.contacts.blockSignals(False)

    # ------------------------------------------------------------------ переписка
    def set_input_enabled(self, enabled: bool):
        for w in (self.input, self.btn_send, self.btn_file):
            w.setEnabled(enabled)

    @guard
    def open_chat(self, item: QListWidgetItem | None):
        if item is None:
            return
        kind, cid, title = item.data(Qt.ItemDataRole.UserRole)
        self.current = (kind, cid, title)
        self.shown_state = None
        self.header.setText(("Группа #" if kind == "g" else "") + title)
        self.set_input_enabled(True)
        self.load_messages(touch=True)
        # переписка прочитана — сразу убрать «● N» и полужирный шрифт у собеседника, не дожидаясь обновления
        item.setText(item.text().split("  ●")[0])
        font = item.font()
        font.setBold(False)
        item.setFont(font)

    @guard
    def load_messages(self, touch: bool = False):
        if not self.current:
            return
        kind, cid, _ = self.current
        rows = self.module.conversation(kind, cid, touch=touch)
        me = self.module.user["id"]
        state = (rows[-1]["id"] if rows else 0, sum(1 for r in rows if r["sender_id"] == me and r["read_at"]))
        if not touch and state == self.shown_state:
            return  # ни новых сообщений, ни новых отметок о прочтении — не перерисовываем
        self.shown_state = state
        self.messages.clear()
        for r in rows:
            mine = r["sender_id"] == me
            text = r["text"]
            thumb = None
            if r["file_id"]:
                size = f"{(r['size_bytes'] or 0) / 1024:.1f} КБ"
                image = self.image_for(r)
                if image is not None:
                    thumb = self.thumbnail(image)
                    text = ""  # у фото только миниатюра: имя, размер и «Сохранить…» — в окне просмотра
                else:
                    text = f"📎 {r['file_name']} ({size}) — двойной щелчок, чтобы скачать"
                if r["check_status"] == "unchecked":
                    text = "\n".join(t for t in (text, "⚠ содержимое не проверено") if t)
            mark = "  ⚠ отправлено с предупреждением" if r["dlp_status"] == "warned" else ""
            tick = None
            if mine and kind == "u":
                mark += "  · прочитано" if r["read_at"] else "  · доставлено"
                tick = "read" if r["read_at"] else "sent"
            header = f"{'Вы' if mine else r['sender']} · {fmt(r['created_at'])}{mark}"
            item = QListWidgetItem(f"{header}\n{text}" if text else header)
            if tick:
                item.setData(TICK_ROLE, tick)
            item.setData(MINE_ROLE, mine)
            if thumb:
                item.setData(IMAGE_ROLE, thumb)
            item.setData(Qt.ItemDataRole.UserRole, r)
            self.messages.addItem(item)  # «пузырь» рисует MessageDelegate
        self.messages.scrollToBottom()

    def poll(self):
        """Фоновое обновление без продления сессии (таймаут бездействия продолжает идти)."""
        if not self.module.user:
            return
        self.refresh_contacts(touch=False)
        if not self.module.user:
            return
        self.load_messages(touch=False)
        if self.module.user and self.module.has("audit.view"):
            self.check_violations()
            if self.module.user and self.tabs:
                self.update_stage_titles()

    @guard
    def check_violations(self):
        """Уведомление специалиста по ИБ о новых нарушениях в момент их появления."""
        fresh = self.module.violations(self.last_violation, touch=False)
        if fresh:
            self.last_violation = fresh[0]["id"]
            self.new_violations += len(fresh)
            v = fresh[0]
            self.status.setText(f"⚠ Новых нарушений: {self.new_violations}")
            self.status.setStyleSheet(f"color: {theme.color('error')}; font-weight: bold;")
            self.console_action.setText(f"Консоль безопасности ({self.new_violations})")
            if self.tabs:
                self.tabs.setTabText(1, f"🛡 Безопасность ({self.new_violations})")
                if self.tabs.currentIndex() == 1 and self.security_pages.currentWidget() is self.violations_page:
                    self.violations_page.reload()  # страница открыта — новое нарушение появляется в ней сразу
                    self.reset_violation_counter()
                self.update_stage_titles()
            if len(fresh) == 1:
                cells = violation_cells(v)
                self.notifier.notify(
                    "Жалоба сотрудника" if v["source"] == "complaint" else f"Нарушение: {cells[3]}",
                    f"{v['full_name']} → {cells[2]} · {DONE_RU.get(v['action_taken'], cells[7])}", "danger",
                    on_click=lambda: self.show_violations())
            else:
                self.notifier.notify(f"Новых нарушений: {len(fresh)}", f"Последнее: {v['full_name']}", "danger",
                                     on_click=lambda: self.show_violations())

    def show_violations(self):
        """Щелчок по уведомлению о нарушении — вкладка «Безопасность», страница «Нарушения»."""
        self.notifier._bring_to_front()
        if self.tabs:
            self.security_pages.setCurrentWidget(self.violations_page)
            if self.tabs.currentIndex() == 1:
                self.security_tab_opened()
            else:
                self.tabs.setCurrentIndex(1)

    # ------------------------------------------------------------------ отправка
    @guard
    def send(self):
        if not self.current:
            return
        text = self.input.toPlainText()
        if not text.strip():
            return
        kind, cid, title = self.current
        result = self.module.send_text(kind, cid, text)
        if result.status == "warn":
            if not ask_yes(
                self,
                "Проверка содержимого",
                f"В сообщении обнаружено: {result.rule_names}.\n\n"
                "Убедитесь, что получатель имеет право на эти сведения. Отправить?",
            ):
                return
            result = self.module.send_text(kind, cid, text, confirmed=True)
        if result.status == "blocked":
            QMessageBox.warning(
                self, "Сообщение заблокировано", f"{result.reason}\n\nСработали правила: {result.rule_names}"
            )
            return
        self.input.clear()
        self.load_messages(touch=True)

    @guard
    def send_file(self):
        if not self.current:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Выберите файл для отправки")
        if not path:
            return
        kind, cid, _ = self.current
        self.statusBar().showMessage("Проверка файла модулем безопасности…")
        result = self.module.send_file(kind, cid, path)
        if result.status == "warn":
            details = (result.reason + "\n" if result.reason else "") + (
                f"Обнаружено: {result.rule_names}.\n" if result.findings else ""
            )
            if not ask_yes(self, "Проверка файла", f"{details}\nОтправить файл «{Path(path).name}»?"):
                self.statusBar().clearMessage()
                return
            result = self.module.send_file(kind, cid, path, confirmed=True)
        self.statusBar().clearMessage()
        if result.status == "blocked":
            QMessageBox.warning(
                self,
                "Файл не отправлен",
                result.reason + (f"\n\nСработали правила: {result.rule_names}" if result.findings else ""),
            )
            return
        self.load_messages(touch=True)

    # ------------------------------------------------------------------ действия с сообщением
    def message_menu(self, pos):
        item = self.messages.itemAt(pos)
        if not item:
            return
        r = item.data(Qt.ItemDataRole.UserRole)
        menu = QMenu(self)
        if r["file_id"]:
            menu.addAction("Скачать файл…", lambda: self.save_file(r))
        if self.module.has("complaint.create") and r["sender_id"] != self.module.user["id"]:
            menu.addAction("🚩 Пожаловаться в отдел ИБ", lambda: self.complain(r["id"]))
        menu.addAction("Копировать текст", lambda: self._copy(r["text"]))
        menu.exec(self.messages.mapToGlobal(pos))

    def _copy(self, text: str):
        from PySide6.QtWidgets import QApplication

        QApplication.clipboard().setText(text)

    def image_for(self, r: dict) -> QImage | None:
        """Расшифрованное фото сообщения (один раз за сеанс окна); None — не фото, большое или недоступно."""
        fid = r["file_id"]
        if fid not in self.images:
            image = None
            if is_image_name(r["file_name"] or ""):
                try:
                    data = self.module.preview_image(fid, r["file_name"], r["size_bytes"] or 0)
                except SessionExpired:
                    raise
                except SecurityError:
                    data = None  # нет доступа или нарушена целостность — показываем как обычный файл
                if data:
                    loaded = QImage.fromData(data)
                    image = None if loaded.isNull() else loaded
            self.images[fid] = image
        return self.images[fid]

    def thumbnail(self, image: QImage) -> QPixmap:
        ratio = self.messages.devicePixelRatioF()
        scaled = image
        if image.width() > THUMB_W * ratio or image.height() > THUMB_H * ratio:
            scaled = image.scaled(int(THUMB_W * ratio), int(THUMB_H * ratio),
                                  Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
        pix = QPixmap.fromImage(scaled)
        pix.setDevicePixelRatio(ratio)
        return pix

    @guard
    def download_item(self, item: QListWidgetItem):
        r = item.data(Qt.ItemDataRole.UserRole)
        if not r or not r["file_id"]:
            return
        if self.images.get(r["file_id"]) is not None:  # фото — открыть в окне просмотра, сохранить оттуда
            self.open_photo(r)
            return
        self.save_file(r)

    def open_photo_at_click(self, item: QListWidgetItem):
        """Щелчок по миниатюре фото открывает просмотр (щелчок по подписи над фото — нет)."""
        thumb = item.data(IMAGE_ROLE)
        if not thumb:
            return
        rect = self.messages.visualItemRect(item)
        pos = self.messages.viewport().mapFromGlobal(QCursor.pos())
        index = self.messages.indexFromItem(item)
        if self.messages.itemDelegate().layout(rect, index)["thumb"].contains(pos):
            self.open_photo(item.data(Qt.ItemDataRole.UserRole))

    def open_photo(self, r: dict):
        """Окно просмотра со всеми фото текущей переписки — можно листать стрелками."""
        if self.viewer_open:
            return  # двойной щелчок = щелчок + ещё щелчок: второе окно не открываем
        photos = []
        for i in range(self.messages.count()):
            row = self.messages.item(i).data(Qt.ItemDataRole.UserRole)
            if row and row["file_id"] and self.images.get(row["file_id"]) is not None:
                photos.append(row)
        index = next((i for i, p in enumerate(photos) if p["file_id"] == r["file_id"]), 0)
        self.viewer_open = True
        try:
            PhotoViewer(photos, index, lambda row: self.images.get(row["file_id"]), self.save_file, self).exec()
        finally:
            self.viewer_open = False

    @guard
    def save_file(self, r: dict):
        name, data = self.module.download_file(r["file_id"])
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить файл", name)
        if path:
            Path(path).write_bytes(data)
            self.notifier.notify("Файл сохранён", Path(path).name, "success", system=False)

    @guard
    def complain(self, message_id: int):
        if ask_yes(self, "Жалоба", "Сообщить специалисту по ИБ о подозрительном сообщении?"):
            self.module.complain(message_id)
            QMessageBox.information(self, "Жалоба", "Жалоба отправлена в отдел информационной безопасности.")

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "notifier"):
            self.notifier.relayout()

    def closeEvent(self, event):
        """Закрытие главного окна пользователем (красная кнопка) завершает программу;
        при выходе из системы окно закрывает контроллер, и программа продолжает работу с окном входа."""
        self.timer.stop()
        self.notifier.shutdown()
        if not self.app.switching_user:
            QApplication.quit()
        super().closeEvent(event)
