"""Темы оформления: светлая и тёмная, и выбор «как в системе».

Цвета собраны в одном месте (THEMES), из них строятся палитра Qt и таблица стилей. Окна берут цвета
через color("ключ"), поэтому при смене темы всё перекрашивается без перезапуска программы.
Выбор темы — личная настройка пользователя на этом компьютере (QSettings), к безопасности не относится.
"""

from PySide6.QtCore import QObject, QSettings, Qt, Signal
from PySide6.QtGui import QColor, QGuiApplication, QPalette
from PySide6.QtWidgets import QApplication

MODES = {"light": "Светлая", "dark": "Тёмная", "system": "Как в системе"}
DEFAULT_MODE = "light"
SETTINGS_KEY = "ui/theme"

THEMES = {
    "light": {
        "window": "#F5F7FA", "base": "#FFFFFF", "alt_base": "#F6F8FB",
        "text": "#1F2937", "muted": "#6B7280", "placeholder": "#9CA3AF",
        "border": "#E1E5EA", "input_border": "#D0D5DD",
        "primary": "#3767B1", "primary_hover": "#2F5A9C", "primary_pressed": "#284E87",
        "disabled_bg": "#B8BEC6", "disabled_text": "#F3F4F6",
        "secondary_bg": "#EEF1F5", "secondary_hover": "#E3E8EF", "secondary_border": "#D5DBE3",
        "danger": "#D64545", "danger_hover": "#BF3B3B",
        "accent": "#2E9E5B", "accent_hover": "#26864D", "accent_pressed": "#1F6F40",
        "header_bg": "#F1F4F8", "header_text": "#374151", "grid": "#EEF1F4",
        "hover": "#F1F5FA", "selected": "#E3ECF8", "selection_text": "#C9DAF3",
        "tab_text": "#4B5563", "tab_selected": "#1F3864",
        "scroll": "#C7CDD4", "scroll_hover": "#A9B1BB",
        "tooltip_bg": "#1F2937", "tooltip_text": "#FFFFFF",
        "title": "#1F2937", "stat": "#3767B1",
        "error": "#C62828", "ok": "#2E7D32", "warn": "#C55A11",
        "chat_bg": "#EEF2EF", "chat_border": "#DCE3DE",
        "my_bubble": "#DDF3E4", "my_border": "#CBE8D4", "their_bubble": "#FFFFFF", "their_border": "#E3E8E5",
        "meta": "#6B7280", "body": "#1F2937", "tick_sent": "#8A8F98", "tick_read": "#3390EC",
        "toast_bg": "#FFFFFF", "toast_border": "#E3E3E3", "toast_title": "#1F2937", "toast_text": "#595959",
    },
    "dark": {
        "window": "#1B1F24", "base": "#22272E", "alt_base": "#262C34",
        "text": "#E6E8EB", "muted": "#9AA4AE", "placeholder": "#6E7781",
        "border": "#353C45", "input_border": "#3D4550",
        "primary": "#4C7FD0", "primary_hover": "#5A8BDA", "primary_pressed": "#3F6FBE",
        "disabled_bg": "#3A414A", "disabled_text": "#7D8590",
        "secondary_bg": "#2D333B", "secondary_hover": "#353C45", "secondary_border": "#3D4550",
        "danger": "#D9534F", "danger_hover": "#E06460",
        "accent": "#2F9E5E", "accent_hover": "#37AD69", "accent_pressed": "#278A51",
        "header_bg": "#262C34", "header_text": "#C9D1D9", "grid": "#2F363E",
        "hover": "#2A3038", "selected": "#2F3D52", "selection_text": "#36507A",
        "tab_text": "#9AA4AE", "tab_selected": "#E6E8EB",
        "scroll": "#4A525C", "scroll_hover": "#5C6570",
        "tooltip_bg": "#E6E8EB", "tooltip_text": "#1B1F24",
        "title": "#E6E8EB", "stat": "#6E9BE0",
        "error": "#FF6B6B", "ok": "#6CC287", "warn": "#F0A35E",
        "chat_bg": "#151A1F", "chat_border": "#2A3038",
        "my_bubble": "#2B5278", "my_border": "#2B5278", "their_bubble": "#242A31", "their_border": "#2F363E",
        "meta": "#A9B7C6", "body": "#E6E8EB", "tick_sent": "#A9B7C6", "tick_read": "#7CC4FF",
        "toast_bg": "#262C34", "toast_border": "#353C45", "toast_title": "#E6E8EB", "toast_text": "#AEB6BF",
    },
}

STYLE_TEMPLATE = """
QWidget {{ font-size: 14px; }}
QPushButton {{ padding: 7px 16px; border-radius: 8px; background: {primary}; color: white; border: none;
    font-weight: 600; }}
QPushButton:hover {{ background: {primary_hover}; }}
QPushButton:pressed {{ background: {primary_pressed}; }}
QPushButton:disabled {{ background: {disabled_bg}; color: {disabled_text}; }}
QPushButton[secondary="true"] {{ background: {secondary_bg}; color: {text}; border: 1px solid {secondary_border}; }}
QPushButton[secondary="true"]:hover {{ background: {secondary_hover}; }}
QPushButton[danger="true"] {{ background: {danger}; }}
QPushButton[danger="true"]:hover {{ background: {danger_hover}; }}
QPushButton[accent="true"] {{ background: {accent}; }}
QPushButton[accent="true"]:hover {{ background: {accent_hover}; }}
QPushButton[accent="true"]:pressed {{ background: {accent_pressed}; }}
QPushButton[accent="true"]:disabled {{ background: {disabled_bg}; }}
QListWidget#chat {{ background: {chat_bg}; border: 1px solid {chat_border}; border-radius: 10px; }}
QLineEdit, QPlainTextEdit, QTextEdit, QComboBox, QDateEdit, QDateTimeEdit, QSpinBox {{
    padding: 6px 8px; border: 1px solid {input_border}; border-radius: 8px; background: {base}; color: {text};
    selection-background-color: {selection_text}; selection-color: {text}; }}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus, QDateEdit:focus, QDateTimeEdit:focus,
QSpinBox:focus {{ border: 1px solid {primary}; }}
QComboBox QAbstractItemView {{ background: {base}; color: {text}; selection-background-color: {selected};
    selection-color: {text}; }}
QListWidget, QTableWidget, QTextBrowser {{ border: 1px solid {border}; border-radius: 8px; background: {base};
    color: {text}; }}
QListWidget::item {{ padding: 6px 6px; border-radius: 6px; }}
QListWidget::item:hover {{ background: {hover}; }}
QListWidget::item:selected {{ background: {selected}; color: {text}; }}
QTableWidget {{ gridline-color: {grid}; selection-background-color: {selected}; selection-color: {text};
    alternate-background-color: {alt_base}; }}
QTableCornerButton::section {{ background: {header_bg}; border: none; }}
QHeaderView::section {{ background: {header_bg}; color: {header_text}; padding: 6px 8px; border: none;
    border-bottom: 1px solid {border}; font-weight: 600; }}
QTabWidget::pane {{ border: 1px solid {border}; border-radius: 8px; top: -1px; background: {base}; }}
QTabBar::tab {{ background: transparent; color: {tab_text}; padding: 8px 14px; border: none;
    border-bottom: 2px solid transparent; }}
QTabBar::tab:hover {{ color: {text}; }}
QTabBar::tab:selected {{ color: {tab_selected}; border-bottom: 2px solid {primary}; font-weight: 600; }}
QGroupBox {{ border: 1px solid {border}; border-radius: 8px; margin-top: 14px; padding: 10px 8px 8px 8px; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 4px; color: {muted}; font-weight: 600; }}
QMenuBar {{ background: {window}; color: {text}; }}
QMenuBar::item:selected {{ background: {hover}; border-radius: 4px; }}
QMenu {{ background: {base}; color: {text}; border: 1px solid {border}; padding: 4px; }}
QMenu::item {{ padding: 6px 22px 6px 22px; border-radius: 4px; }}
QMenu::item:selected {{ background: {selected}; }}
QMenu::separator {{ height: 1px; background: {border}; margin: 4px 8px; }}
QStatusBar {{ color: {muted}; }}
QScrollBar:vertical {{ width: 10px; background: transparent; margin: 0; }}
QScrollBar:horizontal {{ height: 10px; background: transparent; margin: 0; }}
QScrollBar::handle:vertical {{ background: {scroll}; border-radius: 4px; min-height: 32px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {scroll}; border-radius: 4px; min-width: 32px; margin: 2px; }}
QScrollBar::handle:hover {{ background: {scroll_hover}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
QToolTip {{ background: {tooltip_bg}; color: {tooltip_text}; border: none; padding: 6px 8px; border-radius: 6px; }}
QLabel[title="true"] {{ font-size: 19px; font-weight: 600; color: {title}; }}
QLabel[muted="true"] {{ color: {muted}; }}
QLabel[stat="true"] {{ font-size: 24px; font-weight: 600; color: {stat}; }}
QLabel[error="true"] {{ color: {error}; }}
"""


class _ThemeState(QObject):
    changed = Signal(str)  # имя применённой темы: "light" или "dark"


_state = _ThemeState()
changed = _state.changed
_current = {"name": "light", "mode": DEFAULT_MODE}


def current() -> str:
    """Имя действующей темы: "light" или "dark"."""
    return _current["name"]


def mode() -> str:
    """Выбранный режим: "light", "dark" или "system"."""
    return _current["mode"]


def color(key: str) -> str:
    return THEMES[_current["name"]][key]


def is_dark() -> bool:
    return _current["name"] == "dark"


def _settings() -> QSettings:
    return QSettings("SecureMessenger", "SecureMessenger")


def saved_mode() -> str:
    value = _settings().value(SETTINGS_KEY, DEFAULT_MODE)
    return value if value in MODES else DEFAULT_MODE


def system_is_dark() -> bool:
    try:
        return QGuiApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark
    except AttributeError:  # Qt старше 6.5 не сообщает тему системы
        return False


def palette_for(name: str) -> QPalette:
    c = THEMES[name]
    palette = QPalette()
    roles = {
        QPalette.ColorRole.Window: c["window"], QPalette.ColorRole.Base: c["base"],
        QPalette.ColorRole.AlternateBase: c["alt_base"], QPalette.ColorRole.Text: c["text"],
        QPalette.ColorRole.WindowText: c["text"], QPalette.ColorRole.ButtonText: c["text"],
        QPalette.ColorRole.Button: c["secondary_bg"], QPalette.ColorRole.ToolTipBase: c["tooltip_bg"],
        QPalette.ColorRole.ToolTipText: c["tooltip_text"], QPalette.ColorRole.PlaceholderText: c["placeholder"],
        QPalette.ColorRole.Highlight: c["primary"], QPalette.ColorRole.HighlightedText: "#FFFFFF",
        QPalette.ColorRole.Link: c["primary"], QPalette.ColorRole.Mid: c["border"],
        QPalette.ColorRole.Dark: c["border"],
    }
    for role, value in roles.items():
        palette.setColor(role, QColor(value))
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.WindowText, QPalette.ColorRole.ButtonText):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(c["muted"]))
    return palette


def apply(app: QApplication, new_mode: str | None = None, save: bool = False) -> None:
    """Применить тему ко всей программе (открытые окна перекрашиваются сразу)."""
    new_mode = new_mode if new_mode in MODES else saved_mode()
    if save:
        _settings().setValue(SETTINGS_KEY, new_mode)
    name = ("dark" if system_is_dark() else "light") if new_mode == "system" else new_mode
    _current.update(name=name, mode=new_mode)
    app.setPalette(palette_for(name))
    app.setStyleSheet(STYLE_TEMPLATE.format(**THEMES[name]))
    changed.emit(name)


def follow_system(app: QApplication) -> None:
    """В режиме «Как в системе» тема меняется вместе с темой macOS / Windows."""
    try:
        hints = QGuiApplication.styleHints()
        hints.colorSchemeChanged.connect(lambda _scheme: apply(app, "system") if mode() == "system" else None)
    except AttributeError:
        pass
