"""Атрибуты окон не должны совпадать с именами методов Qt.

Например, self.event = QComboBox() в окне подменяет метод QWidget.event(), и Qt падает при первом же
событии окна («'QComboBox' object is not callable»). Тест проверяет исходный код всех окон.
"""

import re
from pathlib import Path

import pytest

QtWidgets = pytest.importorskip("PySide6.QtWidgets")

UI_DIR = Path(__file__).resolve().parent.parent / "messenger"
QT_NAMES = set(dir(QtWidgets.QMainWindow)) | set(dir(QtWidgets.QDialog)) | set(dir(QtWidgets.QWidget))


def test_no_attribute_shadows_qt_method():
    clashes = []
    for path in sorted(UI_DIR.glob("*.py")):
        for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for name in re.findall(r"self\.([A-Za-z_]\w*)\s*(?::[^=]+)?=(?!=)", line):
                if name in QT_NAMES:
                    clashes.append(f"{path.name}:{no} self.{name}")
    assert not clashes, "Атрибуты совпадают с методами Qt: " + ", ".join(clashes)
