"""Темы оформления: у светлой и тёмной одинаковый набор цветов, таблица стилей собирается для обеих."""

import re

import pytest

pytest.importorskip("PySide6.QtWidgets")

from messenger import theme  # noqa: E402


def test_themes_have_same_colors():
    light, dark = theme.THEMES["light"], theme.THEMES["dark"]
    assert set(light) == set(dark)
    for colors in (light, dark):
        assert all(re.fullmatch(r"#[0-9A-F]{6}", v) for v in colors.values())


def test_style_builds_for_every_theme():
    for name, colors in theme.THEMES.items():
        style = theme.STYLE_TEMPLATE.format(**colors)
        assert "{" in style and colors["primary"] in style, name
    assert set(theme.MODES) == {"light", "dark", "system"}
