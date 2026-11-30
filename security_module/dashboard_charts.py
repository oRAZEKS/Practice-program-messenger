"""Графики панели мониторинга «Статистика» в тёмном стиле, как в Grafana.

Функции рисуют на переданных осях matplotlib (без pyplot), поэтому одни и те же графики работают
и в окне программы (холст Qt), и при сохранении в файл.
"""

import logging
from datetime import datetime

import matplotlib
from matplotlib.dates import AutoDateLocator, DateFormatter
from matplotlib.ticker import MaxNLocator

# Шрифт с кириллицей, чёткий на экране: системный на macOS / Windows, иначе DejaVu Sans
matplotlib.rcParams["font.family"] = ["Helvetica Neue", "Segoe UI", "Arial", "DejaVu Sans"]
logging.getLogger("matplotlib.font_manager").setLevel(logging.ERROR)  # без предупреждений о ненайденных шрифтах

# Палитра в духе Grafana
BG = "#111217"        # фон страницы
PANEL = "#181B1F"     # фон панели
BORDER = "#2C3235"
TEXT = "#CCCCDC"
MUTED = "#8E8E8E"
GRID = "#2C3235"
GREEN = "#73BF69"
YELLOW = "#FADE2A"
ORANGE = "#FF9830"
RED = "#F2495C"
BLUE = "#5794F2"
PURPLE = "#B877D9"

ACTION_COLORS = {"block": RED, "warn": ORANGE, "log": BLUE}
ACTION_NAMES = {"block": "Заблокировано", "warn": "С предупреждением", "log": "Записано"}
WEEKDAYS = ["Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"]


def style_axes(ax) -> None:
    """Тёмные оси: без рамки, тонкая сетка, светлые подписи."""
    ax.set_facecolor(PANEL)
    for side in ("top", "right", "left", "bottom"):
        ax.spines[side].set_visible(False)
    ax.tick_params(colors=MUTED, labelsize=9, length=0)
    ax.grid(color=GRID, linewidth=0.8, alpha=0.9)
    ax.set_axisbelow(True)


def empty(ax, text: str = "Нет данных за период") -> None:
    ax.set_facecolor(PANEL)
    ax.set_xticks([])
    ax.set_yticks([])
    for side in ax.spines.values():
        side.set_visible(False)
    ax.text(0.5, 0.5, text, ha="center", va="center", color=MUTED, fontsize=10, transform=ax.transAxes)


def _time_format(times: list[datetime], bucket: str) -> str:
    span_days = (times[-1] - times[0]).days if times else 0
    if bucket == "minute":
        return "%H:%M" if span_days < 1 else "%d.%m %H:%M"
    if bucket == "hour":
        return "%H:%M" if span_days < 1 else "%d.%m %H:%M"
    if bucket == "month":
        return "%m.%Y"
    return "%d.%m" if span_days < 330 else "%d.%m.%y"


def _time_axis(ax, times: list[datetime], bucket: str) -> None:
    tz = times[0].tzinfo if times else None
    ax.xaxis.set_major_locator(AutoDateLocator(minticks=4, maxticks=9, tz=tz))
    ax.xaxis.set_major_formatter(DateFormatter(_time_format(times, bucket), tz=tz))
    ax.yaxis.set_major_locator(MaxNLocator(integer=True, nbins=5))
    ax.set_ylim(bottom=0)
    ax.tick_params(axis="x", pad=6)
    if len(times) > 1:
        ax.set_xlim(times[0], times[-1])


def timeseries(ax, times: list[datetime], series: list[tuple[str, list[int], str]], bucket: str,
               stacked: bool = True) -> None:
    """Временной ряд: линии с полупрозрачной заливкой (stacked — слоями друг на друге)."""
    style_axes(ax)
    if not times or not any(sum(values) for _, values, _ in series):
        empty(ax)
        return
    base = [0] * len(times)
    for name, values, color in series:
        top = [b + v for b, v in zip(base, values)] if stacked else values
        ax.plot(times, top, color=color, linewidth=1.6, label=name,
                marker="o" if len(times) <= 40 else None, markersize=3)
        ax.fill_between(times, base if stacked else [0] * len(times), top, color=color, alpha=0.18, linewidth=0)
        if stacked:
            base = top
    _time_axis(ax, times, bucket)
    leg = ax.legend(loc="lower left", bbox_to_anchor=(0, 1.02), fontsize=9, frameon=False, ncol=len(series),
                    labelcolor=TEXT, handlelength=1.2, borderaxespad=0.1)
    for line in leg.get_lines():
        line.set_linewidth(3)


def donut(ax, labels: list[str], values: list[int], colors: list[str], center: str = "") -> None:
    """Кольцевая диаграмма с числом в центре; легенда справа внутри панели (не выходит за её край)."""
    ax.set_facecolor(PANEL)
    ax.axis("off")
    if not values or sum(values) == 0:
        empty(ax)
        return
    pie = ax.inset_axes([0, 0, 0.48, 1])
    pie.pie(values, colors=colors, startangle=90, counterclock=False,
            wedgeprops={"width": 0.32, "edgecolor": PANEL, "linewidth": 2})
    pie.text(0, 0.08, center or str(sum(values)), ha="center", va="center", color=TEXT, fontsize=20, weight="bold")
    pie.text(0, -0.22, "всего", ha="center", va="center", color=MUTED, fontsize=8)
    pie.set_aspect("equal")
    n = len(values)
    for i, (name, v, color) in enumerate(zip(labels, values, colors)):
        y = 0.5 + (n - 1) * 0.08 - i * 0.16
        name = name if len(name) <= 22 else name[:21] + "…"
        ax.scatter([0.54], [y], marker="s", s=40, color=color, transform=ax.transAxes, clip_on=False)
        ax.text(0.58, y, name, color=TEXT, fontsize=9.5, va="center", transform=ax.transAxes)
        ax.text(1.0, y, str(v), color=TEXT, fontsize=10, va="center", ha="right", weight="bold",
                transform=ax.transAxes)


def hbars(ax, labels: list[str], values: list[int], color: str) -> None:
    """Полосы «топ-N» в стиле Bar gauge: подпись над полосой, значение справа."""
    ax.set_facecolor(PANEL)
    ax.axis("off")
    if not values:
        empty(ax)
        return
    n = len(values)
    top = max(values)
    ax.set_xlim(0, 1)
    ax.set_ylim(max(n, 7), 0)  # высота строки постоянная, даже если сотрудников мало
    for i, (label, v) in enumerate(zip(labels, values)):
        label = label if len(label) <= 40 else label[:39] + "…"
        ax.text(0, i + 0.3, label, color=TEXT, fontsize=9.5, va="center")
        ax.text(1, i + 0.3, str(v), color=TEXT, fontsize=10, va="center", ha="right", weight="bold")
        ax.barh(i + 0.68, 1, height=0.26, color=GRID)
        ax.barh(i + 0.68, v / top, height=0.26, color=color)


def heatmap(ax, cells: dict[tuple[int, int], int]) -> None:
    """Тепловая карта: день недели × час суток."""
    ax.set_facecolor(PANEL)
    matrix = [[cells.get((d + 1, h), 0) for h in range(24)] for d in range(7)]
    peak = max(max(row) for row in matrix)
    if peak == 0:
        empty(ax)
        return
    from matplotlib.colors import LinearSegmentedColormap

    cmap = LinearSegmentedColormap.from_list("grafana", [PANEL, "#1F60C4", GREEN, YELLOW, RED])
    ax.imshow(matrix, aspect="auto", cmap=cmap, vmin=0, vmax=peak, interpolation="nearest")
    ax.set_yticks(range(7))
    ax.set_yticklabels(WEEKDAYS, color=MUTED, fontsize=9)
    ax.set_xticks(range(0, 24, 3))
    ax.set_xticklabels([f"{h:02d}:00" for h in range(0, 24, 3)], color=MUTED, fontsize=9)
    ax.tick_params(length=0)
    for side in ax.spines.values():
        side.set_visible(False)
    for d in range(7):
        for h in range(24):
            if matrix[d][h]:
                ax.text(h, d, matrix[d][h], ha="center", va="center", fontsize=8,
                        color=PANEL if matrix[d][h] > peak * 0.55 else TEXT)


def sparkline(ax, values: list[int], color: str) -> None:
    """Мини-график под крупным числом показателя."""
    ax.set_facecolor(PANEL)
    ax.axis("off")
    if not values:
        return
    xs = list(range(len(values)))
    ax.plot(xs, values, color=color, linewidth=1.4)
    ax.fill_between(xs, 0, values, color=color, alpha=0.22, linewidth=0)
    ax.set_xlim(0, max(1, len(values) - 1))
    ax.set_ylim(0, max(max(values), 1) * 1.15)


# ---------------------------------------------------------------- вся панель целиком
def _threshold(value: int, yellow: int, red: int) -> str:
    return RED if value >= red else YELLOW if value >= yellow else GREEN


def _delta(cur: int, prev: int) -> tuple[str, str]:
    if prev == 0:
        return ("▲ новые" if cur else "= без изменений"), (RED if cur else MUTED)
    change = round((cur - prev) * 100 / prev)
    if change == 0:
        return "= как в прошлом периоде", MUTED
    return (f"▲ {change}% к прошлому периоду", RED) if change > 0 else (f"▼ {-change}% к прошлому периоду", GREEN)


# ---------------------------------------------------------------- раскладка панелей
# Сетка из 12 колонок, высоты рядов — в дюймах (на экране 1 дюйм = 100 логических пикселей).
# Широкое окно — как в Grafana, по несколько панелей в ряд; узкое — панели друг под другом
# (страница прокручивается), чтобы подписи не налезали друг на друга.
WIDE_FROM = 12.5  # ширина фигуры (дюймы), начиная с которой используется широкая раскладка
GAP = 0.12
STAT_H, CHART_H, BARS_H, HEAT_H = 1.35, 2.9, 2.75, 2.9
LAYOUTS = {
    "wide": [
        (STAT_H, [("s0", 2), ("s1", 2), ("s2", 2), ("s3", 2), ("s4", 2), ("s5", 2)]),
        (CHART_H, [("timeline", 8), ("categories", 4)]),
        (BARS_H, [("rules", 6), ("users", 6)]),
        (HEAT_H, [("heatmap", 8), ("logins", 4)]),
    ],
    "narrow": [
        (STAT_H, [("s0", 4), ("s1", 4), ("s2", 4)]),
        (STAT_H, [("s3", 4), ("s4", 4), ("s5", 4)]),
        (CHART_H, [("timeline", 12)]),
        (CHART_H, [("categories", 6), ("logins", 6)]),
        (BARS_H, [("rules", 12)]),
        (BARS_H, [("users", 12)]),
        (HEAT_H, [("heatmap", 12)]),
    ],
}


def layout_for(width_in: float) -> list:
    return LAYOUTS["wide" if width_in >= WIDE_FROM else "narrow"]


def layout_height(width_in: float) -> float:
    """Нужная высота панели (дюймы) при данной ширине."""
    rows = layout_for(width_in)
    return sum(h for h, _ in rows) + GAP * (len(rows) + 1)


def _slots(fig) -> dict:
    """Прямоугольники панелей в дюймах: ключ → (x, y_снизу, ширина, высота)."""
    fw, fh = fig.get_size_inches()
    col = (fw - GAP * 13) / 12
    slots, top = {}, fh - GAP
    for height, row in layout_for(fw):
        x = GAP
        for key, span in row:
            width = col * span + GAP * (span - 1)
            slots[key] = (x, top - height, width, height)
            x += width + GAP
        top -= height + GAP
    return slots


def _panel(fig, rect, title: str, pad=(0.45, 0.3, 0.2, 0.42)):
    """Прямоугольник панели с заголовком; возвращает оси внутри (pad — отступы в дюймах: лев, низ, прав, верх)."""
    from matplotlib.patches import FancyBboxPatch

    fw, fh = fig.get_size_inches()
    x, y, w, h = rect
    fig.patches.append(FancyBboxPatch((x / fw, y / fh), w / fw, h / fh, boxstyle="round,pad=0,rounding_size=0.004",
                                      transform=fig.transFigure, facecolor=PANEL, edgecolor=BORDER, linewidth=1,
                                      zorder=-1))
    fig.text((x + 0.14) / fw, (y + h - 0.2) / fh, title, color=TEXT, fontsize=10.5, weight="bold", va="center")
    left, bottom, right, top = pad
    return fig.add_axes([(x + left) / fw, (y + bottom) / fh, (w - left - right) / fw, (h - bottom - top) / fh])


def _stat(fig, rect, title: str, value: int, color: str, note: str = "", note_color: str = MUTED,
          spark: list[int] | None = None) -> None:
    ax = _panel(fig, rect, title, pad=(0.12, 0.06, 0.12, 0.4))
    ax.axis("off")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    if spark and sum(spark):
        sp = ax.inset_axes([0, 0, 1, 0.3])
        sparkline(sp, spark, color)
    ax.text(0.5, 0.72, str(value), color=color, fontsize=24, weight="bold", ha="center", va="center")
    if note:
        ax.text(0.5, 0.4, note, color=note_color, fontsize=8, ha="center", va="center")


def render_dashboard(fig, data: dict) -> None:
    """Рисует панель мониторинга на фигуре matplotlib (фигура очищается)."""
    fig.clear()
    fig.set_facecolor(BG)
    slot = _slots(fig)
    t = data["totals"]
    rows = data["series"]
    times = [r["ts"] for r in rows]
    col = lambda key: [r[key] for r in rows]  # noqa: E731
    violations = [b + w + lg for b, w, lg in zip(col("block"), col("warn"), col("log"))]

    note, note_color = _delta(t["violations"], t["violations_prev"])
    _stat(fig, slot["s0"], "Нарушения", t["violations"], _threshold(t["violations"], 1, 10), note, note_color,
          violations)
    _stat(fig, slot["s1"], "Заблокировано", t["blocked"], _threshold(t["blocked"], 1, 5), "сообщений и файлов",
          spark=col("block"))
    _stat(fig, slot["s2"], "Открытые инциденты", t["incidents_open"], _threshold(t["incidents_open"], 1, 5),
          "новые и в работе, сейчас")
    _stat(fig, slot["s3"], "Неудачные входы", t["failed_logins"], _threshold(t["failed_logins"], 3, 10),
          "неверный пароль / логин", spark=col("login_fail"))
    _stat(fig, slot["s4"], "Сообщения", t["messages"], BLUE, "отправлено за период", spark=col("messages"))
    _stat(fig, slot["s5"], "Пользователи", t["active_users"], PURPLE, "входили за период")

    bucket = data["bucket"]
    ax = _panel(fig, slot["timeline"], "Нарушения по времени", pad=(0.5, 0.36, 0.25, 0.7))
    timeseries(ax, times, [(ACTION_NAMES[a], col(a), ACTION_COLORS[a]) for a in ("block", "warn", "log")], bucket)

    ax = _panel(fig, slot["categories"], "По категориям сведений", pad=(0.15, 0.15, 0.25, 0.5))
    cats = data["by_category"]
    palette = [RED, ORANGE, YELLOW, BLUE, PURPLE, GREEN]
    donut(ax, [c["name"] for c in cats], [c["n"] for c in cats], palette[:len(cats)])

    ax = _panel(fig, slot["rules"], "Сработавшие правила (топ-7)", pad=(0.2, 0.15, 0.2, 0.5))
    hbars(ax, [r["name"] for r in data["top_rules"]], [r["n"] for r in data["top_rules"]], ORANGE)
    ax = _panel(fig, slot["users"], "Сотрудники с нарушениями (топ-7)", pad=(0.2, 0.15, 0.2, 0.5))
    hbars(ax, [r["name"] for r in data["top_users"]], [r["n"] for r in data["top_users"]], RED)

    ax = _panel(fig, slot["heatmap"], "Когда происходят нарушения: день недели × час", pad=(0.5, 0.36, 0.25, 0.5))
    heatmap(ax, {(c["dow"], c["hour"]): c["n"] for c in data["heatmap"]})
    ax = _panel(fig, slot["logins"], "Входы в систему", pad=(0.5, 0.36, 0.25, 0.7))
    timeseries(ax, times, [("Успешные", col("login_ok"), GREEN), ("Неудачные", col("login_fail"), RED)], bucket,
               stacked=False)


def dashboard_png(data: dict, width: float = 16, dpi: int = 130) -> bytes:
    """Панель целиком в PNG (кнопка «Сохранить PNG», отчёты, тесты)."""
    import io

    from matplotlib.figure import Figure

    fig = Figure(figsize=(width, layout_height(width)), dpi=dpi)
    render_dashboard(fig, data)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", facecolor=BG)
    return buf.getvalue()
