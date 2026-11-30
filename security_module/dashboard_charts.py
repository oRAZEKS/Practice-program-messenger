"""Графики панели мониторинга «Статистика» в тёмном стиле, как в Grafana.

Функции рисуют на переданных осях matplotlib (без pyplot), поэтому одни и те же графики работают
и в окне программы (холст Qt), и при сохранении в файл.
"""

from datetime import datetime

from matplotlib.dates import AutoDateLocator, DateFormatter
from matplotlib.ticker import MaxNLocator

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
    ax.tick_params(colors=MUTED, labelsize=8, length=0)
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
    leg = ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), fontsize=8, frameon=False, ncol=len(series),
                    labelcolor=TEXT, handlelength=1.2, borderaxespad=0.1)
    for line in leg.get_lines():
        line.set_linewidth(3)


def donut(ax, labels: list[str], values: list[int], colors: list[str], center: str = "") -> None:
    """Кольцевая диаграмма с числом в центре."""
    ax.set_facecolor(PANEL)
    if not values or sum(values) == 0:
        empty(ax)
        return
    ax.pie(values, colors=colors, startangle=90, counterclock=False,
           wedgeprops={"width": 0.32, "edgecolor": PANEL, "linewidth": 2})
    ax.text(0, 0.08, center or str(sum(values)), ha="center", va="center", color=TEXT, fontsize=20, weight="bold")
    ax.text(0, -0.22, "всего", ha="center", va="center", color=MUTED, fontsize=8)
    ax.legend([f"{name} — {v}" for name, v in zip(labels, values)], loc="center left", bbox_to_anchor=(1.0, 0.5),
              fontsize=8, frameon=False, labelcolor=TEXT, handlelength=0.8)
    ax.set_aspect("equal")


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
        ax.text(0, i + 0.32, label, color=TEXT, fontsize=8, va="center")
        ax.text(1, i + 0.32, str(v), color=TEXT, fontsize=9, va="center", ha="right", weight="bold")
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
    ax.set_yticklabels(WEEKDAYS, color=MUTED, fontsize=8)
    ax.set_xticks(range(0, 24, 3))
    ax.set_xticklabels([f"{h:02d}:00" for h in range(0, 24, 3)], color=MUTED, fontsize=8)
    ax.tick_params(length=0)
    for side in ax.spines.values():
        side.set_visible(False)
    for d in range(7):
        for h in range(24):
            if matrix[d][h]:
                ax.text(h, d, matrix[d][h], ha="center", va="center", fontsize=7,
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


def _panel(fig, slot, title: str, pad=(0.45, 0.3, 0.2, 0.42)):
    """Прямоугольник панели с заголовком; возвращает оси внутри (pad — отступы в дюймах: лев, низ, прав, верх)."""
    from matplotlib.patches import FancyBboxPatch

    box = slot.get_position(fig)
    fw, fh = fig.get_size_inches()
    fig.patches.append(FancyBboxPatch((box.x0, box.y0), box.width, box.height,
                                      boxstyle="round,pad=0,rounding_size=0.004", transform=fig.transFigure,
                                      facecolor=PANEL, edgecolor=BORDER, linewidth=1, zorder=-1))
    fig.text(box.x0 + 0.12 / fw, box.y1 - 0.2 / fh, title, color=TEXT, fontsize=10, weight="bold", va="center")
    left, bottom, right, top = pad
    return fig.add_axes([box.x0 + left / fw, box.y0 + bottom / fh,
                         box.width - (left + right) / fw, box.height - (bottom + top) / fh])


def _stat(fig, slot, title: str, value: int, color: str, note: str = "", note_color: str = MUTED,
          spark: list[int] | None = None) -> None:
    ax = _panel(fig, slot, title, pad=(0.12, 0.08, 0.12, 0.38))
    ax.axis("off")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    if spark and sum(spark):
        sp = ax.inset_axes([0, 0, 1, 0.34])
        sparkline(sp, spark, color)
    height = ax.get_position().height * fig.get_size_inches()[1]  # высота панели в дюймах
    ax.text(0.5, 0.74, str(value), color=color, fontsize=max(14, min(26, height * 30)), weight="bold",
            ha="center", va="center")
    if note:
        ax.text(0.5, 0.44, note, color=note_color, fontsize=7.5, ha="center", va="center")


def render_dashboard(fig, data: dict) -> None:
    """Рисует панель мониторинга на фигуре matplotlib (фигура очищается)."""
    fig.clear()
    fig.set_facecolor(BG)
    gs = fig.add_gridspec(4, 6, height_ratios=[1.15, 1.9, 1.75, 1.85], hspace=0.12, wspace=0.08,
                          left=0.012, right=0.988, top=0.985, bottom=0.015)
    t = data["totals"]
    rows = data["series"]
    times = [r["ts"] for r in rows]
    col = lambda key: [r[key] for r in rows]  # noqa: E731
    violations = [b + w + lg for b, w, lg in zip(col("block"), col("warn"), col("log"))]

    note, note_color = _delta(t["violations"], t["violations_prev"])
    _stat(fig, gs[0, 0], "Нарушения", t["violations"], _threshold(t["violations"], 1, 10), note, note_color,
          violations)
    _stat(fig, gs[0, 1], "Заблокировано", t["blocked"], _threshold(t["blocked"], 1, 5), "сообщений и файлов",
          spark=col("block"))
    _stat(fig, gs[0, 2], "Открытые инциденты", t["incidents_open"], _threshold(t["incidents_open"], 1, 5),
          "новые и в работе, сейчас")
    _stat(fig, gs[0, 3], "Неудачные входы", t["failed_logins"], _threshold(t["failed_logins"], 3, 10),
          "неверный пароль / логин", spark=col("login_fail"))
    _stat(fig, gs[0, 4], "Сообщения", t["messages"], BLUE, "отправлено за период", spark=col("messages"))
    _stat(fig, gs[0, 5], "Пользователи", t["active_users"], PURPLE, "входили за период")

    bucket = data["bucket"]
    ax = _panel(fig, gs[1, 0:4], "Нарушения по времени", pad=(0.45, 0.32, 0.2, 0.62))
    timeseries(ax, times, [(ACTION_NAMES[a], col(a), ACTION_COLORS[a]) for a in ("block", "warn", "log")], bucket)

    ax = _panel(fig, gs[1, 4:6], "По категориям сведений", pad=(0.1, 0.1, 1.55, 0.42))
    cats = data["by_category"]
    palette = [RED, ORANGE, YELLOW, BLUE, PURPLE, GREEN]
    donut(ax, [c["name"] for c in cats], [c["n"] for c in cats], palette[:len(cats)])

    ax = _panel(fig, gs[2, 0:3], "Сработавшие правила (топ-7)", pad=(0.2, 0.12, 0.2, 0.42))
    hbars(ax, [r["name"] for r in data["top_rules"]], [r["n"] for r in data["top_rules"]], ORANGE)
    ax = _panel(fig, gs[2, 3:6], "Сотрудники с нарушениями (топ-7)", pad=(0.2, 0.12, 0.2, 0.42))
    hbars(ax, [r["name"] for r in data["top_users"]], [r["n"] for r in data["top_users"]], RED)

    ax = _panel(fig, gs[3, 0:4], "Когда происходят нарушения: день недели × час", pad=(0.45, 0.32, 0.2, 0.42))
    heatmap(ax, {(c["dow"], c["hour"]): c["n"] for c in data["heatmap"]})
    ax = _panel(fig, gs[3, 4:6], "Входы в систему", pad=(0.45, 0.32, 0.2, 0.62))
    timeseries(ax, times, [("Успешные", col("login_ok"), GREEN), ("Неудачные", col("login_fail"), RED)], bucket,
               stacked=False)


def dashboard_png(data: dict, width: float = 16, height: float = 10, dpi: int = 110) -> bytes:
    """Панель целиком в PNG (кнопка «Сохранить PNG» и отчёты)."""
    import io

    from matplotlib.figure import Figure

    fig = Figure(figsize=(width, height), dpi=dpi)
    render_dashboard(fig, data)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", facecolor=BG)
    return buf.getvalue()
