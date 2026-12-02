"""Построение диаграммы нарушений по дням и категориям сведений (изображение PNG)."""

import io
from datetime import date, timedelta

import matplotlib

matplotlib.use("Agg")  # отрисовка без графического интерфейса (на сервере)
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import MaxNLocator  # noqa: E402


def violations_chart(start: date, end: date, per_day: dict[date, int], per_category: dict[str, int]) -> bytes:
    """Две диаграммы: нарушения по дням и по категориям информации."""
    days = [start + timedelta(days=i) for i in range((end - start).days + 1)]
    values = [per_day.get(d, 0) for d in days]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5), gridspec_kw={"width_ratios": [3, 2]})
    ax1.bar([d.strftime("%d.%m") for d in days], values, color="#2F5496")
    ax1.set_title("Нарушения по дням")
    ax1.set_ylabel("Количество")
    ax1.tick_params(axis="x", rotation=60, labelsize=8)
    ax1.yaxis.set_major_locator(MaxNLocator(integer=True))  # только целые значения
    ax1.grid(axis="y", alpha=0.3)
    ax1.spines[["top", "right"]].set_visible(False)

    if per_category:
        names = list(per_category.keys())
        counts = [per_category[n] for n in names]
        ax2.barh(names, counts, color="#C55A11")
        ax2.invert_yaxis()
        ax2.xaxis.set_major_locator(MaxNLocator(integer=True))
    else:
        ax2.text(0.5, 0.5, "Нарушений нет", ha="center", va="center", fontsize=12)
        ax2.set_xticks([])
        ax2.set_yticks([])
    ax2.set_title("По категориям")
    ax2.spines[["top", "right"]].set_visible(False)

    fig.suptitle(f"Статистика нарушений за {start:%d.%m.%Y} – {end:%d.%m.%Y}")
    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=120)
    plt.close(fig)
    return buf.getvalue()
