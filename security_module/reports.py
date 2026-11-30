"""Формирование отчётов в форматах .docx и .xlsx."""

import io
from datetime import date, datetime

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Pt
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

AUTHOR = "Модуль безопасности системы обмена сообщениями"


def _cell(value) -> str:
    """Приводит значение из БД к строке для отчёта."""
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.strftime("%d.%m.%Y %H:%M")
    if isinstance(value, date):
        return value.strftime("%d.%m.%Y")
    return str(value)


def build_docx(
    title: str, period: tuple[date, date], headers: list[str], rows: list[list], summary: list[str]
) -> bytes:
    """Создаёт отчёт Word: заголовок, период, сводка и таблица."""
    doc = Document()
    style = doc.styles["Normal"]
    style.font.name = "Times New Roman"
    style.font.size = Pt(12)

    head = doc.add_heading(title, level=1)
    head.alignment = WD_ALIGN_PARAGRAPH.CENTER
    doc.add_paragraph(f"Период: {_cell(period[0])} – {_cell(period[1])}")
    doc.add_paragraph(f"Сформирован: {datetime.now():%d.%m.%Y %H:%M}. {AUTHOR}.")

    for line in summary:
        doc.add_paragraph(line, style="List Bullet")

    if rows:
        table = doc.add_table(rows=1, cols=len(headers))
        table.style = "Table Grid"
        for i, h in enumerate(headers):
            cell = table.rows[0].cells[i]
            cell.text = h
            cell.paragraphs[0].runs[0].bold = True
        for row in rows:
            cells = table.add_row().cells
            for i, value in enumerate(row):
                cells[i].text = _cell(value)
    else:
        doc.add_paragraph("За выбранный период записей нет.")

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def build_xlsx(
    title: str, period: tuple[date, date], headers: list[str], rows: list[list], summary: list[str]
) -> bytes:
    """Создаёт отчёт Excel: лист с данными и лист со сводкой."""
    wb = Workbook()
    ws = wb.active
    ws.title = "Данные"
    thin = Side(style="thin", color="999999")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    ws.append(headers)
    for c in range(1, len(headers) + 1):
        cell = ws.cell(row=1, column=c)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="2F5496")
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    for row in rows:
        ws.append([_cell(v) for v in row])
    for r in ws.iter_rows(min_row=1, max_row=ws.max_row, max_col=len(headers)):
        for cell in r:
            cell.border = border
    # Ширина столбцов по содержимому (не более 60 символов)
    for c in range(1, len(headers) + 1):
        width = max(len(str(ws.cell(row=r, column=c).value or "")) for r in range(1, ws.max_row + 1))
        ws.column_dimensions[get_column_letter(c)].width = min(max(width + 2, 10), 60)
    ws.freeze_panes = "A2"
    if rows:
        ws.auto_filter.ref = ws.dimensions

    info = wb.create_sheet("Сводка")
    info.append([title])
    info["A1"].font = Font(bold=True, size=14)
    info.append([f"Период: {_cell(period[0])} – {_cell(period[1])}"])
    info.append([f"Сформирован: {datetime.now():%d.%m.%Y %H:%M}"])
    for line in summary:
        info.append([line])
    info.column_dimensions["A"].width = 80

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
