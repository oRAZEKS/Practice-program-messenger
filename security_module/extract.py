"""Проверка файлов: расширение, размер, архивы с паролем, извлечение текста для DLP."""

import io
import zipfile
from dataclasses import dataclass

TEXT_LIMIT = 200_000  # проверяем не более 200 тыс. символов, чтобы не задерживать отправку


@dataclass
class FileCheck:
    allowed: bool
    reason: str = ""
    text: str = ""
    checked: bool = True  # False — текст извлечь не удалось


def extension(name: str) -> str:
    return "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""


IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"}
PREVIEW_MAX_BYTES = 10 * 1024 * 1024  # больше — показываем как обычный файл, без миниатюры


def is_image_name(name: str) -> bool:
    """Картинка ли это по расширению — такие файлы показываются в переписке миниатюрой."""
    return extension(name) in IMAGE_EXT


def is_encrypted_zip(data: bytes) -> bool:
    """Архив с паролем нельзя проверить, поэтому он запрещается."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return any(info.flag_bits & 0x1 for info in zf.infolist())
    except zipfile.BadZipFile:
        return False


def extract_text(name: str, data: bytes) -> str:
    """Извлекает текст из поддерживаемых форматов (.txt, .csv, .docx, .xlsx, .pdf)."""
    ext = extension(name)
    if ext in (".txt", ".csv", ".log", ".md", ".json", ".xml", ".py", ".sql"):
        for enc in ("utf-8", "cp1251"):
            try:
                return data.decode(enc)[:TEXT_LIMIT]
            except UnicodeDecodeError:
                continue
        return ""
    if ext == ".docx":
        from docx import Document

        doc = Document(io.BytesIO(data))
        parts = [p.text for p in doc.paragraphs]
        for table in doc.tables:
            for row in table.rows:
                parts.extend(cell.text for cell in row.cells)
        return "\n".join(parts)[:TEXT_LIMIT]
    if ext == ".xlsx":
        from openpyxl import load_workbook

        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        parts = []
        for ws in wb.worksheets:
            for row in ws.iter_rows(values_only=True):
                parts.extend(str(v) for v in row if v is not None)
        return "\n".join(parts)[:TEXT_LIMIT]
    if ext == ".pdf":
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        return "\n".join((page.extract_text() or "") for page in reader.pages)[:TEXT_LIMIT]
    raise ValueError("unsupported")


def check_file(name: str, data: bytes, max_mb: int, forbidden: list[str]) -> FileCheck:
    """Полная проверка файла перед отправкой."""
    ext = extension(name)
    if ext in forbidden:
        return FileCheck(False, f"Тип файла {ext} запрещён политикой безопасности")
    if len(data) > max_mb * 1024 * 1024:
        return FileCheck(False, f"Размер файла превышает {max_mb} МБ")
    if ext in (".zip", ".7z", ".rar") and (ext != ".zip" or is_encrypted_zip(data)):
        if ext != ".zip":
            return FileCheck(False, f"Архивы {ext} не поддерживаются проверкой, используйте .zip")
        return FileCheck(False, "Архив защищён паролем — его содержимое невозможно проверить")
    try:
        text = extract_text(name, data)
        return FileCheck(True, text=text)
    except ValueError:
        # Формат без текстового содержимого (изображение и т.п.) — проверяется только тип и размер
        return FileCheck(True, checked=True)
    except Exception:
        # Файл повреждён: отправка возможна только с предупреждением (п. ТЗ «граничные ситуации»)
        return FileCheck(True, reason="Не удалось прочитать содержимое файла", checked=False)
