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


# Сигнатуры исполняемых файлов: программа, переименованная в «отчёт.png», распознаётся по содержимому
EXEC_PREFIXES = (
    b"\x7fELF",  # Linux
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",  # macOS Mach-O
    b"\xca\xfe\xba\xbe",  # macOS universal / Java class
    b"#!/",  # сценарий командной оболочки
)
ARCHIVE_EXT = {".zip", ".7z", ".rar"}
ZIP_MAX_UNPACKED = 200 * 1024 * 1024  # больше — подозрение на «zip-бомбу»
ZIP_MAX_RATIO = 100  # во сколько раз распакованный архив может быть больше сжатого


def looks_executable(data: bytes) -> bool:
    """Исполняемый файл по сигнатуре (первым байтам), независимо от расширения в имени."""
    if data[:2] == b"MZ" and len(data) >= 64:  # Windows PE: «MZ», по смещению 0x3C — адрес заголовка «PE\0\0»
        pe = int.from_bytes(data[0x3C:0x40], "little")
        if data[pe:pe + 4] == b"PE\x00\x00":
            return True
    return data.startswith(EXEC_PREFIXES)


def zip_problem(data: bytes, forbidden: list[str]) -> str:
    """Проверка содержимого .zip без распаковки на диск. Пустая строка — архив допустим."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if any(i.flag_bits & 0x1 for i in infos):
                return "Архив защищён паролем — его содержимое невозможно проверить"
            unpacked = sum(i.file_size for i in infos)
            if unpacked > ZIP_MAX_UNPACKED or unpacked > ZIP_MAX_RATIO * max(len(data), 1):
                return "Архив распаковывается в слишком большой объём (подозрение на «zip-бомбу»)"
            for info in infos:
                ext = extension(info.filename)
                if ext in forbidden:
                    return f"Архив содержит файл запрещённого типа ({ext})"
                if ext in ARCHIVE_EXT:
                    return "Вложенные архивы не поддерживаются проверкой"
                with zf.open(info) as member:
                    if looks_executable(member.read(4096)):
                        return f"Архив содержит исполняемый файл ({info.filename})"
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError):
        return "Архив повреждён или использует неподдерживаемый формат"
    return ""


def is_encrypted_zip(data: bytes) -> bool:
    """Архив с паролем нельзя проверить, поэтому он запрещается."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return any(info.flag_bits & 0x1 for info in zf.infolist())
    except zipfile.BadZipFile:
        return False


def extract_text(name: str, data: bytes) -> str:
    """Извлекает текст из поддерживаемых форматов (.txt, .csv, .docx, .xlsx, .pdf и документов в .zip)."""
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
    if ext == ".zip":
        # Текст документов внутри архива проверяется теми же DLP-правилами (архив уже проверен zip_problem)
        parts = []
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                try:
                    parts.append(extract_text(info.filename, zf.read(info)))
                except ValueError:
                    continue  # картинка и т.п. внутри архива — проверены только тип и сигнатура
        return "\n".join(parts)[:TEXT_LIMIT]
    raise ValueError("unsupported")


def check_file(name: str, data: bytes, max_mb: int, forbidden: list[str]) -> FileCheck:
    """Полная проверка файла перед отправкой."""
    ext = extension(name)
    if ext in forbidden:
        return FileCheck(False, f"Тип файла {ext} запрещён политикой безопасности")
    if len(data) > max_mb * 1024 * 1024:
        return FileCheck(False, f"Размер файла превышает {max_mb} МБ")
    if looks_executable(data):
        return FileCheck(False, "Файл является исполняемой программой (определено по содержимому, а не по имени)")
    if ext in (".7z", ".rar"):
        return FileCheck(False, f"Архивы {ext} не поддерживаются проверкой, используйте .zip")
    if ext == ".zip":
        problem = zip_problem(data, forbidden)
        if problem:
            return FileCheck(False, problem)
    try:
        text = extract_text(name, data)
        return FileCheck(True, text=text)
    except ValueError:
        # Формат без текстового содержимого (изображение и т.п.) — проверяется только тип и размер
        return FileCheck(True, checked=True)
    except Exception:
        # Файл повреждён: отправка возможна только с предупреждением (п. ТЗ «граничные ситуации»)
        return FileCheck(True, reason="Не удалось прочитать содержимое файла", checked=False)
