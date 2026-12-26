import csv
import html
import logging
import os
import re
import shutil
import subprocess
from collections import deque
from pathlib import Path
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from docx import Document as DocxDocument
from openpyxl import load_workbook
from pypdf import PdfReader
from pptx import Presentation

from .models import Document


SUPPORTED_EXTENSIONS = {
    ".csv",
    ".htm",
    ".html",
    ".md",
    ".pdf",
    ".pptx",
    ".rtf",
    ".txt",
    ".docx",
    ".xlsx",
}
OCR_IMAGE_EXTENSIONS = {
    ".jpeg",
    ".jpg",
    ".png",
    ".tif",
    ".tiff",
    ".webp",
}
OCR_EXCLUDED_PACKAGE_SUFFIXES = (".photolibrary", ".photoslibrary")
CSV_SUMMARY_THRESHOLD = 100000


def _clean_decoded_text(value: str) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", " ", value)


def _decode_text(path: Path) -> str:
    data = path.read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return _clean_decoded_text(data.decode("utf-16"))
        except UnicodeDecodeError:
            pass
    if data and data.count(b"\x00") / float(len(data)) > 0.1:
        odd_nuls = data[1::2].count(b"\x00")
        even_nuls = data[0::2].count(b"\x00")
        encoding = "utf-16-le" if odd_nuls >= even_nuls else "utf-16-be"
        try:
            return _clean_decoded_text(data.decode(encoding))
        except UnicodeDecodeError:
            pass
    for encoding in ("utf-8", "cp1252", "latin-1"):
        try:
            return _clean_decoded_text(data.decode(encoding))
        except UnicodeDecodeError:
            continue
    return _clean_decoded_text(data.decode("cp1252", errors="replace"))


def _strip_html(value: str) -> str:
    value = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", value)
    value = re.sub(r"(?s)<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", html.unescape(value)).strip()


def _extract_image_ocr(path: Path) -> str:
    binary = shutil.which("tesseract")
    if not binary:
        raise RuntimeError(
            "Tesseract is required to OCR an image stored with a document extension"
        )
    result = subprocess.run(
        [binary, str(path), "stdout", "-l", "deu+eng"],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("Tesseract OCR failed: %s" % result.stderr.strip()[:300])
    return result.stdout.strip()


def _extract_pdf(path: Path) -> str:
    with path.open("rb") as handle:
        header = handle.read(16)
    if header.startswith(b"\x89PNG\r\n\x1a\n") or header.startswith(b"\xff\xd8\xff"):
        return _extract_image_ocr(path)
    pdf_logger = logging.getLogger("pypdf")
    previous_level = pdf_logger.level
    pdf_logger.setLevel(logging.ERROR)
    try:
        reader = PdfReader(str(path))
        pages = []
        for index, page in enumerate(reader.pages):
            text = page.extract_text() or ""
            if text.strip():
                pages.append("[Page %d]\n%s" % (index + 1, text))
        return "\n\n".join(pages)
    finally:
        pdf_logger.setLevel(previous_level)


def _extract_docx(path: Path) -> str:
    document = DocxDocument(str(path))
    blocks = [paragraph.text for paragraph in document.paragraphs if paragraph.text.strip()]
    for table in document.tables:
        for row in table.rows:
            blocks.append(" | ".join(cell.text.strip() for cell in row.cells))
    return "\n".join(blocks)


def _extract_pptx(path: Path) -> str:
    presentation = Presentation(str(path))
    slides = []
    for index, slide in enumerate(presentation.slides):
        values = []
        for shape in slide.shapes:
            if hasattr(shape, "text") and shape.text.strip():
                values.append(shape.text.strip())
        if values:
            slides.append("[Slide %d]\n%s" % (index + 1, "\n".join(values)))
    return "\n\n".join(slides)


def _extract_xlsx(path: Path) -> str:
    workbook = load_workbook(str(path), read_only=True, data_only=True)
    output = []
    for sheet in workbook.worksheets:
        output.append("[Sheet: %s]" % sheet.title)
        for row in sheet.iter_rows(values_only=True):
            values = [str(value) for value in row if value is not None]
            if values:
                output.append(" | ".join(values))
    workbook.close()
    return "\n".join(output)


def _extract_large_csv(path: Path) -> str:
    sample_bytes = path.read_bytes()[:65536]
    encoding = "utf-8"
    for candidate in ("utf-8", "utf-16", "cp1252", "latin-1"):
        try:
            sample = sample_bytes.decode(candidate)
            encoding = candidate
            break
        except UnicodeDecodeError:
            continue
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    row_count = 0
    header: List[str] = []
    first_rows: List[List[str]] = []
    last_rows = deque(maxlen=5)
    numeric_min: Dict[int, float] = {}
    numeric_max: Dict[int, float] = {}
    with path.open("r", encoding=encoding, errors="replace", newline="") as handle:
        reader = csv.reader(handle, dialect)
        for row in reader:
            if row_count == 0:
                header = [str(value).strip() for value in row[:64]]
            else:
                cleaned = [str(value).strip()[:500] for value in row[:64]]
                if len(first_rows) < 20:
                    first_rows.append(cleaned)
                last_rows.append(cleaned)
                for index, value in enumerate(cleaned):
                    normalized = value.replace(",", ".") if dialect.delimiter != "," else value
                    try:
                        number = float(normalized)
                    except ValueError:
                        continue
                    numeric_min[index] = min(numeric_min.get(index, number), number)
                    numeric_max[index] = max(numeric_max.get(index, number), number)
            row_count += 1
    lines = [
        "[Large CSV semantic summary]",
        "File: %s" % path.name,
        "Size bytes: %d" % path.stat().st_size,
        "Data rows: %d" % max(row_count - 1, 0),
        "Columns: %d" % len(header),
        "Header: %s" % " | ".join(header),
        "",
        "First rows:",
    ]
    lines.extend(" | ".join(row) for row in first_rows)
    lines.extend(["", "Last rows:"])
    lines.extend(" | ".join(row) for row in last_rows)
    if numeric_min:
        lines.extend(["", "Numeric ranges:"])
        for index in sorted(numeric_min):
            label = header[index] if index < len(header) and header[index] else "column_%d" % (index + 1)
            lines.append(
                "%s: min=%s max=%s" % (label, numeric_min[index], numeric_max[index])
            )
    return "\n".join(lines)


def extract_file(path: Path, max_bytes: int) -> Optional[str]:
    if path.stat().st_size > max_bytes:
        return None
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        return _extract_pdf(path)
    if suffix == ".docx":
        return _extract_docx(path)
    if suffix == ".pptx":
        return _extract_pptx(path)
    if suffix == ".xlsx":
        return _extract_xlsx(path)
    if suffix == ".csv" and path.stat().st_size > CSV_SUMMARY_THRESHOLD:
        return _extract_large_csv(path)
    value = _decode_text(path)
    if suffix in (".html", ".htm", ".rtf"):
        return _strip_html(value)
    return value


def iter_document_files(
    roots: Iterable[str],
    excluded_dirs: Iterable[str],
    max_bytes: int,
    excluded_paths: Iterable[str] = (),
    is_current: Optional[Callable[[str, float, int], bool]] = None,
) -> Iterator[Document]:
    for path in iter_supported_paths(roots, excluded_dirs, excluded_paths):
        try:
            canonical = str(path.resolve())
            stat = path.stat()
            metadata = {"extension": path.suffix.lower(), "size": stat.st_size}
            if is_current and is_current(canonical, stat.st_mtime, stat.st_size):
                metadata["_unchanged"] = True
                yield Document(
                    source_type="document",
                    source_uri=canonical,
                    title=path.stem,
                    content="",
                    project=(
                        "obsidian"
                        if ".obsidian" not in canonical and "Zyrial-Knowledge" in canonical
                        else ""
                    ),
                    created_at=(
                        stat.st_birthtime if hasattr(stat, "st_birthtime") else stat.st_ctime
                    ),
                    modified_at=stat.st_mtime,
                    metadata=metadata,
                )
                continue
            content = extract_file(path, max_bytes)
            if not content or not content.strip():
                continue
            yield Document(
                source_type="document",
                source_uri=canonical,
                title=path.stem,
                content=content,
                project="obsidian" if ".obsidian" not in canonical and "Zyrial-Knowledge" in canonical else "",
                created_at=stat.st_birthtime if hasattr(stat, "st_birthtime") else stat.st_ctime,
                modified_at=stat.st_mtime,
                metadata=metadata,
            )
        except Exception:
            continue


def iter_ocr_document_files(
    roots: Iterable[str],
    excluded_dirs: Iterable[str],
    max_bytes: int,
    excluded_paths: Iterable[str] = (),
    is_current: Optional[Callable[[str, float, int], bool]] = None,
) -> Iterator[Document]:
    """Yield OCR text from explicitly configured image roots.

    OCR discovery is intentionally separate from normal document discovery so
    callers cannot accidentally scan an entire home directory or photo
    library.  Individual image failures are ignored, matching the fail-soft
    behaviour of the regular document pipeline.
    """
    paths = iter_supported_paths(
        roots,
        excluded_dirs,
        excluded_paths,
        supported_extensions=OCR_IMAGE_EXTENSIONS,
        excluded_directory_suffixes=OCR_EXCLUDED_PACKAGE_SUFFIXES,
    )
    for path in paths:
        try:
            canonical = str(path.resolve())
            stat = path.stat()
            if stat.st_size > max_bytes:
                continue
            project = (
                "obsidian"
                if ".obsidian" not in canonical and "Zyrial-Knowledge" in canonical
                else ""
            )
            metadata = {
                "extension": path.suffix.lower(),
                "size": stat.st_size,
                "ocr": True,
                "ocr_languages": "deu+eng",
            }
            if is_current and is_current(canonical, stat.st_mtime, stat.st_size):
                metadata["_unchanged"] = True
                yield Document(
                    source_type="document",
                    source_uri=canonical,
                    title=path.stem,
                    content="",
                    project=project,
                    created_at=(
                        stat.st_birthtime if hasattr(stat, "st_birthtime") else stat.st_ctime
                    ),
                    modified_at=stat.st_mtime,
                    metadata=metadata,
                )
                continue
            content = _extract_image_ocr(path)
            if not content or not content.strip():
                continue
            yield Document(
                source_type="document",
                source_uri=canonical,
                title=path.stem,
                content=content,
                project=project,
                created_at=stat.st_birthtime if hasattr(stat, "st_birthtime") else stat.st_ctime,
                modified_at=stat.st_mtime,
                metadata=metadata,
            )
        except Exception:
            continue


def iter_supported_paths(
    roots: Iterable[str],
    excluded_dirs: Iterable[str],
    excluded_paths: Iterable[str] = (),
    supported_extensions: Optional[Iterable[str]] = None,
    excluded_directory_suffixes: Iterable[str] = (),
) -> Iterator[Path]:
    excluded = set(excluded_dirs)
    extensions = set(supported_extensions or SUPPORTED_EXTENSIONS)
    package_suffixes = tuple(value.lower() for value in excluded_directory_suffixes)
    excluded_prefixes = [str(Path(value).expanduser().resolve()) for value in excluded_paths]
    seen: Set[str] = set()
    for root_value in roots:
        root = Path(root_value).expanduser()
        if not root.exists():
            continue
        resolved_root = root.resolve()
        if root.name.lower().endswith(package_suffixes) or resolved_root.name.lower().endswith(
            package_suffixes
        ):
            continue
        for current_root, directory_names, file_names in os.walk(str(root)):
            current_resolved = str(Path(current_root).resolve())
            if any(
                current_resolved == prefix or current_resolved.startswith(prefix + os.sep)
                for prefix in excluded_prefixes
            ):
                directory_names[:] = []
                continue
            directory_names[:] = [
                name
                for name in directory_names
                if name not in excluded and not name.startswith(".Trash")
                and not name.lower().endswith(package_suffixes)
            ]
            for file_name in file_names:
                path = Path(current_root) / file_name
                if path.suffix.lower() not in extensions:
                    continue
                try:
                    canonical = str(path.resolve())
                    if canonical in seen:
                        continue
                    seen.add(canonical)
                    yield path
                except Exception:
                    continue
