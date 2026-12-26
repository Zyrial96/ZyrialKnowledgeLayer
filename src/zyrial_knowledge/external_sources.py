"""Read-only external knowledge sources.

The Maildir adapter executes a fixed Python standard-library parser over SSH and
consumes its JSONL output.  Message bodies are parsed remotely, so attachments
and raw RFC822 messages never cross the connection.

The Chrome adapter opens configured History databases as immutable SQLite files
and emits bounded daily/domain aggregates containing sanitized HTTP(S) URLs.
"""

import base64
import datetime
import hashlib
import json
import math
import re
import sqlite3
import subprocess
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from .models import Document
from .redact import redact_secrets


SAFE_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
SAFE_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_PROGRAM = re.compile(r"^(?:/[-A-Za-z0-9._]+)+$|^[A-Za-z0-9][A-Za-z0-9._-]*$")
CHROME_EPOCH_OFFSET_SECONDS = 11644473600
SENSITIVE_PATH_KEYS = {
    "access_token",
    "apikey",
    "api_key",
    "auth",
    "authorization",
    "code",
    "password",
    "passwd",
    "reset",
    "secret",
    "session",
    "token",
}
TOKEN_LIKE_PATH_SEGMENT = re.compile(r"^(?=.*[A-Za-z])(?=.*[0-9])[A-Za-z0-9._~-]{24,}$")


REMOTE_MAILDIR_PROGRAM = r'''
import base64
import email.policy
import fnmatch
import hashlib
import html.parser
import io
import json
import os
import re
import selectors
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from xml.etree import ElementTree

CONFIG = json.loads(base64.b64decode("__CONFIG_B64__").decode("utf-8"))
ROOT = os.path.abspath(os.path.expanduser(CONFIG["maildir"]))
MAX_MESSAGE_BYTES = int(CONFIG["max_message_bytes"])
MAX_TEXT_CHARS = int(CONFIG["max_text_chars"])
MAX_ATTACHMENT_BYTES = int(CONFIG["max_attachment_bytes"])
MAX_ATTACHMENT_TEXT_CHARS = int(CONFIG["max_attachment_text_chars"])
MAX_ATTACHMENT_UNCOMPRESSED_BYTES = int(CONFIG["max_attachment_uncompressed_bytes"])
MAX_ATTACHMENTS_PER_MESSAGE = int(CONFIG["max_attachments_per_message"])
ATTACHMENT_TIMEOUT = int(CONFIG["attachment_timeout"])
PDF_OCR_MAX_PAGES = int(CONFIG["pdf_ocr_max_pages"])
PDF_OCR_DPI = int(CONFIG["pdf_ocr_dpi"])
PDF_OCR_MAX_PIXELS = int(CONFIG["pdf_ocr_max_pixels"])
PDF_OCR_MAX_IMAGE_BYTES = int(CONFIG["pdf_ocr_max_image_bytes"])
PDF_OCR_MIN_TEXT_CHARS = int(CONFIG["pdf_ocr_min_text_chars"])
INCLUDE = list(CONFIG.get("include_mailboxes") or [])
EXCLUDE = list(CONFIG.get("exclude_mailboxes") or [])
INVENTORY_ONLY = bool(CONFIG.get("inventory_only", False))

TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".jsonl", ".xml",
    ".yaml", ".yml", ".log", ".ics", ".vcf", ".ini", ".cfg", ".conf",
}
IMAGE_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".gif", ".webp",
}
OFFICE_EXTENSIONS = {".docx", ".xlsx", ".pptx", ".odt"}
OFFICE_CONTENT_TYPES = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
    "application/vnd.oasis.opendocument.text": ".odt",
}
COMMAND_CANDIDATES = {
    "pdftotext": (
        "/usr/bin/pdftotext",
        "/usr/local/bin/pdftotext",
        "/opt/homebrew/bin/pdftotext",
    ),
    "tesseract": (
        "/usr/bin/tesseract",
        "/usr/local/bin/tesseract",
        "/opt/homebrew/bin/tesseract",
    ),
    "pdftoppm": (
        "/usr/bin/pdftoppm",
        "/usr/local/bin/pdftoppm",
        "/opt/homebrew/bin/pdftoppm",
    ),
    "pdftocairo": (
        "/usr/bin/pdftocairo",
        "/usr/local/bin/pdftocairo",
        "/opt/homebrew/bin/pdftocairo",
    ),
    "pdfinfo": (
        "/usr/bin/pdfinfo",
        "/usr/local/bin/pdfinfo",
        "/opt/homebrew/bin/pdfinfo",
    ),
}


class VisibleHTML(html.parser.HTMLParser):
    def __init__(self):
        html.parser.HTMLParser.__init__(self, convert_charrefs=True)
        self.values = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag.lower() in ("script", "style", "noscript", "template", "head"):
            self.hidden += 1
        elif not self.hidden and tag.lower() in (
            "br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"
        ):
            self.values.append("\n")

    def handle_endtag(self, tag):
        if tag.lower() in ("script", "style", "noscript", "template", "head"):
            self.hidden = max(0, self.hidden - 1)
        elif not self.hidden and tag.lower() in (
            "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"
        ):
            self.values.append("\n")

    def handle_data(self, data):
        if not self.hidden:
            self.values.append(data)

    def text(self):
        lines = []
        for line in "".join(self.values).splitlines():
            cleaned = " ".join(line.split())
            if cleaned:
                lines.append(cleaned)
        return "\n".join(lines)


def clean_header(value):
    return " ".join(str(value or "").replace("\x00", "").split())


def matches(patterns, mailbox, relative):
    return any(fnmatch.fnmatch(mailbox, pattern) or fnmatch.fnmatch(relative, pattern)
               for pattern in patterns)


def mailbox_name(relative):
    parts = relative.split("/")
    try:
        marker = max(index for index, value in enumerate(parts) if value in ("cur", "new"))
    except ValueError:
        return None
    if marker != len(parts) - 2:
        return None
    parent = "/".join(parts[:marker]).strip("/")
    return parent or "INBOX"


def text_value(part):
    try:
        value = part.get_content()
    except Exception:
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            return ""
        charset = part.get_content_charset() or "utf-8"
        try:
            value = payload.decode(charset, errors="replace")
        except (LookupError, UnicodeError):
            value = payload.decode("utf-8", errors="replace")
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return str(value)


def visible_content(message):
    plain = []
    rich = []
    attachment_parts = []

    def visit(part):
        filename = part.get_filename()
        disposition = str(part.get_content_disposition() or "").lower()
        if disposition == "attachment" or filename:
            attachment_parts.append(part)
            return
        content_type = str(part.get_content_type() or "").lower()
        if content_type == "message/rfc822":
            return
        if part.is_multipart():
            try:
                children = part.iter_parts()
            except AttributeError:
                children = part.get_payload() or []
            for child in children:
                visit(child)
            return
        if content_type == "text/plain":
            plain.append(text_value(part))
        elif content_type == "text/html":
            parser = VisibleHTML()
            try:
                parser.feed(text_value(part))
                parser.close()
                rich.append(parser.text())
            except Exception:
                return

    visit(message)
    body = "\n\n".join(value.strip() for value in (plain or rich) if value.strip())
    return body, attachment_parts


def clean_text(value):
    lines = []
    for line in str(value or "").replace("\x00", "").splitlines():
        cleaned = " ".join(line.split())
        if cleaned:
            lines.append(cleaned)
    return "\n".join(lines)


def bounded_text_limit(value, max_chars):
    cleaned = clean_text(value)
    limit = max(0, int(max_chars))
    if len(cleaned) <= limit:
        return cleaned, False
    return cleaned[:limit], True


def bounded_text(value):
    return bounded_text_limit(value, MAX_ATTACHMENT_TEXT_CHARS)


def fixed_program(name):
    for candidate in COMMAND_CANDIDATES.get(name, ()):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def bounded_command(command, working_directory, timeout=None, max_chars=None):
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd=working_directory,
        close_fds=True,
    )
    if process.stdout is None:
        process.kill()
        process.wait()
        return "", "parse_failed", False
    output = bytearray()
    character_limit = (
        MAX_ATTACHMENT_TEXT_CHARS
        if max_chars is None
        else max(0, min(int(max_chars), MAX_ATTACHMENT_TEXT_CHARS))
    )
    max_output_bytes = max(1, character_limit * 4)
    command_timeout = (
        ATTACHMENT_TIMEOUT
        if timeout is None
        else max(0.1, min(float(timeout), ATTACHMENT_TIMEOUT))
    )
    deadline = time.monotonic() + command_timeout
    selector = selectors.DefaultSelector()
    descriptor = process.stdout.fileno()
    os.set_blocking(descriptor, False)
    selector.register(descriptor, selectors.EVENT_READ)
    status = "extracted"
    truncated = False
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                status = "timeout"
                process.kill()
                break
            events = selector.select(min(0.2, remaining))
            if events:
                try:
                    data = os.read(descriptor, 65536)
                except BlockingIOError:
                    data = b""
                if data:
                    remaining_bytes = max_output_bytes - len(output)
                    if len(data) > remaining_bytes:
                        output.extend(data[:remaining_bytes])
                        truncated = True
                        process.kill()
                        break
                    output.extend(data)
                elif process.poll() is not None:
                    break
            elif process.poll() is not None:
                try:
                    data = os.read(descriptor, 65536)
                except BlockingIOError:
                    data = b""
                if data:
                    output.extend(data[:max(0, max_output_bytes - len(output))])
                    truncated = len(output) >= max_output_bytes
                else:
                    break
        try:
            return_code = process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            return_code = -1
        if status == "extracted" and return_code:
            status = "parse_failed"
    finally:
        selector.close()
        process.stdout.close()
        if process.poll() is None:
            process.kill()
            process.wait()
    decoded = bytes(output).decode("utf-8", errors="replace")
    text, character_truncated = bounded_text_limit(decoded, character_limit)
    return text, status, truncated or character_truncated


def xml_text(data):
    root = ElementTree.fromstring(data)
    values = []
    characters = 0
    truncated = False
    for value in root.itertext():
        cleaned = clean_text(value)
        if not cleaned:
            continue
        remaining = MAX_ATTACHMENT_TEXT_CHARS - characters
        if remaining <= 0:
            truncated = True
            break
        piece = cleaned[:remaining]
        values.append(piece)
        characters += len(piece) + 1
        if len(piece) < len(cleaned):
            truncated = True
            break
    return "\n".join(values), truncated


def safe_zip_members(payload):
    archive = zipfile.ZipFile(io.BytesIO(payload))
    infos = archive.infolist()
    if len(infos) > 10000:
        archive.close()
        raise ValueError("too_many_archive_members")
    total = 0
    for info in infos:
        if info.flag_bits & 0x1:
            archive.close()
            raise ValueError("encrypted_archive")
        total += max(0, int(info.file_size))
        if total > MAX_ATTACHMENT_UNCOMPRESSED_BYTES:
            archive.close()
            raise ValueError("archive_too_large")
    return archive


def office_text(payload, extension):
    archive = safe_zip_members(payload)
    values = []
    truncated = False
    try:
        names = set(archive.namelist())
        selected = []
        if extension == ".docx":
            selected = sorted(
                name for name in names
                if name == "word/document.xml"
                or name.startswith("word/header")
                or name.startswith("word/footer")
            )
        elif extension == ".pptx":
            selected = sorted(
                name for name in names
                if name.startswith("ppt/slides/slide") and name.endswith(".xml")
            )
        elif extension == ".odt":
            selected = ["content.xml"] if "content.xml" in names else []
        elif extension == ".xlsx":
            shared = []
            if "xl/sharedStrings.xml" in names:
                shared_root = ElementTree.fromstring(
                    archive.read("xl/sharedStrings.xml")
                )
                for item in shared_root:
                    shared.append(clean_text(" ".join(item.itertext())))
            for name in sorted(
                item for item in names
                if item.startswith("xl/worksheets/sheet") and item.endswith(".xml")
            ):
                root = ElementTree.fromstring(archive.read(name))
                for cell in root.iter():
                    if not str(cell.tag).endswith("}c"):
                        continue
                    cell_type = str(cell.attrib.get("t") or "")
                    raw = ""
                    for child in cell:
                        if str(child.tag).endswith("}v"):
                            raw = str(child.text or "")
                            break
                        if str(child.tag).endswith("}is"):
                            raw = " ".join(child.itertext())
                            break
                    if cell_type == "s":
                        try:
                            raw = shared[int(raw)]
                        except (IndexError, TypeError, ValueError):
                            raw = ""
                    if raw:
                        values.append(clean_text(raw))
            return bounded_text("\n".join(value for value in values if value))
        for name in selected:
            if name not in names:
                continue
            text, item_truncated = xml_text(archive.read(name))
            if text:
                values.append(text)
            if item_truncated:
                truncated = True
                break
    finally:
        archive.close()
    text, bounded_truncated = bounded_text("\n".join(values))
    return text, truncated or bounded_truncated


def parser_name(filename, content_type):
    extension = os.path.splitext(filename.casefold())[1]
    if extension == ".pdf" or content_type == "application/pdf":
        return "pdftotext", ".pdf"
    if extension in IMAGE_EXTENSIONS or content_type.startswith("image/"):
        return "tesseract", extension if extension in IMAGE_EXTENSIONS else ".img"
    office_extension = (
        extension if extension in OFFICE_EXTENSIONS
        else OFFICE_CONTENT_TYPES.get(content_type, "")
    )
    if office_extension:
        return office_extension.lstrip("."), office_extension
    if extension in TEXT_EXTENSIONS or content_type.startswith("text/"):
        return "text", extension if extension in TEXT_EXTENSIONS else ".txt"
    return "", extension


def png_dimensions(path):
    try:
        with open(path, "rb") as handle:
            header = handle.read(24)
    except OSError:
        return None
    if (
        len(header) != 24
        or header[:8] != b"\x89PNG\r\n\x1a\n"
        or header[12:16] != b"IHDR"
    ):
        return None
    width = int.from_bytes(header[16:20], byteorder="big")
    height = int.from_bytes(header[20:24], byteorder="big")
    if width <= 0 or height <= 0:
        return None
    return width, height


def pdf_page_count(input_path, directory, deadline):
    program = fixed_program("pdfinfo")
    if program is None:
        return None
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    probe_timeout = min(5.0, max(0.1, remaining * 0.2))
    output, status, _truncated = bounded_command(
        [program, input_path],
        directory,
        timeout=probe_timeout,
        max_chars=4096,
    )
    if status != "extracted":
        return None
    match = re.search(r"^Pages:\s*(\d{1,9})\s*$", output, re.IGNORECASE | re.MULTILINE)
    if not match:
        return None
    try:
        pages = int(match.group(1))
    except ValueError:
        return None
    return pages if pages > 0 else None


def scanned_pdf_text(input_path, directory, deadline):
    renderer_name = ""
    renderer = fixed_program("pdftoppm")
    if renderer is not None:
        renderer_name = "pdftoppm"
    else:
        renderer = fixed_program("pdftocairo")
        if renderer is not None:
            renderer_name = "pdftocairo"
    tesseract = fixed_program("tesseract")
    if renderer is None or tesseract is None:
        return "", "ocr_tool_unavailable", False, ""

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return "", "timeout", False, renderer_name + "+tesseract"
    page_count = pdf_page_count(input_path, directory, deadline)
    known_page_truncation = bool(
        page_count is not None and page_count > PDF_OCR_MAX_PAGES
    )
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return "", "timeout", known_page_truncation, renderer_name + "+tesseract"
    page_prefix = os.path.join(directory, "ocr-page")
    render_command = [
        renderer,
        "-f",
        "1",
        "-l",
        str(PDF_OCR_MAX_PAGES),
        "-r",
        str(PDF_OCR_DPI),
        "-png",
        input_path,
        page_prefix,
    ]
    _render_output, render_status, _render_truncated = bounded_command(
        render_command,
        directory,
        timeout=remaining,
        max_chars=1,
    )
    if render_status != "extracted":
        return "", render_status, False, renderer_name + "+tesseract"

    pages = []
    for name in os.listdir(directory):
        match = re.fullmatch(r"ocr-page-(\d+)\.png", name)
        if not match:
            continue
        path = os.path.join(directory, name)
        try:
            file_stat = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISREG(file_stat.st_mode) or os.path.islink(path):
            continue
        os.chmod(path, 0o600)
        pages.append((int(match.group(1)), path, int(file_stat.st_size)))
    pages.sort(key=lambda value: value[0])
    if not pages:
        return "", "ocr_render_empty", False, renderer_name + "+tesseract"
    if len(pages) > PDF_OCR_MAX_PAGES:
        return "", "ocr_page_limit", False, renderer_name + "+tesseract"

    total_pixels = 0
    for _page_number, page_path, page_size in pages:
        if page_size > PDF_OCR_MAX_IMAGE_BYTES:
            return "", "ocr_image_limit", False, renderer_name + "+tesseract"
        dimensions = png_dimensions(page_path)
        if dimensions is None:
            return "", "ocr_invalid_image", False, renderer_name + "+tesseract"
        total_pixels += dimensions[0] * dimensions[1]
        if total_pixels > PDF_OCR_MAX_PIXELS:
            return "", "ocr_pixel_limit", False, renderer_name + "+tesseract"

    values = []
    characters = 0
    truncated = known_page_truncation
    failure_status = ""
    for page_number, page_path, _page_size in pages:
        remaining = deadline - time.monotonic()
        remaining_characters = MAX_ATTACHMENT_TEXT_CHARS - characters
        if remaining <= 0:
            failure_status = "timeout"
            truncated = True
            break
        if remaining_characters <= 0:
            truncated = True
            break
        page_text, page_status, page_truncated = bounded_command(
            [
                tesseract,
                page_path,
                "stdout",
                "-l",
                "deu+eng",
                "--psm",
                "6",
            ],
            directory,
            timeout=remaining,
            max_chars=remaining_characters,
        )
        if page_status != "extracted":
            failure_status = page_status
            truncated = True
            break
        if page_text:
            marker = "Seite %d" % page_number
            available = MAX_ATTACHMENT_TEXT_CHARS - characters
            value = (marker + "\n" + page_text)[:available]
            values.append(value)
            characters += len(value) + 1
            if len(value) < len(marker) + 1 + len(page_text):
                truncated = True
                break
        truncated = truncated or page_truncated
    text, bounded_truncated = bounded_text("\n".join(values))
    if text:
        return (
            text,
            "extracted",
            truncated or bounded_truncated or bool(failure_status),
            renderer_name + "+tesseract",
        )
    return (
        "",
        failure_status or "ocr_empty",
        truncated or bounded_truncated,
        renderer_name + "+tesseract",
    )


def parse_attachment(part, payload, filename, content_type):
    parser, extension = parser_name(filename, content_type)
    if not parser:
        return "", "unsupported", False, ""
    if parser == "text":
        charset = part.get_content_charset() or "utf-8"
        try:
            value = payload.decode(charset, errors="replace")
        except LookupError:
            value = payload.decode("utf-8", errors="replace")
        text, truncated = bounded_text(value)
        return text, "extracted" if text else "empty", truncated, parser
    if parser in ("docx", "xlsx", "pptx", "odt"):
        try:
            text, truncated = office_text(payload, "." + parser)
        except (ElementTree.ParseError, KeyError, OSError, ValueError, zipfile.BadZipFile):
            return "", "parse_failed", False, parser
        return text, "extracted" if text else "empty", truncated, parser

    program = fixed_program(parser)
    if program is None:
        return "", "tool_unavailable", False, parser
    with tempfile.TemporaryDirectory(prefix="zyrial-mail-attachment-") as directory:
        os.chmod(directory, 0o700)
        input_path = os.path.join(directory, "input" + extension)
        descriptor = os.open(
            input_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            try:
                os.close(descriptor)
            except OSError:
                pass
            raise
        if parser != "pdftotext":
            command = [
                program,
                input_path,
                "stdout",
                "-l",
                "deu+eng",
                "--psm",
                "6",
            ]
            text, status, truncated = bounded_command(command, directory)
        else:
            deadline = time.monotonic() + ATTACHMENT_TIMEOUT
            text, status, truncated = bounded_command(
                [program, "-layout", "-nopgbrk", input_path, "-"],
                directory,
                timeout=max(0.1, deadline - time.monotonic()),
            )
            visible_characters = sum(
                1 for value in text if value.isalnum()
            )
            if (
                status == "extracted"
                and visible_characters < PDF_OCR_MIN_TEXT_CHARS
            ):
                ocr_text, ocr_status, ocr_truncated, ocr_parser = scanned_pdf_text(
                    input_path,
                    directory,
                    deadline,
                )
                if ocr_text:
                    text = ocr_text
                    status = "extracted"
                    truncated = truncated or ocr_truncated
                    parser = "pdftotext+" + ocr_parser
                elif text:
                    parser = "pdftotext+" + (ocr_parser or ocr_status)
                    truncated = truncated or ocr_truncated
                else:
                    status = ocr_status
                    parser = "pdftotext+" + (ocr_parser or "ocr")
                    truncated = truncated or ocr_truncated
    if status == "extracted" and not text:
        status = "empty"
    return text, status, truncated, parser


def attachment_records(parts):
    records = []
    inventory = []
    for index, part in enumerate(parts, start=1):
        original_filename = clean_header(part.get_filename())
        filename = original_filename or "attachment-%d" % index
        content_type = str(part.get_content_type() or "application/octet-stream").lower()
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            payload = b""
        payload_hash = hashlib.sha256(payload).hexdigest()
        attachment_id = hashlib.sha256(
            ("%d\0%s\0%s\0%s" % (
                index, filename, content_type, payload_hash
            )).encode("utf-8")
        ).hexdigest()
        parser, _extension = parser_name(filename, content_type)
        entry = {
            "attachment_index": index,
            "attachment_id": attachment_id,
            "filename": filename,
            "has_filename": bool(original_filename),
            "content_type": content_type,
            "size": len(payload),
            "content_sha256": payload_hash,
            "parser": parser,
            "status": "unsupported",
            "content_chars": 0,
            "content_parts": 0,
            "content_truncated": False,
        }
        if index > MAX_ATTACHMENTS_PER_MESSAGE:
            entry["status"] = "attachment_limit"
            inventory.append(entry)
            continue
        if len(payload) > MAX_ATTACHMENT_BYTES:
            entry["status"] = "too_large"
            inventory.append(entry)
            continue
        if INVENTORY_ONLY:
            entry["status"] = "inventory" if parser else "unsupported"
            if parser:
                entry["content_parts"] = 1
                records.append({
                    "record_type": "attachment",
                    "attachment_index": index,
                    "attachment_id": attachment_id,
                    "filename": filename,
                    "content_type": content_type,
                    "attachment_size": len(payload),
                    "content_sha256": payload_hash,
                    "parser": parser,
                    "status": "inventory",
                    "content": "inventory",
                    "content_part": 1,
                    "content_parts": 1,
                    "content_chars": 0,
                    "content_truncated": False,
                })
            inventory.append(entry)
            continue
        try:
            text, status, truncated, used_parser = parse_attachment(
                part, payload, filename, content_type
            )
        except Exception:
            text, status, truncated, used_parser = "", "parse_failed", False, parser
        entry["parser"] = used_parser or parser
        entry["status"] = status
        entry["content_chars"] = len(text)
        entry["content_truncated"] = bool(truncated)
        if status == "extracted" and text:
            content_parts = max(
                1, (len(text) + MAX_TEXT_CHARS - 1) // MAX_TEXT_CHARS
            )
            entry["content_parts"] = content_parts
            for content_part in range(content_parts):
                start = content_part * MAX_TEXT_CHARS
                records.append({
                    "record_type": "attachment",
                    "attachment_index": index,
                    "attachment_id": attachment_id,
                    "filename": filename,
                    "content_type": content_type,
                    "attachment_size": len(payload),
                    "content_sha256": payload_hash,
                    "parser": used_parser,
                    "status": status,
                    "content": (
                        "inventory"
                        if INVENTORY_ONLY
                        else text[start:start + MAX_TEXT_CHARS]
                    ),
                    "content_part": content_part + 1,
                    "content_parts": content_parts,
                    "content_chars": len(text),
                    "content_truncated": bool(truncated),
                })
        inventory.append(entry)
    return records, inventory


def timestamp(message, fallback):
    try:
        value = parsedate_to_datetime(str(message.get("Date") or ""))
        if value is None:
            return float(fallback)
        if value.tzinfo is None:
            import datetime
            value = value.replace(tzinfo=datetime.timezone.utc)
        return float(value.timestamp())
    except Exception:
        return float(fallback)


def emit(value):
    sys.stdout.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


if not os.path.isdir(ROOT):
    sys.stderr.write("Configured Maildir is unavailable\n")
    raise SystemExit(3)

for directory, directories, filenames in os.walk(ROOT, topdown=True, followlinks=False):
    directories[:] = sorted(value for value in directories if not os.path.islink(
        os.path.join(directory, value)
    ))
    for filename in sorted(filenames):
        path = os.path.join(directory, filename)
        relative = os.path.relpath(path, ROOT).replace(os.sep, "/")
        mailbox = mailbox_name(relative)
        if mailbox is None:
            continue
        if INCLUDE and not matches(INCLUDE, mailbox, relative):
            continue
        if EXCLUDE and matches(EXCLUDE, mailbox, relative):
            continue
        try:
            file_stat = os.lstat(path)
            if not stat.S_ISREG(file_stat.st_mode):
                continue
            if file_stat.st_size > MAX_MESSAGE_BYTES:
                emit({"_error": "message_too_large", "relative_path": relative})
                continue
            with open(path, "rb") as handle:
                message = BytesParser(policy=email.policy.default).parse(handle)
            body, attachment_parts = visible_content(message)
            extracted_attachments, attachment_inventory = attachment_records(
                attachment_parts
            )
            attachments = [
                str(entry["filename"])
                for entry in attachment_inventory
                if entry.get("filename") and entry.get("has_filename")
            ]
            subject = clean_header(message.get("Subject")) or "(ohne Betreff)"
            sender = clean_header(message.get("From"))
            recipient = clean_header(message.get("To"))
            date_header = clean_header(message.get("Date"))
            headers = ["Subject: " + subject]
            if sender:
                headers.append("From: " + sender)
            if recipient:
                headers.append("To: " + recipient)
            if date_header:
                headers.append("Date: " + date_header)
            if attachments:
                headers.append("Attachments: " + ", ".join(attachments))
            content = "\n".join(headers)
            if body:
                content += "\n\n" + body
            message_id = clean_header(message.get("Message-ID")).strip("<>")
            content_parts = max(
                1, (len(content) + MAX_TEXT_CHARS - 1) // MAX_TEXT_CHARS
            )
            for content_part in range(content_parts):
                start = content_part * MAX_TEXT_CHARS
                emit({
                    "record_type": "message",
                    "relative_path": relative,
                    "mailbox": mailbox,
                    "message_id": message_id,
                    "subject": subject,
                    "from": sender,
                    "to": recipient,
                    "date": date_header,
                    "attachments": attachments,
                    "attachment_inventory": attachment_inventory,
                    "content": (
                        "inventory"
                        if INVENTORY_ONLY
                        else content[start:start + MAX_TEXT_CHARS]
                    ),
                    "content_part": content_part + 1,
                    "content_parts": content_parts,
                    "content_chars": len(content),
                    "content_truncated": False,
                    "created_at": timestamp(message, file_stat.st_mtime),
                    "modified_at": float(file_stat.st_mtime),
                    "size": int(file_stat.st_size),
                })
            for attachment in extracted_attachments:
                value = dict(attachment)
                value.update({
                    "relative_path": relative,
                    "mailbox": mailbox,
                    "message_id": message_id,
                    "subject": subject,
                    "from": sender,
                    "to": recipient,
                    "date": date_header,
                    "attachments": attachments,
                    "attachment_inventory": attachment_inventory,
                    "created_at": timestamp(message, file_stat.st_mtime),
                    "modified_at": float(file_stat.st_mtime),
                    "message_size": int(file_stat.st_size),
                })
                emit(value)
        except Exception as error:
            emit({
                "_error": "message_parse_failed",
                "error_type": error.__class__.__name__,
                "relative_path": relative,
            })
'''


def _integer(
    settings: Dict[str, Any], key: str, default: int, minimum: int, maximum: int
) -> int:
    try:
        value = int(settings.get(key, default))
    except (TypeError, ValueError):
        raise ValueError("%s must be an integer" % key)
    if value < minimum or value > maximum:
        raise ValueError("%s must be between %d and %d" % (key, minimum, maximum))
    return value


def _patterns(settings: Dict[str, Any], key: str) -> List[str]:
    value = settings.get(key) or []
    if isinstance(value, str) or not isinstance(value, list):
        raise ValueError("%s must be a list of mailbox patterns" % key)
    patterns = []
    for item in value:
        if not isinstance(item, str) or not item or "\x00" in item:
            raise ValueError("%s contains an invalid mailbox pattern" % key)
        patterns.append(item)
    return patterns


def _settings(config: Dict[str, Any]) -> Dict[str, Any]:
    value: Any = config
    if "host" not in value:
        value = config.get("remote_maildir") or config.get("email") or value
    if not isinstance(value, dict):
        raise ValueError("Remote Maildir configuration must be an object")
    return value


def _remote_program(
    settings: Dict[str, Any], inventory_only: bool = False
) -> str:
    remote = {
        "maildir": str(settings["maildir"]),
        "max_message_bytes": _integer(
            settings, "max_message_bytes", 25 * 1024 * 1024, 1024, 1024 * 1024 * 1024
        ),
        "max_text_chars": _integer(
            settings, "max_text_chars", 200000, 256, 10000000
        ),
        "max_attachment_bytes": _integer(
            settings,
            "max_attachment_bytes",
            25 * 1024 * 1024,
            1,
            512 * 1024 * 1024,
        ),
        "max_attachment_text_chars": _integer(
            settings,
            "max_attachment_text_chars",
            200000,
            1,
            10000000,
        ),
        "max_attachment_uncompressed_bytes": _integer(
            settings,
            "max_attachment_uncompressed_bytes",
            64 * 1024 * 1024,
            1024,
            1024 * 1024 * 1024,
        ),
        "max_attachments_per_message": _integer(
            settings,
            "max_attachments_per_message",
            50,
            0,
            1000,
        ),
        "attachment_timeout": _integer(
            settings,
            "attachment_timeout",
            30,
            1,
            300,
        ),
        "pdf_ocr_max_pages": _integer(
            settings,
            "pdf_ocr_max_pages",
            12,
            1,
            100,
        ),
        "pdf_ocr_dpi": _integer(
            settings,
            "pdf_ocr_dpi",
            200,
            72,
            300,
        ),
        "pdf_ocr_max_pixels": _integer(
            settings,
            "pdf_ocr_max_pixels",
            80000000,
            1000000,
            500000000,
        ),
        "pdf_ocr_max_image_bytes": _integer(
            settings,
            "pdf_ocr_max_image_bytes",
            32 * 1024 * 1024,
            1024,
            256 * 1024 * 1024,
        ),
        "pdf_ocr_min_text_chars": _integer(
            settings,
            "pdf_ocr_min_text_chars",
            40,
            0,
            10000,
        ),
        "include_mailboxes": _patterns(settings, "include_mailboxes"),
        "exclude_mailboxes": _patterns(settings, "exclude_mailboxes"),
        "inventory_only": bool(inventory_only),
    }
    encoded = base64.b64encode(
        json.dumps(remote, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return REMOTE_MAILDIR_PROGRAM.replace("__CONFIG_B64__", encoded)


def _source_uri(
    host: str,
    message_id: str,
    relative_path: str,
    content_part: int = 1,
    content_parts: int = 1,
) -> str:
    authority = quote(host.casefold(), safe=".-")
    parts = relative_path.replace("\\", "/").strip("/").split("/")
    marker = -1
    for index, value in enumerate(parts):
        if value in ("cur", "new"):
            marker = index
    if marker >= 0 and marker == len(parts) - 2:
        mailbox = "/".join(parts[:marker]).strip("/") or "INBOX"
        filename = parts[-1].split(":2,", 1)[0]
        maildir_identity = mailbox + "\0" + filename
    else:
        maildir_identity = "/".join(parts)
    identity_hash = hashlib.sha256(maildir_identity.encode("utf-8")).hexdigest()
    if message_id:
        value = "email://%s/message-id/%s/maildir/%s" % (
            authority,
            quote(message_id.strip().strip("<>"), safe=""),
            identity_hash,
        )
    else:
        value = "email://%s/maildir/%s" % (
            authority,
            identity_hash,
        )
    if content_parts > 1:
        value += "/parts/%d" % content_part
    return value


def _attachment_source_uri(
    host: str,
    message_id: str,
    relative_path: str,
    attachment_id: str,
    content_part: int = 1,
    content_parts: int = 1,
) -> str:
    value = _source_uri(host, message_id, relative_path)
    value += "/attachments/%s" % quote(attachment_id, safe="")
    if content_parts > 1:
        value += "/parts/%d" % content_part
    return value


def _safe_stderr(value: str) -> str:
    compact = re.sub(r"\s+", " ", value or "").strip()[:500]
    redacted, _count = redact_secrets(compact)
    return redacted


def _chrome_settings(config: Dict[str, Any]) -> Dict[str, Any]:
    value: Any = config
    if (
        "database_paths" not in value
        and "databases" not in value
        and "path" not in value
    ):
        value = config.get("chrome_history") or config.get("browser_history") or value
    if not isinstance(value, dict):
        raise ValueError("Chrome History configuration must be an object")
    return value


def _chrome_databases(settings: Dict[str, Any]) -> List[Tuple[Path, str]]:
    configured: Any = settings.get("database_paths")
    if configured is None:
        configured = settings.get("databases")
    if configured is None and settings.get("path") is not None:
        configured = [settings.get("path")]
    if configured is None:
        return []
    if isinstance(configured, (str, dict)) or not isinstance(configured, list):
        configured = [configured]

    databases: List[Tuple[Path, str]] = []
    for index, item in enumerate(configured):
        profile = ""
        path_value: Any = item
        if isinstance(item, dict):
            path_value = item.get("path")
            profile = str(item.get("profile") or item.get("name") or "")
        if not isinstance(path_value, str) or not path_value or "\x00" in path_value:
            continue
        path = Path(path_value).expanduser()
        if not profile:
            parent = path.parent.name or "profile-%d" % (index + 1)
            fingerprint = hashlib.sha256(
                str(path.absolute()).encode("utf-8")
            ).hexdigest()[:12]
            profile = "%s-%s" % (parent, fingerprint)
        profile = re.sub(r"[^A-Za-z0-9._-]+", "-", profile).strip(".-_")[:80]
        if not profile:
            profile = "profile-%d" % (index + 1)
        databases.append((path, profile))
    return databases


def _safe_url(value: Any) -> Optional[Tuple[str, str]]:
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.casefold()
        if scheme not in ("http", "https") or not parsed.hostname:
            return None
        hostname = parsed.hostname.casefold().encode("idna").decode("ascii")
        port = parsed.port
    except (UnicodeError, ValueError):
        return None
    if ":" in hostname and not hostname.startswith("["):
        host_for_url = "[%s]" % hostname
    else:
        host_for_url = hostname
    default_port = 80 if scheme == "http" else 443
    netloc = (
        host_for_url
        if port in (None, default_port)
        else "%s:%d" % (host_for_url, port)
    )

    path_segments = []
    redact_next = False
    for encoded_segment in (parsed.path or "/").split("/"):
        segment = unquote(encoded_segment, errors="replace")
        segment = "".join(
            character
            for character in segment
            if character >= " " and character != "\x7f"
        )
        key = segment.casefold().replace("-", "_")
        if redact_next or TOKEN_LIKE_PATH_SEGMENT.fullmatch(segment):
            segment = "[REDACTED]"
        elif "=" in segment:
            name, _separator, data = segment.partition("=")
            if name.casefold().replace("-", "_") in SENSITIVE_PATH_KEYS and data:
                segment = name + "=[REDACTED]"
        redact_next = key in SENSITIVE_PATH_KEYS
        path_segments.append(quote(segment, safe="!$&'()*+,;=:@-._~[]"))
    path = "/".join(path_segments) or "/"
    if not path.startswith("/"):
        path = "/" + path
    sanitized = urlunsplit((scheme, netloc, path, "", ""))
    sanitized, _count = redact_secrets(sanitized)
    return sanitized, hostname


def _chrome_timestamp(value: Any) -> Optional[float]:
    try:
        timestamp = (float(value) / 1000000.0) - CHROME_EPOCH_OFFSET_SECONDS
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(timestamp) or timestamp < 0 or timestamp > 253402300799:
        return None
    return timestamp


def _chrome_source_uri(profile: str, day: str, domain: str) -> str:
    return "browser-history://chrome/%s/%s/%s" % (
        quote(profile, safe="-._"),
        day,
        quote(domain, safe="-._"),
    )


def _iter_chrome_database(
    path: Path,
    profile: str,
    max_visits: int,
    max_documents: int,
    max_pages_per_document: int,
    days: int,
) -> Iterator[Document]:
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_file():
            return
        database_uri = resolved.as_uri() + "?mode=ro&immutable=1"
        connection = sqlite3.connect(database_uri, uri=True, timeout=1.0)
    except (OSError, sqlite3.Error, ValueError):
        return

    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    try:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        cutoff = int(
            (
                datetime.datetime.now(datetime.timezone.utc).timestamp()
                - days * 86400
                + CHROME_EPOCH_OFFSET_SECONDS
            )
            * 1000000
        )
        rows = connection.execute(
            "SELECT u.url, u.title, v.visit_time "
            "FROM visits AS v JOIN urls AS u ON u.id = v.url "
            "WHERE v.visit_time >= ? ORDER BY v.visit_time DESC LIMIT ?",
            (cutoff, max_visits),
        )
        for raw_url, raw_title, raw_visit_time in rows:
            safe_url = _safe_url(raw_url)
            timestamp = _chrome_timestamp(raw_visit_time)
            if safe_url is None or timestamp is None:
                continue
            url, domain = safe_url
            day = datetime.datetime.fromtimestamp(
                timestamp, datetime.timezone.utc
            ).date().isoformat()
            group = groups.setdefault(
                (day, domain),
                {"pages": {}, "visits": 0, "oldest": timestamp, "newest": timestamp},
            )
            group["visits"] += 1
            group["oldest"] = min(float(group["oldest"]), timestamp)
            group["newest"] = max(float(group["newest"]), timestamp)
            title = " ".join(str(raw_title or domain).replace("\x00", "").split())
            title, _count = redact_secrets(title[:500])
            page_key = (url, title)
            group["pages"][page_key] = int(group["pages"].get(page_key, 0)) + 1
    except (OSError, sqlite3.Error, ValueError):
        return
    finally:
        connection.close()

    for day, domain in sorted(groups, reverse=True)[:max_documents]:
        group = groups[(day, domain)]
        pages = sorted(
            group["pages"].items(),
            key=lambda item: (-int(item[1]), item[0][0], item[0][1]),
        )
        lines = [
            "Chrome browser history aggregate",
            "Date (UTC): %s" % day,
            "Domain: %s" % domain,
            "Visits: %d" % int(group["visits"]),
            "Pages:",
        ]
        for (url, title), visit_count in pages[:max_pages_per_document]:
            lines.append("- %dx %s - %s" % (visit_count, title, url))
        if len(pages) > max_pages_per_document:
            lines.append(
                "- %d additional sanitized page(s) omitted"
                % (len(pages) - max_pages_per_document)
            )
        content, _count = redact_secrets("\n".join(lines))
        yield Document(
            source_type="browser_history",
            source_uri=_chrome_source_uri(profile, day, domain),
            title="Chrome history: %s on %s" % (domain, day),
            content=content,
            project="browser_history",
            session_id=day,
            created_at=float(group["oldest"]),
            modified_at=float(group["newest"]),
            metadata={
                "platform": "chrome",
                "profile": profile,
                "day": day,
                "domain": domain,
                "visit_count": int(group["visits"]),
                "page_count": len(pages),
                "pages_included": min(len(pages), max_pages_per_document),
                "aggregated": True,
            },
        )


def iter_chrome_history(config: Dict[str, Any]) -> Iterator[Document]:
    """Yield bounded daily/domain summaries from Chrome's immutable history DB."""
    try:
        settings = _chrome_settings(config)
        databases = _chrome_databases(settings)
        max_visits = _integer(settings, "max_visits", 100000, 1, 1000000)
        max_documents = _integer(settings, "max_documents", 500, 1, 10000)
        max_pages = _integer(settings, "max_pages_per_document", 50, 1, 500)
        days = _integer(settings, "days", 3650, 1, 36500)
    except (TypeError, ValueError):
        return

    emitted = 0
    for path, profile in databases:
        remaining = max_documents - emitted
        if remaining <= 0:
            break
        try:
            for document in _iter_chrome_database(
                path, profile, max_visits, remaining, max_pages, days
            ):
                yield document
                emitted += 1
                if emitted >= max_documents:
                    return
        except (OSError, sqlite3.Error, ValueError):
            continue


def iter_remote_maildir(
    config: Dict[str, Any], inventory_only: bool = False
) -> Iterator[Document]:
    """Yield sanitized emails from a remote Maildir without copying messages."""
    settings = _settings(config)
    host = str(settings.get("host") or "")
    user = str(settings.get("user") or "")
    maildir = settings.get("maildir")
    python_program = str(settings.get("python", "python3"))
    if not SAFE_HOST.fullmatch(host):
        raise ValueError("Remote Maildir host is missing or invalid")
    if user and not SAFE_USER.fullmatch(user):
        raise ValueError("Remote Maildir user is invalid")
    if not isinstance(maildir, str) or not maildir or "\x00" in maildir:
        raise ValueError("Remote Maildir path is missing or invalid")
    if not SAFE_PROGRAM.fullmatch(python_program):
        raise ValueError("Remote Python executable is invalid")

    connect_timeout = _integer(settings, "connect_timeout", 10, 1, 120)
    wait_timeout = _integer(settings, "wait_timeout", 60, 1, 3600)
    remote_program = _remote_program(settings, inventory_only=inventory_only)
    destination = "%s@%s" % (user, host) if user else host
    command = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=%d" % connect_timeout,
    ]
    if settings.get("port") is not None:
        command.extend(["-p", str(_integer(settings, "port", 22, 1, 65535))])
    command.extend(["--", destination, python_program, "-"])

    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
    except OSError as error:
        raise RuntimeError(
            "Could not start SSH Maildir connection to %s (%s)"
            % (host, error.__class__.__name__)
        )
    if process.stdin is None or process.stdout is None:
        process.kill()
        raise RuntimeError("SSH Maildir connection did not provide streaming pipes")

    waited = False
    try:
        try:
            process.stdin.write(remote_program)
            process.stdin.close()
        except (BrokenPipeError, OSError) as error:
            process.kill()
            raise RuntimeError(
                "SSH Maildir connection to %s closed before parser startup (%s)"
                % (host, error.__class__.__name__)
            )
        for line in process.stdout:
            try:
                record = json.loads(line)
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(record, dict) or record.get("_error"):
                continue
            content = record.get("content")
            relative_path = record.get("relative_path")
            if not isinstance(content, str) or not content.strip():
                continue
            if not isinstance(relative_path, str) or not relative_path:
                continue
            message_id = str(record.get("message_id") or "")
            attachments = record.get("attachments")
            if not isinstance(attachments, list):
                attachments = []
            attachment_inventory = record.get("attachment_inventory")
            if not isinstance(attachment_inventory, list):
                attachment_inventory = []
            try:
                content_part = int(record.get("content_part", 1))
                content_parts = int(record.get("content_parts", 1))
            except (TypeError, ValueError):
                continue
            if content_part < 1 or content_parts < 1 or content_part > content_parts:
                continue
            record_type = str(record.get("record_type") or "message")
            title = str(record.get("subject") or "(ohne Betreff)")
            if record_type == "attachment":
                attachment_id = str(record.get("attachment_id") or "")
                filename = str(record.get("filename") or "")
                if not attachment_id or not filename:
                    continue
                title += " — " + filename
            if content_parts > 1:
                title += " (Teil %d/%d)" % (content_part, content_parts)
            if record_type == "attachment":
                source_uri = _attachment_source_uri(
                    host,
                    message_id,
                    relative_path,
                    attachment_id,
                    content_part,
                    content_parts,
                )
                record_metadata: Dict[str, Any] = {
                    "record_type": "attachment",
                    "attachment_index": record.get("attachment_index"),
                    "attachment_id": attachment_id,
                    "filename": filename,
                    "content_type": str(record.get("content_type") or ""),
                    "attachment_size": record.get("attachment_size"),
                    "content_sha256": str(record.get("content_sha256") or ""),
                    "parser": str(record.get("parser") or ""),
                    "status": str(record.get("status") or ""),
                    "parent_message_uri": _source_uri(
                        host,
                        message_id,
                        relative_path,
                    ),
                }
                size = record.get("attachment_size")
            else:
                source_uri = _source_uri(
                    host,
                    message_id,
                    relative_path,
                    content_part,
                    content_parts,
                )
                record_metadata = {
                    "record_type": "message",
                    "attachments": [str(value) for value in attachments],
                    "attachment_inventory": attachment_inventory,
                }
                size = record.get("size")
            yield Document(
                source_type="email",
                source_uri=source_uri,
                title=title,
                content=content,
                project="email",
                session_id=message_id,
                created_at=record.get("created_at"),
                modified_at=record.get("modified_at"),
                metadata={
                    "platform": "email",
                    "mailbox": str(record.get("mailbox") or ""),
                    "message_id": message_id,
                    "relative_path": relative_path,
                    "from": str(record.get("from") or ""),
                    "to": str(record.get("to") or ""),
                    "date": str(record.get("date") or ""),
                    "size": size,
                    "content_part": content_part,
                    "content_parts": content_parts,
                    "content_chars": record.get("content_chars"),
                    "content_truncated": bool(record.get("content_truncated", False)),
                    **record_metadata,
                },
            )
        process.stdout.close()
        try:
            return_code = process.wait(timeout=wait_timeout)
            waited = True
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            waited = True
            raise RuntimeError("SSH Maildir connection to %s timed out" % host)
        if return_code:
            diagnostic = ""
            if process.stderr is not None:
                diagnostic = _safe_stderr(process.stderr.read())
            raise RuntimeError(
                "SSH Maildir connection to %s failed with exit code %d%s"
                % (host, return_code, ": " + diagnostic if diagnostic else "")
            )
    finally:
        if not process.stdout.closed:
            process.stdout.close()
        if not waited:
            process.kill()
            try:
                process.wait(timeout=5)
            except (OSError, subprocess.SubprocessError):
                pass
        if process.stderr is not None and not process.stderr.closed:
            process.stderr.close()
