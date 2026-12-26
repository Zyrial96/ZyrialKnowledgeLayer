import io
import datetime
import json
import re
import sqlite3
import subprocess
import sys
import time
import zipfile
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, List

import pytest

from zyrial_knowledge import external_sources
from zyrial_knowledge.external_sources import (
    CHROME_EPOCH_OFFSET_SECONDS,
    REMOTE_MAILDIR_PROGRAM,
    _attachment_source_uri,
    _remote_program,
    _source_uri,
    iter_chrome_history,
    iter_remote_maildir,
)
from zyrial_knowledge.indexer import iter_sources


class CaptureInput:
    def __init__(self) -> None:
        self.value = ""
        self.closed = False

    def write(self, value: str) -> int:
        self.value += value
        return len(value)

    def close(self) -> None:
        self.closed = True


class FakeProcess:
    def __init__(self, output: str, error: str = "", return_code: int = 0) -> None:
        self.stdin = CaptureInput()
        self.stdout = io.StringIO(output)
        self.stderr = io.StringIO(error)
        self.return_code = return_code
        self.killed = False

    def wait(self, timeout: Any = None) -> int:
        return self.return_code

    def kill(self) -> None:
        self.killed = True


def _record(**updates: Any) -> Dict[str, Any]:
    value: Dict[str, Any] = {
        "relative_path": "cur/1700000000.mail",
        "mailbox": "INBOX",
        "message_id": "stable@example.test",
        "subject": "Projektstatus",
        "from": "Alice <alice@example.test>",
        "to": "Bob <bob@example.test>",
        "date": "Tue, 01 Jul 2025 10:00:00 +0200",
        "attachments": ["bericht.pdf"],
        "content": "Subject: Projektstatus\nFrom: Alice\n\nSichtbarer Text",
        "created_at": 1751364000.0,
        "modified_at": 1751364010.0,
        "size": 512,
    }
    value.update(updates)
    return value


def _remote_settings(root: Path, **updates: Any) -> Dict[str, Any]:
    value: Dict[str, Any] = {
        "host": "mail.example.test",
        "user": "reader",
        "maildir": str(root),
        "max_message_bytes": 1024 * 1024,
        "max_text_chars": 2048,
    }
    value.update(updates)
    return value


def _run_remote_parser(settings: Dict[str, Any]) -> List[Dict[str, Any]]:
    result = subprocess.run(
        [sys.executable, "-"],
        input=_remote_program(settings),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    return [json.loads(line) for line in result.stdout.splitlines() if line]


REMOTE_TOOL_PATHS = {
    "pdftotext": (
        "/usr/bin/pdftotext",
        "/usr/local/bin/pdftotext",
        "/opt/homebrew/bin/pdftotext",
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
    "tesseract": (
        "/usr/bin/tesseract",
        "/usr/local/bin/tesseract",
        "/opt/homebrew/bin/tesseract",
    ),
}


def _remote_program_with_tools(
    settings: Dict[str, Any],
    tools: Dict[str, Any],
    inventory_only: bool = False,
) -> str:
    program = _remote_program(settings, inventory_only=inventory_only)
    for name, replacement in tools.items():
        candidates = REMOTE_TOOL_PATHS[name]
        if replacement is None:
            for index, candidate in enumerate(candidates):
                program = program.replace(
                    json.dumps(candidate),
                    json.dumps("/definitely/missing/%s-%d" % (name, index)),
                )
        else:
            program = program.replace(
                json.dumps(candidates[0]),
                json.dumps(str(replacement)),
            )
    return program


def _run_remote_program(program: str, timeout: int = 15) -> List[Dict[str, Any]]:
    result = subprocess.run(
        [sys.executable, "-"],
        input=program,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=timeout,
    )
    assert result.returncode == 0, result.stderr
    return [json.loads(line) for line in result.stdout.splitlines() if line]


def _executable(path: Path, source: str) -> Path:
    path.write_text("#!%s\n%s\n" % (sys.executable, source), encoding="utf-8")
    path.chmod(0o700)
    return path


def _write_message(path: Path, message: EmailMessage) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(message.as_bytes())


def _zip_bytes(files: Dict[str, str]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content.encode("utf-8"))
    return output.getvalue()


def _chrome_time(timestamp: float) -> int:
    return int((timestamp + CHROME_EPOCH_OFFSET_SECONDS) * 1000000)


def _write_chrome_history(path: Path, visits: List[Dict[str, Any]]) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.executescript(
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT);"
            "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);"
        )
        for index, visit in enumerate(visits, start=1):
            connection.execute(
                "INSERT INTO urls(id, url, title) VALUES (?, ?, ?)",
                (index, visit["url"], visit.get("title", "")),
            )
            connection.execute(
                "INSERT INTO visits(id, url, visit_time) VALUES (?, ?, ?)",
                (index, index, _chrome_time(float(visit["timestamp"]))),
            )
        connection.commit()
    finally:
        connection.close()


def test_adapter_uses_safe_ssh_stream_and_stable_source_uris(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lines = [
        "not-json",
        json.dumps({"_error": "message_parse_failed", "relative_path": "new/bad"}),
        json.dumps(_record()),
        json.dumps(
            _record(
                message_id="",
                relative_path=".Sent/cur/fallback",
                mailbox=".Sent",
                subject="Ohne ID",
            )
        ),
    ]
    processes: List[FakeProcess] = []
    commands: List[List[str]] = []

    def fake_popen(command: List[str], **kwargs: Any) -> FakeProcess:
        commands.append(command)
        process = FakeProcess("\n".join(lines) + "\n")
        processes.append(process)
        return process

    monkeypatch.setattr(external_sources.subprocess, "Popen", fake_popen)
    settings = _remote_settings(
        Path("/mail; touch /tmp/never"),
        connect_timeout=12,
        password="must-not-be-sent",
    )
    first = list(iter_remote_maildir(settings))
    second = list(iter_remote_maildir(settings))

    assert len(first) == 2
    assert [document.source_uri for document in first] == [
        document.source_uri for document in second
    ]
    assert first[0].source_uri == _source_uri(
        "mail.example.test",
        "stable@example.test",
        "cur/1700000000.mail",
    )
    assert first[1].source_uri == _source_uri(
        "mail.example.test",
        "",
        ".Sent/cur/fallback",
    )
    assert all(document.source_type == "email" for document in first)
    assert all(document.project == "email" for document in first)
    assert first[0].created_at == 1751364000.0
    assert first[0].metadata["attachments"] == ["bericht.pdf"]

    command_text = " ".join(commands[0])
    assert commands[0][:7] == [
        "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o",
        "ConnectTimeout=12",
    ]
    assert commands[0][-4:] == ["--", "reader@mail.example.test", "python3", "-"]
    assert "/mail; touch" not in command_text
    assert "must-not-be-sent" not in command_text
    assert "must-not-be-sent" not in processes[0].stdin.value
    assert processes[0].stdin.closed is True


def test_remote_parser_cleans_html_and_never_emits_attachment_bytes(
    tmp_path: Path,
) -> None:
    message = EmailMessage()
    message["Subject"] = "HTML Nachricht"
    message["From"] = "sender@example.test"
    message["To"] = "receiver@example.test"
    message["Date"] = "Tue, 01 Jul 2025 10:00:00 +0200"
    message["Message-ID"] = "<html@example.test>"
    message.set_content(
        "<html><head><style>HIDDEN_STYLE</style></head><body>"
        "<h1>Sichtbar &amp; sauber</h1><script>HIDDEN_SCRIPT</script>"
        "<p>Zweite Zeile</p></body></html>",
        subtype="html",
    )
    message.add_attachment(
        b"BINARY_ATTACHMENT_SECRET_0123456789",
        maintype="application",
        subtype="octet-stream",
        filename="daten.bin",
    )
    attached_message = EmailMessage()
    attached_message["Subject"] = "Angehaengte E-Mail"
    attached_message.set_content("ATTACHED_MESSAGE_BODY_MUST_NOT_BE_INDEXED")
    message.add_attachment(attached_message)
    _write_message(tmp_path / "cur" / "message", message)

    records = _run_remote_parser(_remote_settings(tmp_path))

    assert len(records) == 1
    assert "Sichtbar & sauber" in records[0]["content"]
    assert "Zweite Zeile" in records[0]["content"]
    assert "HIDDEN_STYLE" not in records[0]["content"]
    assert "HIDDEN_SCRIPT" not in records[0]["content"]
    assert "BINARY_ATTACHMENT_SECRET" not in json.dumps(records[0])
    assert "ATTACHED_MESSAGE_BODY" not in json.dumps(records[0])
    assert records[0]["attachments"] == ["daten.bin"]
    assert "daten.bin" in records[0]["content"]


def test_remote_parser_applies_mailbox_and_size_limits(tmp_path: Path) -> None:
    def message(subject: str, body: str) -> EmailMessage:
        value = EmailMessage()
        value["Subject"] = subject
        value.set_content(body)
        return value

    _write_message(tmp_path / "cur" / "inbox", message("Inbox", "nicht ausgewaehlt"))
    _write_message(tmp_path / ".Sent" / "cur" / "sent", message("Sent", "A" * 1000))
    _write_message(tmp_path / ".Spam" / "new" / "spam", message("Spam", "ausgeschlossen"))
    _write_message(
        tmp_path / ".Sent" / "new" / "too-large",
        message("Gross", "B" * 3000),
    )

    records = _run_remote_parser(
        _remote_settings(
            tmp_path,
            include_mailboxes=[".S*"],
            exclude_mailboxes=[".Spam"],
            max_message_bytes=2000,
            max_text_chars=256,
        )
    )
    successful = [record for record in records if not record.get("_error")]
    failures = [record for record in records if record.get("_error")]

    assert len(successful) > 1
    assert all(record["mailbox"] == ".Sent" for record in successful)
    assert [record["content_part"] for record in successful] == list(
        range(1, len(successful) + 1)
    )
    assert all(record["content_parts"] == len(successful) for record in successful)
    assert all(record["content_truncated"] is False for record in successful)
    reconstructed = "".join(record["content"] for record in successful)
    assert len(successful[0]["content"]) == 256
    assert len(reconstructed) == successful[0]["content_chars"]
    assert "A" * 1000 in reconstructed
    assert failures == [
        {"_error": "message_too_large", "relative_path": ".Sent/new/too-large"}
    ]


def test_remote_inventory_preserves_part_uris_without_transferring_body(
    tmp_path: Path,
) -> None:
    message = EmailMessage()
    message["Subject"] = "Große Inventar-Mail"
    message["Message-ID"] = "<inventory@example.test>"
    message.set_content("PRIVATE_BODY_" + ("X" * 5000))
    _write_message(tmp_path / "cur" / "inventory", message)
    settings = _remote_settings(tmp_path, max_text_chars=512)

    result = subprocess.run(
        [sys.executable, "-"],
        input=_remote_program(settings, inventory_only=True),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    records = [json.loads(line) for line in result.stdout.splitlines() if line]

    assert len(records) > 1
    assert all(record["content"] == "inventory" for record in records)
    assert all(record["content_parts"] == len(records) for record in records)
    assert "PRIVATE_BODY_" not in result.stdout


def test_remote_parser_extracts_text_attachment_as_stable_separate_parts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    message = EmailMessage()
    message["Subject"] = "Anhangstest"
    message["Message-ID"] = "<attachment@example.test>"
    message.set_content("Sichtbarer Nachrichtentext")
    private_attachment_text = (
        "BEGIN_ATTACHMENT\n"
        + ("Zeile mit Projektkontext\n" * 40)
        + "END_ATTACHMENT"
    )
    message.add_attachment(
        private_attachment_text.encode("utf-8"),
        maintype="text",
        subtype="plain",
        filename="projekt.txt",
    )
    _write_message(tmp_path / "new" / "1700000000.mail", message)
    settings = _remote_settings(
        tmp_path,
        max_text_chars=256,
        max_attachment_text_chars=10000,
    )

    full_records = _run_remote_parser(settings)
    inventory_records = subprocess.run(
        [sys.executable, "-"],
        input=_remote_program(settings, inventory_only=True),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=15,
    )
    assert inventory_records.returncode == 0, inventory_records.stderr
    inventory_values = [
        json.loads(line)
        for line in inventory_records.stdout.splitlines()
        if line
    ]

    full_attachments = [
        record for record in full_records
        if record.get("record_type") == "attachment"
    ]
    inventory_attachments = [
        record for record in inventory_values
        if record.get("record_type") == "attachment"
    ]
    assert len(full_attachments) > 1
    assert len(inventory_attachments) == 1
    assert inventory_attachments[0]["attachment_id"] == full_attachments[0]["attachment_id"]
    assert inventory_attachments[0]["content_part"] == 1
    assert inventory_attachments[0]["content_parts"] == 1
    assert inventory_attachments[0]["status"] == "inventory"
    assert all(record["content"] == "inventory" for record in inventory_values)
    assert "BEGIN_ATTACHMENT" not in inventory_records.stdout
    assert "END_ATTACHMENT" not in inventory_records.stdout
    assert "BEGIN_ATTACHMENT" in "".join(
        record["content"] for record in full_attachments
    )

    full_output = "\n".join(json.dumps(record) for record in full_records) + "\n"
    monkeypatch.setattr(
        external_sources.subprocess,
        "Popen",
        lambda command, **kwargs: FakeProcess(full_output),
    )
    full_documents = list(iter_remote_maildir(settings))
    inventory_output = (
        "\n".join(json.dumps(record) for record in inventory_values) + "\n"
    )
    monkeypatch.setattr(
        external_sources.subprocess,
        "Popen",
        lambda command, **kwargs: FakeProcess(inventory_output),
    )
    inventory_documents = list(iter_remote_maildir(settings, inventory_only=True))

    full_message_uris = {
        document.source_uri
        for document in full_documents
        if document.metadata["record_type"] == "message"
    }
    inventory_message_uris = {
        document.source_uri
        for document in inventory_documents
        if document.metadata["record_type"] == "message"
    }
    assert inventory_message_uris == full_message_uris
    full_attachment_bases = {
        re.sub(r"/parts/\d+$", "", document.source_uri)
        for document in full_documents
        if document.metadata["record_type"] == "attachment"
    }
    inventory_attachment_bases = {
        document.source_uri
        for document in inventory_documents
        if document.metadata["record_type"] == "attachment"
    }
    assert inventory_attachment_bases == full_attachment_bases
    attachment_documents = [
        document for document in full_documents
        if document.metadata["record_type"] == "attachment"
    ]
    assert len(attachment_documents) == len(full_attachments)
    assert all(
        document.metadata["parent_message_uri"]
        == _source_uri(
            "mail.example.test",
            "attachment@example.test",
            "new/1700000000.mail",
        )
        for document in attachment_documents
    )
    assert all(document.metadata["filename"] == "projekt.txt"
               for document in attachment_documents)


def test_remote_parser_extracts_safe_office_open_xml_formats(
    tmp_path: Path,
) -> None:
    message = EmailMessage()
    message["Subject"] = "Office-Anhaenge"
    message.set_content("Office Test")
    message.add_attachment(
        _zip_bytes({
            "word/document.xml": (
                '<w:document xmlns:w="urn:w"><w:body><w:p><w:r>'
                "<w:t>DOCX Projektbericht</w:t>"
                "</w:r></w:p></w:body></w:document>"
            ),
        }),
        maintype="application",
        subtype="vnd.openxmlformats-officedocument.wordprocessingml.document",
        filename="bericht.docx",
    )
    message.add_attachment(
        _zip_bytes({
            "ppt/slides/slide1.xml": (
                '<p:sld xmlns:p="urn:p" xmlns:a="urn:a"><p:cSld>'
                "<a:t>PPTX Strategie</a:t>"
                "</p:cSld></p:sld>"
            ),
        }),
        maintype="application",
        subtype="vnd.openxmlformats-officedocument.presentationml.presentation",
        filename="strategie.pptx",
    )
    message.add_attachment(
        _zip_bytes({
            "xl/sharedStrings.xml": (
                '<sst xmlns="urn:x"><si><t>XLSX Umsatzplanung</t></si></sst>'
            ),
            "xl/worksheets/sheet1.xml": (
                '<worksheet xmlns="urn:x"><sheetData><row>'
                '<c t="s"><v>0</v></c><c><v>42</v></c>'
                "</row></sheetData></worksheet>"
            ),
        }),
        maintype="application",
        subtype="vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        filename="planung.xlsx",
    )
    message.add_attachment(
        _zip_bytes({
            "content.xml": (
                '<office:document-content xmlns:office="urn:o" xmlns:text="urn:t">'
                "<text:p>ODT Besprechungsnotiz</text:p>"
                "</office:document-content>"
            ),
        }),
        maintype="application",
        subtype="vnd.oasis.opendocument.text",
        filename="notiz.odt",
    )
    _write_message(tmp_path / "cur" / "office", message)

    records = _run_remote_parser(_remote_settings(tmp_path))
    attachments = {
        record["filename"]: record
        for record in records
        if record.get("record_type") == "attachment"
    }

    assert set(attachments) == {
        "bericht.docx",
        "strategie.pptx",
        "planung.xlsx",
        "notiz.odt",
    }
    assert "DOCX Projektbericht" in attachments["bericht.docx"]["content"]
    assert "PPTX Strategie" in attachments["strategie.pptx"]["content"]
    assert "XLSX Umsatzplanung" in attachments["planung.xlsx"]["content"]
    assert "42" in attachments["planung.xlsx"]["content"]
    assert "ODT Besprechungsnotiz" in attachments["notiz.odt"]["content"]
    assert all(record["status"] == "extracted" for record in attachments.values())
    assert "PK\u0003\u0004" not in json.dumps(records)


def test_attachment_limits_and_unsupported_formats_are_metadata_only(
    tmp_path: Path,
) -> None:
    message = EmailMessage()
    message["Subject"] = "Grenzwerte"
    message.set_content("Body")
    message.add_attachment(
        b"UNSUPPORTED_BINARY_BYTES",
        maintype="application",
        subtype="octet-stream",
        filename="daten.bin",
    )
    message.add_attachment(
        b"X" * 80,
        maintype="text",
        subtype="plain",
        filename="zu-gross.txt",
    )
    message.add_attachment(
        b"BEGIN-" + (b"A" * 100) + b"-END",
        maintype="text",
        subtype="plain",
        filename="begrenzt.txt",
    )
    _write_message(tmp_path / "cur" / "limits", message)

    records = _run_remote_parser(
        _remote_settings(
            tmp_path,
            max_attachment_bytes=120,
            max_attachment_text_chars=20,
        )
    )
    message_record = next(
        record for record in records
        if record.get("record_type") == "message"
    )
    inventory = {
        entry["filename"]: entry
        for entry in message_record["attachment_inventory"]
    }
    attachment_records = [
        record for record in records
        if record.get("record_type") == "attachment"
    ]

    assert inventory["daten.bin"]["status"] == "unsupported"
    assert inventory["zu-gross.txt"]["status"] == "extracted"
    assert inventory["zu-gross.txt"]["content_truncated"] is True
    assert inventory["begrenzt.txt"]["status"] == "extracted"
    assert inventory["begrenzt.txt"]["content_chars"] == 20
    assert inventory["begrenzt.txt"]["content_truncated"] is True
    assert not any(record["filename"] == "daten.bin" for record in attachment_records)
    assert all(len(record["content"]) <= 20 for record in attachment_records)
    assert "UNSUPPORTED_BINARY_BYTES" not in json.dumps(records)

    too_large_records = _run_remote_parser(
        _remote_settings(
            tmp_path,
            max_attachment_bytes=40,
            max_attachment_text_chars=100,
        )
    )
    too_large_message = next(
        record for record in too_large_records
        if record.get("record_type") == "message"
    )
    too_large_inventory = {
        entry["filename"]: entry
        for entry in too_large_message["attachment_inventory"]
    }
    assert too_large_inventory["zu-gross.txt"]["status"] == "too_large"
    assert too_large_inventory["begrenzt.txt"]["status"] == "too_large"


def test_attachment_source_uri_survives_flags_and_disambiguates_copies() -> None:
    attachment_id = "a" * 64
    inbox_new = _attachment_source_uri(
        "mail.example.test",
        "duplicate@example.test",
        "new/1700000000.unique",
        attachment_id,
    )
    inbox_seen = _attachment_source_uri(
        "mail.example.test",
        "duplicate@example.test",
        "cur/1700000000.unique:2,S",
        attachment_id,
    )
    archive_copy = _attachment_source_uri(
        "mail.example.test",
        "duplicate@example.test",
        ".Archive/cur/1700000000.unique:2,S",
        attachment_id,
    )
    second_part = _attachment_source_uri(
        "mail.example.test",
        "duplicate@example.test",
        "cur/1700000000.unique:2,S",
        attachment_id,
        2,
        3,
    )

    assert inbox_new == inbox_seen
    assert archive_copy != inbox_seen
    assert second_part == inbox_seen + "/parts/2"
    assert "/attachments/%s" % attachment_id in inbox_seen


def test_attachment_parser_uses_fixed_commands_and_validated_limits() -> None:
    assert "shell=True" not in REMOTE_MAILDIR_PROGRAM
    assert "COMMAND_CANDIDATES" in REMOTE_MAILDIR_PROGRAM
    assert "os.O_EXCL" in REMOTE_MAILDIR_PROGRAM
    assert "0o600" in REMOTE_MAILDIR_PROGRAM
    assert "TemporaryDirectory" in REMOTE_MAILDIR_PROGRAM
    assert "stderr=subprocess.DEVNULL" in REMOTE_MAILDIR_PROGRAM
    assert '"deu+eng"' in REMOTE_MAILDIR_PROGRAM

    with pytest.raises(ValueError, match="attachment_timeout"):
        _remote_program(
            _remote_settings(Path("/mail"), attachment_timeout=0)
        )
    with pytest.raises(ValueError, match="max_attachment_bytes"):
        _remote_program(
            _remote_settings(Path("/mail"), max_attachment_bytes=0)
        )


def test_scanned_pdf_uses_bounded_renderer_and_german_english_ocr(
    tmp_path: Path,
) -> None:
    tools = tmp_path / "tools with spaces"
    tools.mkdir()
    pdftotext = _executable(
        tools / "pdf text;safe",
        "import sys\nsys.stdout.write('')",
    )
    pdfinfo = _executable(
        tools / "pdf info;safe",
        (
            "import os, sys\n"
            "assert os.path.basename(sys.argv[1]) == 'input.pdf'\n"
            "sys.stdout.write('Pages: 1\\n')"
        ),
    )
    renderer = _executable(
        tools / "pdf renderer;safe",
        (
            "import os, pathlib, stat, struct, sys\n"
            "assert sys.argv[sys.argv.index('-r') + 1] == '144'\n"
            "assert stat.S_IMODE(os.stat(os.path.dirname(sys.argv[-2])).st_mode) == 0o700\n"
            "assert stat.S_IMODE(os.stat(sys.argv[-2]).st_mode) == 0o600\n"
            "prefix = sys.argv[-1]\n"
            "header = bytes.fromhex('89504e470d0a1a0a0000000d49484452')"
            " + struct.pack('>II', 100, 80)\n"
            "pathlib.Path(prefix + '-1.png').write_bytes(header)"
        ),
    )
    tesseract = _executable(
        tools / "ocr;safe",
        (
            "import os, stat, sys\n"
            "assert sys.argv[sys.argv.index('-l') + 1] == 'deu+eng'\n"
            "assert stat.S_IMODE(os.stat(os.path.dirname(sys.argv[1])).st_mode) == 0o700\n"
            "assert stat.S_IMODE(os.stat(sys.argv[1]).st_mode) == 0o600\n"
            "sys.stdout.write('Gescannter Vertrag mit deutscher Beratung')"
        ),
    )
    message = EmailMessage()
    message["Subject"] = "Scan"
    message["Message-ID"] = "<scan@example.test>"
    message.set_content("Body")
    message.add_attachment(
        b"%PDF-FAKE-SCANNED-BYTES",
        maintype="application",
        subtype="pdf",
        filename="scan.pdf; touch SHOULD_NOT_EXIST",
    )
    _write_message(tmp_path / "mail" / "cur" / "scan", message)
    settings = _remote_settings(
        tmp_path / "mail",
        attachment_timeout=5,
        pdf_ocr_dpi=144,
        pdf_ocr_max_pages=2,
        pdf_ocr_max_pixels=1000000,
        pdf_ocr_max_image_bytes=4096,
        pdf_ocr_min_text_chars=40,
    )
    tool_map = {
        "pdftotext": pdftotext,
        "pdfinfo": pdfinfo,
        "pdftoppm": renderer,
        "pdftocairo": None,
        "tesseract": tesseract,
    }

    records = _run_remote_program(
        _remote_program_with_tools(settings, tool_map)
    )
    inventory_records = _run_remote_program(
        _remote_program_with_tools(
            settings,
            tool_map,
            inventory_only=True,
        )
    )

    attachment = next(
        record for record in records
        if record.get("record_type") == "attachment"
    )
    inventory_attachment = next(
        record for record in inventory_records
        if record.get("record_type") == "attachment"
    )
    assert "Gescannter Vertrag" in attachment["content"]
    assert attachment["parser"] == "pdftotext+pdftoppm+tesseract"
    assert attachment["status"] == "extracted"
    assert attachment["attachment_id"] == inventory_attachment["attachment_id"]
    assert attachment["content_parts"] == inventory_attachment["content_parts"]
    assert inventory_attachment["content"] == "inventory"
    assert not (tmp_path / "SHOULD_NOT_EXIST").exists()
    assert list((tmp_path / "mail").glob("**/ocr-page-*.png")) == []


def test_pdfinfo_marks_first_n_page_ocr_as_truncated(
    tmp_path: Path,
) -> None:
    tools = tmp_path / "tools"
    tools.mkdir()
    pdftotext = _executable(
        tools / "pdftotext",
        "import sys\nsys.stdout.write('')",
    )
    pdfinfo = _executable(
        tools / "pdfinfo",
        "import sys\nsys.stdout.write('Pages: 5\\n')",
    )
    renderer = _executable(
        tools / "pdftoppm",
        (
            "import pathlib, struct, sys\n"
            "assert sys.argv[sys.argv.index('-l') + 1] == '2'\n"
            "prefix = sys.argv[-1]\n"
            "header = bytes.fromhex('89504e470d0a1a0a0000000d49484452')"
            " + struct.pack('>II', 100, 100)\n"
            "[pathlib.Path(prefix + '-%d.png' % page).write_bytes(header)"
            " for page in (1, 2)]"
        ),
    )
    tesseract = _executable(
        tools / "tesseract",
        "import sys\nsys.stdout.write('OCR Seite')",
    )
    message = EmailMessage()
    message.set_content("Body")
    message.add_attachment(
        b"%PDF-FIVE-PAGES",
        maintype="application",
        subtype="pdf",
        filename="five-pages.pdf",
    )
    _write_message(tmp_path / "mail" / "cur" / "five", message)
    records = _run_remote_program(
        _remote_program_with_tools(
            _remote_settings(
                tmp_path / "mail",
                pdf_ocr_max_pages=2,
            ),
            {
                "pdftotext": pdftotext,
                "pdfinfo": pdfinfo,
                "pdftoppm": renderer,
                "pdftocairo": None,
                "tesseract": tesseract,
            },
        )
    )

    attachment = next(
        record for record in records
        if record.get("record_type") == "attachment"
    )
    assert attachment["content_truncated"] is True
    assert "Seite 1" in attachment["content"]
    assert "Seite 2" in attachment["content"]
    assert "Seite 3" not in attachment["content"]


@pytest.mark.parametrize("pdfinfo_source", [None, "print('invalid pdfinfo output')"])
def test_missing_or_invalid_pdfinfo_still_processes_safe_first_n_pages(
    tmp_path: Path,
    pdfinfo_source: Any,
) -> None:
    tools = tmp_path / "tools"
    tools.mkdir()
    pdftotext = _executable(
        tools / "pdftotext",
        "import sys\nsys.stdout.write('')",
    )
    pdfinfo = (
        None
        if pdfinfo_source is None
        else _executable(tools / "pdfinfo", str(pdfinfo_source))
    )
    renderer = _executable(
        tools / "pdftoppm",
        (
            "import pathlib, struct, sys\n"
            "prefix = sys.argv[-1]\n"
            "header = bytes.fromhex('89504e470d0a1a0a0000000d49484452')"
            " + struct.pack('>II', 100, 100)\n"
            "pathlib.Path(prefix + '-1.png').write_bytes(header)"
        ),
    )
    tesseract = _executable(
        tools / "tesseract",
        "import sys\nsys.stdout.write('Fallback ohne pdfinfo')",
    )
    message = EmailMessage()
    message.set_content("Body")
    message.add_attachment(
        b"%PDF-NO-PDFINFO",
        maintype="application",
        subtype="pdf",
        filename="no-pdfinfo.pdf",
    )
    _write_message(tmp_path / "mail" / "cur" / "no-info", message)
    records = _run_remote_program(
        _remote_program_with_tools(
            _remote_settings(tmp_path / "mail"),
            {
                "pdftotext": pdftotext,
                "pdfinfo": pdfinfo,
                "pdftoppm": renderer,
                "pdftocairo": None,
                "tesseract": tesseract,
            },
        )
    )

    attachment = next(
        record for record in records
        if record.get("record_type") == "attachment"
    )
    assert "Fallback ohne pdfinfo" in attachment["content"]
    assert attachment["content_truncated"] is False


@pytest.mark.parametrize(
    ("renderer_source", "settings_update", "expected_status"),
    [
        (
            (
                "import pathlib, struct, sys\n"
                "prefix = sys.argv[-1]\n"
                "header = bytes.fromhex('89504e470d0a1a0a0000000d49484452')"
                " + struct.pack('>II', 100, 100)\n"
                "[pathlib.Path(prefix + '-%d.png' % value).write_bytes(header)"
                " for value in range(1, 4)]"
            ),
            {"pdf_ocr_max_pages": 2},
            "ocr_page_limit",
        ),
        (
            (
                "import pathlib, struct, sys\n"
                "prefix = sys.argv[-1]\n"
                "header = bytes.fromhex('89504e470d0a1a0a0000000d49484452')"
                " + struct.pack('>II', 2000, 2000)\n"
                "pathlib.Path(prefix + '-1.png').write_bytes(header)"
            ),
            {"pdf_ocr_max_pixels": 1000000},
            "ocr_pixel_limit",
        ),
    ],
)
def test_scanned_pdf_ocr_rejects_page_and_pixel_limit_violations(
    tmp_path: Path,
    renderer_source: str,
    settings_update: Dict[str, Any],
    expected_status: str,
) -> None:
    tools = tmp_path / "tools"
    tools.mkdir()
    pdftotext = _executable(
        tools / "pdftotext",
        "import sys\nsys.stdout.write('')",
    )
    renderer = _executable(tools / "pdftoppm", renderer_source)
    tesseract = _executable(
        tools / "tesseract",
        "raise AssertionError('tesseract must not run after a limit violation')",
    )
    message = EmailMessage()
    message.set_content("Body")
    message.add_attachment(
        b"%PDF-LIMIT",
        maintype="application",
        subtype="pdf",
        filename="limit.pdf",
    )
    _write_message(tmp_path / "mail" / "cur" / "limit", message)
    settings = _remote_settings(tmp_path / "mail", **settings_update)
    records = _run_remote_program(
        _remote_program_with_tools(
            settings,
            {
                "pdftotext": pdftotext,
                "pdfinfo": None,
                "pdftoppm": renderer,
                "pdftocairo": None,
                "tesseract": tesseract,
            },
        )
    )

    message_record = next(
        record for record in records
        if record.get("record_type") == "message"
    )
    attachment_inventory = message_record["attachment_inventory"][0]
    assert attachment_inventory["status"] == expected_status
    assert not any(
        record.get("record_type") == "attachment"
        for record in records
    )


def test_scanned_pdf_ocr_reports_missing_tool_without_document(
    tmp_path: Path,
) -> None:
    tools = tmp_path / "tools"
    tools.mkdir()
    pdftotext = _executable(
        tools / "pdftotext",
        "import sys\nsys.stdout.write('')",
    )
    message = EmailMessage()
    message.set_content("Body")
    message.add_attachment(
        b"%PDF-NO-TOOLS",
        maintype="application",
        subtype="pdf",
        filename="missing.pdf",
    )
    _write_message(tmp_path / "mail" / "cur" / "missing", message)
    records = _run_remote_program(
        _remote_program_with_tools(
            _remote_settings(tmp_path / "mail"),
            {
                "pdftotext": pdftotext,
                "pdfinfo": None,
                "pdftoppm": None,
                "pdftocairo": None,
                "tesseract": None,
            },
        )
    )

    message_record = next(
        record for record in records
        if record.get("record_type") == "message"
    )
    assert (
        message_record["attachment_inventory"][0]["status"]
        == "ocr_tool_unavailable"
    )
    assert not any(
        record.get("record_type") == "attachment"
        for record in records
    )


def test_scanned_pdf_ocr_obeys_single_total_timeout(
    tmp_path: Path,
) -> None:
    tools = tmp_path / "tools"
    tools.mkdir()
    pdftotext = _executable(
        tools / "pdftotext",
        "import sys\nsys.stdout.write('')",
    )
    renderer = _executable(
        tools / "pdftoppm",
        "import time\ntime.sleep(3)",
    )
    tesseract = _executable(
        tools / "tesseract",
        "import sys\nsys.stdout.write('unused')",
    )
    message = EmailMessage()
    message.set_content("Body")
    message.add_attachment(
        b"%PDF-SLOW",
        maintype="application",
        subtype="pdf",
        filename="slow.pdf",
    )
    _write_message(tmp_path / "mail" / "cur" / "slow", message)
    started = time.monotonic()
    records = _run_remote_program(
        _remote_program_with_tools(
            _remote_settings(
                tmp_path / "mail",
                attachment_timeout=1,
            ),
            {
                "pdftotext": pdftotext,
                "pdfinfo": None,
                "pdftoppm": renderer,
                "pdftocairo": None,
                "tesseract": tesseract,
            },
        ),
        timeout=5,
    )
    duration = time.monotonic() - started

    message_record = next(
        record for record in records
        if record.get("record_type") == "message"
    )
    assert message_record["attachment_inventory"][0]["status"] == "timeout"
    assert duration < 2.5


def test_adapter_emits_stable_documents_for_all_message_parts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    records = [
        _record(
            content="Subject: Projektstatus\n\nErster Teil",
            content_part=1,
            content_parts=2,
            content_chars=72,
            content_truncated=False,
        ),
        _record(
            content=" und der vollstaendige zweite Teil",
            content_part=2,
            content_parts=2,
            content_chars=72,
            content_truncated=False,
        ),
    ]
    output = "\n".join(json.dumps(record) for record in records) + "\n"
    monkeypatch.setattr(
        external_sources.subprocess,
        "Popen",
        lambda command, **kwargs: FakeProcess(output),
    )

    first = list(iter_remote_maildir(_remote_settings(Path("/mail"))))
    second = list(iter_remote_maildir(_remote_settings(Path("/mail"))))

    assert [document.source_uri for document in first] == [
        _source_uri(
            "mail.example.test",
            "stable@example.test",
            "cur/1700000000.mail",
            1,
            2,
        ),
        _source_uri(
            "mail.example.test",
            "stable@example.test",
            "cur/1700000000.mail",
            2,
            2,
        ),
    ]
    assert [document.source_uri for document in first] == [
        document.source_uri for document in second
    ]
    assert [document.title for document in first] == [
        "Projektstatus (Teil 1/2)",
        "Projektstatus (Teil 2/2)",
    ]
    assert [document.metadata["content_part"] for document in first] == [1, 2]
    assert all(document.metadata["content_parts"] == 2 for document in first)
    assert all(document.metadata["content_truncated"] is False for document in first)


def test_source_uri_disambiguates_copies_but_survives_maildir_flag_moves() -> None:
    inbox_new = _source_uri(
        "mail.example.test",
        "duplicate@example.test",
        "new/1700000000.unique",
    )
    inbox_seen = _source_uri(
        "mail.example.test",
        "duplicate@example.test",
        "cur/1700000000.unique:2,S",
    )
    archive_copy = _source_uri(
        "mail.example.test",
        "duplicate@example.test",
        ".Archive/cur/1700000000.unique:2,S",
    )
    second_copy = _source_uri(
        "mail.example.test",
        "duplicate@example.test",
        "cur/1700000001.other:2,S",
    )

    assert inbox_new == inbox_seen
    assert archive_copy != inbox_seen
    assert second_copy != inbox_seen
    assert "/message-id/duplicate%40example.test/maildir/" in inbox_seen


def test_connection_error_is_clear_and_redacts_diagnostics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = FakeProcess(
        "",
        error="Permission denied api_key=synthetic_test_value_1",
        return_code=255,
    )
    monkeypatch.setattr(
        external_sources.subprocess, "Popen", lambda command, **kwargs: process
    )

    with pytest.raises(RuntimeError) as captured:
        list(iter_remote_maildir(_remote_settings(Path("/mail"))))

    message = str(captured.value)
    assert "mail.example.test" in message
    assert "exit code 255" in message
    assert "synthetic_test_value_1" not in message
    assert "[REDACTED_SECRET]" in message


def test_closing_stream_early_terminates_remote_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = FakeProcess(json.dumps(_record()) + "\n")
    monkeypatch.setattr(
        external_sources.subprocess, "Popen", lambda command, **kwargs: process
    )
    documents = iter_remote_maildir(_remote_settings(Path("/mail")))

    assert next(documents).source_type == "email"
    documents.close()

    assert process.killed is True
    assert process.stdout.closed is True
    assert process.stderr.closed is True


@pytest.mark.parametrize(
    "update",
    [
        {"host": "-oProxyCommand=bad"},
        {"user": "reader;bad"},
        {"python": "python3; bad"},
        {"include_mailboxes": "*"},
    ],
)
def test_invalid_transport_or_filter_values_are_rejected(
    monkeypatch: pytest.MonkeyPatch, update: Dict[str, Any]
) -> None:
    called = False

    def fake_popen(command: List[str], **kwargs: Any) -> FakeProcess:
        nonlocal called
        called = True
        return FakeProcess("")

    monkeypatch.setattr(external_sources.subprocess, "Popen", fake_popen)
    settings = _remote_settings(Path("/mail"), **update)
    with pytest.raises(ValueError):
        list(iter_remote_maildir(settings))
    assert called is False


def test_chrome_history_is_immutable_sanitized_and_aggregated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime.datetime.now(datetime.timezone.utc).replace(
        hour=12, minute=0, second=0, microsecond=0
    ).timestamp()
    database = tmp_path / "Profile 1 History"
    secret = "abc123abc123abc123abc123abc123"
    _write_chrome_history(
        database,
        [
            {
                "url": "https://alice:password@example.test/reset/%s?token=%s#secret"
                % (secret, secret),
                "title": "Account api_key=%s" % secret,
                "timestamp": now,
            },
            {
                "url": "https://example.test/docs?page=2#part",
                "title": "Documentation",
                "timestamp": now - 60,
            },
            {
                "url": "https://other.test/home?q=private",
                "title": "Other",
                "timestamp": now - 120,
            },
        ],
    )
    connection_uris: List[str] = []
    real_connect = sqlite3.connect

    def capture_connect(database_value: str, **kwargs: Any) -> sqlite3.Connection:
        connection_uris.append(database_value)
        return real_connect(database_value, **kwargs)

    monkeypatch.setattr(external_sources.sqlite3, "connect", capture_connect)
    settings = {
        "database_paths": [{"path": str(database), "profile": "Work Profile"}],
        "days": 7,
        "max_documents": 10,
        "max_visits": 100,
        "max_pages_per_document": 10,
    }

    first = list(iter_chrome_history(settings))
    second = list(iter_chrome_history(settings))

    assert len(first) == 2
    assert [document.source_uri for document in first] == [
        document.source_uri for document in second
    ]
    example = next(document for document in first if document.metadata["domain"] == "example.test")
    assert example.source_type == "browser_history"
    assert example.source_uri.startswith("browser-history://chrome/Work-Profile/")
    assert example.project == "browser_history"
    assert example.metadata["visit_count"] == 2
    assert example.metadata["page_count"] == 2
    assert "?" not in example.content
    assert "#secret" not in example.content
    assert "alice:password@" not in example.content
    assert secret not in example.content
    assert "[REDACTED]" in example.content
    assert "[REDACTED_SECRET]" in example.content
    assert str(database) not in example.source_uri
    assert str(database) not in json.dumps(example.metadata)
    assert connection_uris
    assert all(uri.startswith("file://") for uri in connection_uris)
    assert all(uri.endswith("?mode=ro&immutable=1") for uri in connection_uris)

    read_only = real_connect(connection_uris[0], uri=True)
    try:
        with pytest.raises(sqlite3.OperationalError):
            read_only.execute("DELETE FROM visits")
    finally:
        read_only.close()


def test_chrome_history_limits_documents_and_fails_soft_per_database(
    tmp_path: Path,
) -> None:
    now = datetime.datetime.now(datetime.timezone.utc).timestamp()
    corrupt = tmp_path / "Corrupt History"
    corrupt.write_text("not a sqlite database", encoding="utf-8")
    valid = tmp_path / "Valid History"
    _write_chrome_history(
        valid,
        [
            {"url": "https://one.test/a", "title": "One", "timestamp": now},
            {"url": "https://two.test/b", "title": "Two", "timestamp": now - 1},
        ],
    )

    documents = list(
        iter_chrome_history(
            {
                "database_paths": [
                    {"path": str(tmp_path / "Missing History"), "profile": "missing"},
                    {"path": str(corrupt), "profile": "corrupt"},
                    {"path": str(valid), "profile": "valid"},
                ],
                "days": 7,
                "max_documents": 1,
            }
        )
    )

    assert len(documents) == 1
    assert documents[0].metadata["profile"] == "valid"


def test_browser_history_source_is_opt_in_for_all_and_selectable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    document = external_sources.Document(
        source_type="browser_history",
        source_uri="browser-history://chrome/profile/2026-07-22/example.test",
        title="history",
        content="history aggregate",
    )
    calls: List[Dict[str, Any]] = []

    def fake_history(settings: Dict[str, Any]) -> List[external_sources.Document]:
        calls.append(settings)
        return [document]

    monkeypatch.setattr("zyrial_knowledge.indexer.iter_chrome_history", fake_history)
    for source_name in (
        "iter_codex_sessions",
        "iter_claude_sessions",
        "iter_opencode_sessions",
        "iter_antigravity_sessions",
        "iter_hermes_sessions",
    ):
        monkeypatch.setattr("zyrial_knowledge.indexer.%s" % source_name, lambda *_args: [])
    base = {"document_roots": [], "chrome_history": {"enabled": True}}

    assert list(iter_sources(base, "all")) == []
    assert list(iter_sources(base, "browser-history")) == [document]
    base["chrome_history"]["sync_with_all"] = True
    assert list(iter_sources(base, "all")) == [document]
    assert len(calls) == 2
