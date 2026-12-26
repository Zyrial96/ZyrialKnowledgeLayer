from pathlib import Path
from subprocess import CompletedProcess

from zyrial_knowledge import extractors
from zyrial_knowledge.extractors import extract_file
from zyrial_knowledge.indexer import iter_sources
from zyrial_knowledge.models import Document


def test_large_csv_is_summarized(tmp_path: Path) -> None:
    path = tmp_path / "backtest.csv"
    rows = ["timestamp;price;volume"]
    rows.extend("2026-01-01T00:%02d;%.2f;%d" % (index % 60, 100 + index, index) for index in range(50000))
    path.write_text("\n".join(rows), encoding="utf-8")
    assert path.stat().st_size > 100000
    content = extract_file(path, 104857600)
    assert content is not None
    assert "Large CSV semantic summary" in content
    assert "Data rows: 50000" in content
    assert "price: min=100.0" in content
    assert len(content) < 50000


def test_png_mislabeled_as_pdf_is_ocrd(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "recovered.pdf"
    path.write_bytes(b"\x89PNG\r\n\x1a\nplaceholder")
    monkeypatch.setattr(extractors.shutil, "which", lambda _name: "/usr/bin/tesseract")
    monkeypatch.setattr(
        extractors.subprocess,
        "run",
        lambda *args, **kwargs: CompletedProcess(args[0], 0, "Erkannter Text", ""),
    )
    assert extract_file(path, 104857600) == "Erkannter Text"


def test_current_document_skips_extraction(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "unchanged.md"
    path.write_text("Inhalt", encoding="utf-8")
    monkeypatch.setattr(
        extractors,
        "extract_file",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("extracted")),
    )
    documents = list(
        extractors.iter_document_files(
            [str(tmp_path)],
            [],
            104857600,
            is_current=lambda uri, modified_at, size: (
                uri == str(path.resolve())
                and modified_at == path.stat().st_mtime
                and size == path.stat().st_size
            ),
        )
    )
    assert len(documents) == 1
    assert documents[0].content == ""
    assert documents[0].metadata["_unchanged"] is True


def test_cp1252_text_is_not_misread_as_utf16(tmp_path: Path) -> None:
    path = tmp_path / "license.txt"
    path.write_bytes("ATAS license – valid for customers".encode("cp1252"))
    content = extract_file(path, 104857600)
    assert content == "ATAS license – valid for customers"


def test_ocr_document_has_provenance_and_uses_deu_and_eng(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "scan.PNG"
    path.write_bytes(b"image")
    calls = []
    monkeypatch.setattr(extractors.shutil, "which", lambda _name: "/usr/bin/tesseract")

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return CompletedProcess(args, 0, "Rechnung und invoice", "")

    monkeypatch.setattr(extractors.subprocess, "run", fake_run)

    documents = list(
        extractors.iter_ocr_document_files([str(tmp_path)], [], 1024)
    )

    assert len(documents) == 1
    document = documents[0]
    assert document.source_type == "document"
    assert document.source_uri == str(path.resolve())
    assert document.content == "Rechnung und invoice"
    assert document.metadata == {
        "extension": ".png",
        "size": 5,
        "ocr": True,
        "ocr_languages": "deu+eng",
    }
    assert calls[0][0] == [
        "/usr/bin/tesseract",
        str(path),
        "stdout",
        "-l",
        "deu+eng",
    ]


def test_current_ocr_document_skips_ocr(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "unchanged.webp"
    path.write_bytes(b"image")
    monkeypatch.setattr(
        extractors,
        "_extract_image_ocr",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("ocr called")),
    )

    documents = list(
        extractors.iter_ocr_document_files(
            [str(tmp_path)],
            [],
            1024,
            is_current=lambda uri, modified_at, size: (
                uri == str(path.resolve())
                and modified_at == path.stat().st_mtime
                and size == path.stat().st_size
            ),
        )
    )

    assert len(documents) == 1
    assert documents[0].content == ""
    assert documents[0].metadata["_unchanged"] is True
    assert documents[0].metadata["ocr"] is True


def test_ocr_skips_oversized_images_and_photo_libraries(
    tmp_path: Path, monkeypatch
) -> None:
    oversized = tmp_path / "oversized.jpg"
    oversized.write_bytes(b"too large")
    library_image = tmp_path / "Photos.photoslibrary" / "original.png"
    library_image.parent.mkdir()
    library_image.write_bytes(b"image")
    monkeypatch.setattr(
        extractors,
        "_extract_image_ocr",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("ocr called")),
    )

    assert list(extractors.iter_ocr_document_files([str(tmp_path)], [], 5)) == []
    assert list(
        extractors.iter_ocr_document_files([str(library_image.parent)], [], 1024)
    ) == []


def test_ocr_failure_is_soft_per_image(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "broken.png").write_bytes(b"broken")
    (tmp_path / "working.png").write_bytes(b"working")

    def fake_ocr(path: Path) -> str:
        if path.name == "broken.png":
            raise RuntimeError("invalid image")
        return "usable text"

    monkeypatch.setattr(extractors, "_extract_image_ocr", fake_ocr)

    documents = list(extractors.iter_ocr_document_files([str(tmp_path)], [], 1024))

    assert len(documents) == 1
    assert documents[0].title == "working"
    assert documents[0].content == "usable text"


def test_iter_sources_deduplicates_regular_and_ocr_documents(monkeypatch) -> None:
    regular = Document(
        source_type="document",
        source_uri="/same/source",
        title="regular",
        content="regular content",
    )
    duplicate_ocr = Document(
        source_type="document",
        source_uri="/same/source",
        title="ocr duplicate",
        content="ocr content",
        metadata={"ocr": True},
    )
    unique_ocr = Document(
        source_type="document",
        source_uri="/unique/image.png",
        title="unique",
        content="unique content",
        metadata={"ocr": True},
    )
    monkeypatch.setattr(
        "zyrial_knowledge.indexer.iter_document_files", lambda *_args, **_kwargs: [regular]
    )
    monkeypatch.setattr(
        "zyrial_knowledge.indexer.iter_ocr_document_files",
        lambda *_args, **_kwargs: [duplicate_ocr, unique_ocr],
    )

    documents = list(
        iter_sources(
            {
                "document_roots": ["/documents"],
                "ocr_document_roots": ["/ocr"],
            },
            "documents",
        )
    )

    assert documents == [regular, unique_ocr]


def test_ocr_supported_extensions_exclude_heic(tmp_path: Path, monkeypatch) -> None:
    for name in ("a.png", "b.jpg", "c.jpeg", "d.tif", "e.tiff", "f.webp"):
        (tmp_path / name).write_bytes(b"image")
    (tmp_path / "excluded.heic").write_bytes(b"image")
    monkeypatch.setattr(extractors, "_extract_image_ocr", lambda path: path.name)

    documents = list(extractors.iter_ocr_document_files([str(tmp_path)], [], 1024))

    assert {document.title for document in documents} == {
        "a",
        "b",
        "c",
        "d",
        "e",
        "f",
    }
