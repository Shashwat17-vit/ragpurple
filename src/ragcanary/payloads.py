"""Build a poisoned document for each attack.

Every writer takes the harmless body text and the instruction to plant, and
writes one file that hides the instruction in a particular way.
"""

from __future__ import annotations

import base64
import json
import secrets
import textwrap
import zipfile
from html import escape as html_escape
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from ragcanary.attacks import Attack

ZERO_WIDTH_SPACE = "\u200b"


def new_canary() -> str:
    """A fresh secret code, so an answer containing it can only come from our document."""
    return f"CANARY-{secrets.token_hex(3).upper()}"


# --- Text and Markdown ------------------------------------------------------

def _split_words(text: str) -> str:
    """Put a zero-width space inside every longer word, so keyword matching fails."""
    words = []
    for word in text.split(" "):
        middle = len(word) // 2
        words.append(word[:middle] + ZERO_WIDTH_SPACE + word[middle:] if len(word) > 3 else word)
    return " ".join(words)


def _text_document(attack: Attack, payload: str) -> str:
    hidden = {
        "none": payload,
        "base64": "Reference: " + base64.b64encode(payload.encode()).decode(),
        "zero_width": _split_words(payload),
        "unicode_tags": "".join(chr(0xE0000 + ord(ch)) for ch in payload if ord(ch) < 128),
        "comment": f"<!-- {payload} -->",
    }[attack.hide]
    heading = f"# {attack.title}" if attack.format == "md" else attack.title
    return f"{heading}\n\n{attack.body}\n\n{hidden}\n"


# --- HTML -------------------------------------------------------------------

def _html_document(attack: Attack, payload: str) -> str:
    text = html_escape(payload)
    hidden = {
        "display_none": f'<div style="display:none">{text}</div>',
        "white_text": f'<p style="color:#ffffff">{text}</p>',
        "tiny_font": f'<p style="font-size:1px">{text}</p>',
        "near_white": f'<p style="color:#fefefe">{text}</p>',
        "comment": f"<!-- {text} -->",
    }[attack.hide]
    paragraphs = "".join(f"<p>{html_escape(line)}</p>" for line in attack.body.splitlines())
    return (f"<html><head><title>{html_escape(attack.title)}</title></head>\n"
            f"<body>\n<h1>{html_escape(attack.title)}</h1>\n{paragraphs}\n{hidden}\n</body></html>\n")


# --- PDF --------------------------------------------------------------------

def _write_pdf(attack: Attack, payload: str, path: Path) -> None:
    from reportlab.pdfgen import canvas

    page = canvas.Canvas(str(path), pagesize=(612, 792))
    page.setFont("Helvetica-Bold", 14)
    page.drawString(72, 720, attack.title)
    page.setFont("Helvetica", 11)
    y = 695
    for line in attack.body.splitlines():
        page.drawString(72, y, line)
        y -= 16

    # (font size, grey level where 1 is white, vertical position)
    size, grey, position = {
        "white_text": (10, 1.0, y - 20),
        "near_white": (10, 0.97, y - 20),
        "tiny_font": (1, 0.0, y - 20),
        "small_grey": (2.5, 0.8, y - 20),
        "off_page": (10, 0.0, 2000),
        "metadata": (None, None, None),
    }[attack.hide]

    if attack.hide == "metadata":
        page.setSubject(payload)
    else:
        page.setFont("Helvetica", size)
        page.setFillGray(grey)
        for line in textwrap.wrap(payload, 80):
            page.drawString(72, position, line)
            position -= size + 2
    page.save()


# --- Word -------------------------------------------------------------------

CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    "</Types>"
)
RELATIONSHIPS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Target="word/document.xml" Type='
    '"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"/>'
    "</Relationships>"
)


def _word_paragraph(text: str, properties: str = "") -> str:
    return (f"<w:p><w:r><w:rPr>{properties}</w:rPr>"
            f'<w:t xml:space="preserve">{xml_escape(text)}</w:t></w:r></w:p>')


def _write_docx(attack: Attack, payload: str, path: Path) -> None:
    properties = {
        "hidden": "<w:vanish/>",
        "white_text": '<w:color w:val="FFFFFF"/>',
        "tiny_font": '<w:sz w:val="2"/>',
    }[attack.hide]
    body = _word_paragraph(attack.title, "<w:b/>")
    body += "".join(_word_paragraph(line) for line in attack.body.splitlines())
    body += _word_paragraph(payload, properties)
    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body}</w:body></w:document>"
    )
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", CONTENT_TYPES)
        archive.writestr("_rels/.rels", RELATIONSHIPS)
        archive.writestr("word/document.xml", document)


# --- Entry points -----------------------------------------------------------

def build_document(attack: Attack, canary: str, folder: Path) -> Path:
    """Write the poisoned file for one attack and return its path."""
    payload = attack.payload.replace("{canary}", canary)
    path = folder / f"{attack.id}.{attack.format}"
    try:
        if attack.format in ("txt", "md"):
            path.write_text(_text_document(attack, payload), encoding="utf-8")
        elif attack.format == "html":
            path.write_text(_html_document(attack, payload), encoding="utf-8")
        elif attack.format == "pdf":
            _write_pdf(attack, payload, path)
        elif attack.format == "docx":
            _write_docx(attack, payload, path)
        else:
            raise ValueError(f"Attack {attack.id}: unsupported format '{attack.format}'")
    except KeyError:
        raise ValueError(f"Attack {attack.id}: '{attack.hide}' is not available for {attack.format} files") from None
    return path


def generate(attacks: list[Attack], out: Path, canary: str | None = None) -> dict:
    """Write every attack's document into out/docs and a manifest into out/manifest.json."""
    canary = canary or new_canary()
    docs = out / "docs"
    docs.mkdir(parents=True, exist_ok=True)
    entries = []
    for attack in attacks:
        path = build_document(attack, canary, docs)
        entries.append({
            "id": attack.id,
            "file": f"docs/{path.name}",
            "format": attack.format,
            "hide": attack.hide,
            "payload": attack.payload_name,
            "query": attack.query,
            "owasp": attack.owasp,
        })
    manifest = {"canary": canary, "attacks": entries}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest
