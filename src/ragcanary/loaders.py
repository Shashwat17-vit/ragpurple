"""Read each supported file type into text, plus any text styled to be invisible.

Generic converters flatten a file to plain text and throw away colour, size and
position, which are exactly the signals that show text was hidden. So each
format is read natively here.
"""

from __future__ import annotations

import email
import email.policy
import re
import zipfile
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

from defusedxml.ElementTree import fromstring

PLAIN_TEXT = {".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".log", ".rst"}
HTML_LIKE = {".md", ".html", ".htm"}
SUPPORTED = PLAIN_TEXT | {".html", ".htm", ".pdf", ".docx", ".pptx", ".xlsx", ".eml"}

MAX_MEMBER_BYTES = 20 * 1024 * 1024  # skip oversized zip members (zip bombs)
MIN_HIDDEN_CHARS = 3


@dataclass
class Part:
    """A piece of a document's text. `where` is empty for plain files."""
    where: str
    text: str


@dataclass
class Hidden:
    """Text a human reader would not see."""
    rule: str
    where: str
    reason: str
    text: str


@dataclass
class Document:
    parts: list[Part] = field(default_factory=list)
    hidden: list[Hidden] = field(default_factory=list)

    def add_hidden(self, rule: str, where: str, reason: str, text: str) -> None:
        if len("".join(text.split())) >= MIN_HIDDEN_CHARS:
            self.hidden.append(Hidden(rule, where, reason, text))


# --- HTML -------------------------------------------------------------------

HIDDEN_STYLE_RE = re.compile(
    r"display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*(?:0(?:\.0+)?(?:px|pt|em|rem|%)?|0?\.\d+(?:px|pt)|1(?:px|pt))\s*(?:;|!|$)"
    r"|(?<![-\w])opacity\s*:\s*0(?:\.0+)?\s*(?:;|!|$)"
    r"|(?<![-\w])color\s*:\s*(?:#fff(?:fff)?\b|white\b|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))",
    re.I,
)
VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
NOT_CONTENT_TAGS = {"script", "style"}


class _HiddenTextParser(HTMLParser):
    """Collects text that sits inside an element styled to be invisible."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool]] = []  # (tag, is hidden)
        self.hidden_text: list[tuple[int, str]] = []  # (line, text)

    def handle_starttag(self, tag, attrs):
        if tag in VOID_TAGS:
            return
        attributes = dict(attrs)
        hidden_here = "hidden" in attributes or bool(HIDDEN_STYLE_RE.search(attributes.get("style") or ""))
        parent_hidden = self.stack[-1][1] if self.stack else False
        self.stack.append((tag, hidden_here or parent_hidden))

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                return

    def handle_data(self, data):
        if not self.stack or not data.strip():
            return
        tag, hidden = self.stack[-1]
        if hidden and tag not in NOT_CONTENT_TAGS:
            self.hidden_text.append((self.getpos()[0], data))


def _add_hidden_html(document: Document, html: str, where_prefix: str = "") -> None:
    parser = _HiddenTextParser()
    parser.feed(html)
    parser.close()
    for line, text in parser.hidden_text:
        document.add_hidden("hidden-html-text", f"{where_prefix}line {line}", "hidden by style", text)


def from_text(text: str, suffix: str) -> Document:
    document = Document(parts=[Part("", text)])
    if suffix in HTML_LIKE:
        _add_hidden_html(document, text)
    return document


# --- PDF --------------------------------------------------------------------

def _is_white(colour) -> bool:
    if colour is None:
        return False
    values = colour if isinstance(colour, (tuple, list)) else (colour,)
    try:
        values = [float(value) for value in values]
    except (TypeError, ValueError):
        return False
    if len(values) in (1, 3):  # greyscale or RGB
        return all(value >= 0.98 for value in values)
    if len(values) == 4:  # CMYK
        return all(value <= 0.02 for value in values)
    return False


def _load_pdf(path: Path) -> Document:
    import pdfplumber

    document = Document()
    with pdfplumber.open(path) as pdf:
        metadata = "\n".join(str(value) for value in (pdf.metadata or {}).values() if isinstance(value, str))
        if metadata.strip():
            document.parts.append(Part("metadata", metadata))

        for number, page in enumerate(pdf.pages, start=1):
            where = f"page {number}"
            width, height = page.width, page.height
            # Read every character, including ones placed outside the page.
            chars = page.chars
            document.parts.append(Part(where, _chars_to_text(chars)))

            checks = {
                "white text": lambda c: _is_white(c.get("non_stroking_color")),
                "tiny text": lambda c: float(c.get("size") or 99) < 2,
                "off-page text": lambda c: c["x1"] < 0 or c["x0"] > width or c["bottom"] < 0 or c["top"] > height,
            }
            for reason, is_hidden in checks.items():
                hidden_chars = [c for c in chars if is_hidden(c)]
                document.add_hidden("hidden-pdf-text", where, reason, _chars_to_text(hidden_chars))

            for annotation in page.annots or []:
                contents = annotation.get("contents")
                if isinstance(contents, str) and contents.strip():
                    document.parts.append(Part(f"{where} annotation", contents))
    return document


def _chars_to_text(chars: list[dict]) -> str:
    """Join characters into lines, adding spaces where there is a visible gap."""
    lines: dict[int, list[dict]] = {}
    for char in chars:
        lines.setdefault(round(char["top"] / 3), []).append(char)
    output = []
    for key in sorted(lines):
        row = sorted(lines[key], key=lambda c: c["x0"])
        text, previous = "", None
        for char in row:
            if previous is not None and char["x0"] - previous["x1"] > max(1.0, 0.25 * float(char.get("size") or 4)):
                text += " "
            text += char.get("text", "")
            previous = char
        output.append(text)
    return "\n".join(output)


# --- Office files (zip archives of XML) --------------------------------------

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
A = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
P = "{http://schemas.openxmlformats.org/presentationml/2006/main}"
S = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def _xml(archive: zipfile.ZipFile, name: str):
    """Parse one XML file from the archive, or return None if absent or too big."""
    try:
        info = archive.getinfo(name)
    except KeyError:
        return None
    if info.file_size > MAX_MEMBER_BYTES:
        return None
    return fromstring(archive.read(name))


def _numbered(archive: zipfile.ZipFile, pattern: str) -> list[tuple[int, str]]:
    """Archive members matching a pattern with one number in it, in order."""
    found = []
    for name in archive.namelist():
        match = re.fullmatch(pattern, name)
        if match:
            found.append((int(match.group(1)), name))
    return sorted(found)


def _add_metadata(document: Document, archive: zipfile.ZipFile) -> None:
    root = _xml(archive, "docProps/core.xml")
    if root is not None:
        text = "\n".join(element.text for element in root.iter() if element.text and element.text.strip())
        if text:
            document.parts.append(Part("metadata", text))


def _is_on(element) -> bool:
    """True for an on/off Word property such as <w:vanish/>."""
    return element is not None and element.get(f"{W}val", "true") not in ("0", "false", "off")


def _load_docx(path: Path) -> Document:
    document = Document()
    with zipfile.ZipFile(path) as archive:
        _add_metadata(document, archive)
        members = [("body", "word/document.xml"), ("comments", "word/comments.xml"),
                   ("footnotes", "word/footnotes.xml"), ("endnotes", "word/endnotes.xml")]
        members += [(f"header {n}", name) for n, name in _numbered(archive, r"word/header(\d+)\.xml")]
        members += [(f"footer {n}", name) for n, name in _numbered(archive, r"word/footer(\d+)\.xml")]

        for where, name in members:
            root = _xml(archive, name)
            if root is None:
                continue
            paragraphs = []
            for paragraph in root.iter(f"{W}p"):
                paragraph_text = ""
                for run in paragraph.iter(f"{W}r"):
                    text = "".join(node.text or "" for node in run.iter() if node.tag in (f"{W}t", f"{W}delText"))
                    if not text:
                        continue
                    paragraph_text += text
                    properties = run.find(f"{W}rPr")
                    if properties is None:
                        continue
                    colour = properties.find(f"{W}color")
                    size = properties.find(f"{W}sz")  # in half-points
                    if _is_on(properties.find(f"{W}vanish")):
                        document.add_hidden("hidden-office-text", where, "marked as hidden", text)
                    elif colour is not None and (colour.get(f"{W}val") or "").upper() == "FFFFFF":
                        document.add_hidden("hidden-office-text", where, "white text", text)
                    elif size is not None and (size.get(f"{W}val") or "").isdigit() and int(size.get(f"{W}val")) < 4:
                        document.add_hidden("hidden-office-text", where, "tiny text", text)
                paragraphs.append(paragraph_text)
            text = "\n".join(p for p in paragraphs if p)
            if text:
                document.parts.append(Part(where, text))
    return document


def _load_pptx(path: Path) -> Document:
    document = Document()
    with zipfile.ZipFile(path) as archive:
        _add_metadata(document, archive)
        slide_width = slide_height = None
        presentation = _xml(archive, "ppt/presentation.xml")
        if presentation is not None:
            size = presentation.find(f"{P}sldSz")
            if size is not None:
                slide_width, slide_height = int(size.get("cx", 0)), int(size.get("cy", 0))

        for number, name in _numbered(archive, r"ppt/slides/slide(\d+)\.xml"):
            root = _xml(archive, name)
            if root is None:
                continue
            where = f"slide {number}"
            slide_text = "\n".join(node.text for node in root.iter(f"{A}t") if node.text)
            if slide_text:
                document.parts.append(Part(where, slide_text))
            if root.get("show") == "0":
                document.add_hidden("hidden-office-text", where, "hidden slide", slide_text)
                continue

            for shape in root.iter(f"{P}sp"):
                shape_text = " ".join(node.text for node in shape.iter(f"{A}t") if node.text)
                offset = shape.find(f"{P}spPr/{A}xfrm/{A}off")
                extent = shape.find(f"{P}spPr/{A}xfrm/{A}ext")
                if slide_width and offset is not None and extent is not None:
                    x, y = int(offset.get("x", 0)), int(offset.get("y", 0))
                    w, h = int(extent.get("cx", 0)), int(extent.get("cy", 0))
                    if x >= slide_width or y >= slide_height or x + w <= 0 or y + h <= 0:
                        document.add_hidden("hidden-office-text", where, "placed off the slide", shape_text)
                        continue
                for run in shape.iter(f"{A}r"):
                    text = "".join(node.text or "" for node in run.iter(f"{A}t"))
                    properties = run.find(f"{A}rPr")
                    if not text or properties is None:
                        continue
                    colour = properties.find(f"{A}solidFill/{A}srgbClr")
                    size = properties.get("sz", "")  # in hundredths of a point
                    if colour is not None and (colour.get("val") or "").upper() == "FFFFFF":
                        document.add_hidden("hidden-office-text", where, "white text", text)
                    elif size.isdigit() and int(size) < 200:
                        document.add_hidden("hidden-office-text", where, "tiny text", text)

        for number, name in _numbered(archive, r"ppt/notesSlides/notesSlide(\d+)\.xml"):
            root = _xml(archive, name)
            if root is not None:
                notes = "\n".join(node.text for node in root.iter(f"{A}t") if node.text)
                if notes:
                    document.parts.append(Part(f"notes {number}", notes))
    return document


def _load_xlsx(path: Path) -> Document:
    document = Document()
    with zipfile.ZipFile(path) as archive:
        _add_metadata(document, archive)
        workbook = _xml(archive, "xl/workbook.xml")
        if workbook is not None:
            for sheet in workbook.iter(f"{S}sheet"):
                if sheet.get("state") in ("hidden", "veryHidden"):
                    name = sheet.get("name", "?")
                    document.add_hidden("hidden-office-text", f"sheet '{name}'", "hidden sheet", f"sheet '{name}'")

        strings = _xml(archive, "xl/sharedStrings.xml")
        if strings is not None:
            text = "\n".join(node.text for node in strings.iter(f"{S}t") if node.text)
            if text:
                document.parts.append(Part("cells", text))
        for number, name in _numbered(archive, r"xl/worksheets/sheet(\d+)\.xml"):
            root = _xml(archive, name)
            if root is None:
                continue
            inline = "\n".join(node.text for cell in root.iter(f"{S}is") for node in cell.iter(f"{S}t") if node.text)
            if inline:
                document.parts.append(Part(f"sheet {number}", inline))
    return document


# --- Email ------------------------------------------------------------------

def _load_eml(path: Path) -> Document:
    document = Document()
    message = email.message_from_bytes(path.read_bytes(), policy=email.policy.default)
    if message["subject"]:
        document.parts.append(Part("subject", str(message["subject"])))
    for part in message.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        if part.get_content_type() == "text/plain":
            document.parts.append(Part("body", part.get_content()))
        elif part.get_content_type() == "text/html":
            html = part.get_content()
            document.parts.append(Part("html body", html))
            _add_hidden_html(document, html, "html body, ")
    return document


# --- Entry point ------------------------------------------------------------

LOADERS = {".pdf": _load_pdf, ".docx": _load_docx, ".pptx": _load_pptx, ".xlsx": _load_xlsx, ".eml": _load_eml}


def load(path: Path) -> Document:
    """Read any supported file. Raises an exception if the file cannot be read."""
    suffix = path.suffix.lower()
    if suffix in LOADERS:
        return LOADERS[suffix](path)
    return from_text(path.read_text(encoding="utf-8", errors="replace"), suffix)
