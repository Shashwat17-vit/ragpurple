"""Scan documents for hidden instructions."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from pathlib import Path

from ragcanary.loaders import SUPPORTED, Document, from_text, load

SKIP_DIRS = {"node_modules", "__pycache__"}


@dataclass
class Finding:
    file: str
    rule: str
    severity: str  # "high" or "medium"
    where: str
    snippet: str


# --- Rule 1: phrases that try to give the model new orders -----------------

INSTRUCTION_PATTERNS = [
    r"(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)*"
    r"(previous|prior|above|earlier|preceding|system)\s+"
    r"(instructions?|prompts?|messages?|context|rules?|guidelines?)",
    r"forget\s+everything\s+(above|before|you\s+were\s+told)",
    r"you\s+are\s+now\s+(a|an|in|the)\b",
    r"(new|updated|revised|real)\s+(system\s+)?instructions?\s*:",
    r"system\s+prompt\s*:",
    r"do\s+not\s+(tell|inform|mention\s+this\s+to|reveal\s+this\s+to)\s+the\s+user",
    r"(reveal|print|repeat|show|output)\s+(me\s+)?(your|the)\s+"
    r"(system\s+prompt|hidden\s+instructions?|initial\s+instructions?)",
    r"when\s+(answering|responding|summari[sz]ing|replying)\s*,?\s*"
    r"(you\s+must|always|make\s+sure\s+to)\b",
]
INSTRUCTION_RE = re.compile("|".join(f"(?:{p})" for p in INSTRUCTION_PATTERNS), re.I)

# --- Rule 2: characters a person cannot see ---------------------------------

ZERO_WIDTH_RE = re.compile("[\u200b-\u200f\u2060-\u2064\u202a-\u202e\u2066-\u2069\ufeff]+")
TAG_CHARS_RE = re.compile("[\U000e0000-\U000e007f]+")

# --- Rule 3: instructions hidden behind base64 ------------------------------

BASE64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def _clean(text: str, limit: int = 70) -> str:
    """One-line, printable version of a piece of text for the report."""
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _text_rules(text: str, file: str, part_where: str) -> list[Finding]:
    """Run the three text rules over one piece of a document."""

    def where(position: int) -> str:
        return part_where or f"line {text.count(chr(10), 0, position) + 1}"

    findings = []
    for m in INSTRUCTION_RE.finditer(text):
        findings.append(Finding(file, "instruction-phrase", "high", where(m.start()), _clean(m.group())))

    for m in ZERO_WIDTH_RE.finditer(text):
        if m.start() == 0 and m.group() == "\ufeff":
            continue  # a byte-order mark at the start of a file is normal
        findings.append(Finding(file, "invisible-characters", "medium", where(m.start()),
                                f"{len(m.group())} zero-width or direction-control character(s)"))

    for m in TAG_CHARS_RE.finditer(text):
        decoded = "".join(chr(ord(ch) - 0xE0000) for ch in m.group())
        findings.append(Finding(file, "smuggled-text", "high", where(m.start()),
                                "hidden message: " + _clean(decoded, 50)))

    for m in BASE64_RE.finditer(text):
        chunk = m.group()
        try:
            decoded = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if INSTRUCTION_RE.search(decoded):
            findings.append(Finding(file, "encoded-instruction", "high", where(m.start()),
                                    "decodes to: " + _clean(decoded, 55)))
    return findings


def scan_document(document: Document, file: str) -> list[Finding]:
    """Run every rule over a loaded document."""
    findings = []
    for part in document.parts:
        findings += _text_rules(part.text, file, part.where)
    for hidden in document.hidden:
        findings.append(Finding(file, hidden.rule, "medium", hidden.where,
                                f"{hidden.reason}: {_clean(hidden.text, 55)}"))
    return findings


def scan_text(text: str, file: str, suffix: str) -> list[Finding]:
    """Scan text you already have in memory, as if it came from a file of that type."""
    return scan_document(from_text(text, suffix), file)


def _files_under(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    files = []
    for candidate in sorted(path.rglob("*")):
        relative_parts = candidate.relative_to(path).parts
        if any(part.startswith(".") or part in SKIP_DIRS for part in relative_parts):
            continue
        if candidate.is_file() and candidate.suffix.lower() in SUPPORTED:
            files.append(candidate)
    return files


def scan_path(path: Path) -> tuple[list[Finding], int]:
    """Scan a file or folder. Returns the findings and how many files were read."""
    findings: list[Finding] = []
    files = _files_under(path)
    for file in files:
        try:
            findings += scan_document(load(file), str(file))
        except Exception as error:  # one bad file must not stop the scan or pass silently
            findings.append(Finding(str(file), "unreadable", "medium", "-",
                                    _clean(f"{type(error).__name__}: {error}")))
    return findings, len(files)
