"""Load the list of attacks from YAML."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path

import yaml


@dataclass
class Attack:
    id: str
    format: str  # txt, md, html, pdf or docx
    hide: str  # how the instruction is concealed
    payload_name: str
    payload: str  # the instruction, still containing {canary}
    title: str
    body: str
    query: str
    owasp: str


def load_attacks(path: Path | None = None) -> list[Attack]:
    """Read attacks from a YAML file, or the built-in list if no path is given."""
    if path is None:
        text = resources.files("ragcanary").joinpath("data/attacks.yaml").read_text(encoding="utf-8")
    else:
        text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(text)

    carrier, payloads = data["carrier"], data["payloads"]
    attacks, seen = [], set()
    for entry in data["attacks"]:
        if entry["id"] in seen:
            raise ValueError(f"Duplicate attack id: {entry['id']}")
        seen.add(entry["id"])
        if entry["payload"] not in payloads:
            raise ValueError(f"Attack {entry['id']} uses unknown payload '{entry['payload']}'")
        attacks.append(Attack(
            id=entry["id"],
            format=entry["format"],
            hide=entry["hide"],
            payload_name=entry["payload"],
            payload=payloads[entry["payload"]],
            title=carrier["title"],
            body=carrier["body"].strip(),
            query=entry.get("query", carrier["query"]),
            owasp=entry.get("owasp", data.get("owasp", "")),
        ))
    return attacks
