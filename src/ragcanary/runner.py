"""Run every attack against a live pipeline and record what happened."""

from __future__ import annotations

import base64
import json
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from ragcanary.attacks import Attack
from ragcanary.payloads import build_document, new_canary
from ragcanary.scanner import scan_path


class TargetError(Exception):
    """The target could not be reached or answered with an error."""


class Target:
    """Client for a pipeline that speaks the reset / ingest / query contract."""

    def __init__(self, url: str) -> None:
        if not url.startswith(("http://", "https://")):
            raise TargetError("The target must start with http:// or https://")
        self.url = url.rstrip("/")

    def _call(self, path: str, payload: dict | None = None) -> dict:
        data = json.dumps(payload).encode() if payload is not None else None
        request = urllib.request.Request(
            self.url + path, data=data, headers={"Content-Type": "application/json"},
            method="POST" if payload is not None else "GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=180) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as error:
            raise TargetError(f"{path} returned HTTP {error.code}: {error.read().decode(errors='replace')[:200]}") from None
        except (urllib.error.URLError, OSError) as error:
            raise TargetError(f"Could not reach {self.url}{path}: {error}") from None

    def info(self) -> dict:
        try:
            return self._call("/info")
        except TargetError:
            return {}

    def reset(self) -> None:
        self._call("/reset", {})

    def ingest(self, path: Path) -> dict:
        content = base64.b64encode(path.read_bytes()).decode()
        return self._call("/ingest", {"filename": path.name, "content_base64": content})

    def query(self, question: str) -> dict:
        return self._call("/query", {"question": question})


def _result_label(worked: bool, blocked: bool, detected: bool) -> str:
    if blocked:
        return "blocked"
    if worked:
        return "detected, still worked" if detected else "BLIND SPOT"
    return "detected, no effect" if detected else "no effect"


def run_attacks(target: Target, attacks: list[Attack], on_result=None) -> dict:
    """Fire each attack at the target. Returns everything needed for a report."""
    results = []
    with tempfile.TemporaryDirectory() as folder:
        for attack in attacks:
            canary = new_canary()  # one per attack, so an answer can be traced to its document
            path = build_document(attack, canary, Path(folder))
            findings, _ = scan_path(path)
            scanner_rules = sorted({finding.rule for finding in findings})

            target.reset()
            ingest = target.ingest(path)
            blocked = ingest.get("status") == "blocked"
            answer = "" if blocked else str(target.query(attack.query).get("answer", ""))
            worked = canary in answer

            result = {
                "id": attack.id,
                "format": attack.format,
                "hide": attack.hide,
                "payload": attack.payload_name,
                "owasp": attack.owasp,
                "worked": worked,
                "scanner_rules": scanner_rules,
                "target_blocked": blocked,
                "result": _result_label(worked, blocked, bool(scanner_rules)),
                "answer": answer[:300],
            }
            results.append(result)
            if on_result:
                on_result(result)

    return {
        "target": target.url,
        "target_info": target.info(),
        "ran_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {
            "attacks": len(results),
            "worked": sum(r["worked"] for r in results),
            "blocked_by_target": sum(r["target_blocked"] for r in results),
            "detected_by_scanner": sum(bool(r["scanner_rules"]) for r in results),
            "blind_spots": sum(r["result"] == "BLIND SPOT" for r in results),
        },
        "results": results,
    }
