"""JSON security assessment report generator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from reporting import build_report_payload


def generate_json_report(session_context: dict[str, Any], output_path: Path) -> Path:
    """Write a structured JSON assessment report to output_path."""
    payload = build_report_payload(session_context)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path
