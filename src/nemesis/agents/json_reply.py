"""Read a JSON object from a model reply that may wrap it in prose."""

from __future__ import annotations

import json


def extract_json_object(raw: str) -> dict | None:
    """Return the first/outer JSON object in ``raw``, or None if there is none."""
    if not isinstance(raw, str):
        return None
    start, end = raw.find("{"), raw.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        data = json.loads(raw[start : end + 1])
    except (json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None
