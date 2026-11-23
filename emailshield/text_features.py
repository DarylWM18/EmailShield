"""Stable, safe content preprocessing for locally saved development models.

Defined in a normal module so locally trained scikit-learn pipelines can be
loaded later in the browser app. Never load third-party joblib files.
"""
from __future__ import annotations

MAX_INPUT_CHARS = 8_000


def clip_text(value: str) -> str:
    return str(value or '')[:MAX_INPUT_CHARS].lower()
