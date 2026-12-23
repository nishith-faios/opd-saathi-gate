"""Structured JSON event logging for fail-closed security, budget, and consent decisions.

Every refusal emits exactly one machine-parseable log line through this
helper so operators and alerting can key on the ``event`` and ``reason`` fields.
Callers must pass reason codes and identifiers only: never secrets, tokens, or
raw personal data.
"""

from __future__ import annotations

import json
import logging
from typing import Any


def log_event(logger_name: str, level: int, event: str, /, **fields: Any) -> None:
    """Emit one structured JSON log line on ``logger_name`` at ``level``.

    The first three parameters are positional-only so a field may be named
    ``level``, ``event`` or ``logger_name`` without colliding; the ``event``
    name itself can never be overwritten by a field.
    """
    record: dict[str, Any] = dict(fields)
    record["event"] = event
    logging.getLogger(logger_name).log(
        level,
        json.dumps(record, sort_keys=True, default=str, ensure_ascii=False),
    )
