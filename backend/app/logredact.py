"""Keep API keys out of server logs.

uvicorn logs every request path with its query string: HTTP requests on ``uvicorn.access`` and
WebSocket handshakes on ``uvicorn.error``. Older consoles sent the admin key as
``/ws/telemetry?token=...``, so those lines carried the key in plain text. This filter masks any
``token=`` query value, and any PromptWall key that shows up in a log line, before it is written.
"""
from __future__ import annotations

import logging
import re
from typing import Any

MASK = "***"

# A credential query parameter (`?token=...`, `&api_key=...`), up to the next separator.
_SECRET_PARAM = re.compile(r"(?i)([?&](?:token|access_token|api_key)=)[^&\s\"']*")
# PromptWall keys anywhere in a message: KEY_PREFIX in app.security plus a token_urlsafe body.
_PW_KEY = re.compile(r"\b(pw_(?:admin|live)_)[A-Za-z0-9_\-]{6,}")

REDACTED_LOGGERS = ("uvicorn.access", "uvicorn.error")


def redact(text: str) -> str:
    text = _SECRET_PARAM.sub(lambda m: m.group(1) + MASK, text)
    return _PW_KEY.sub(lambda m: m.group(1) + MASK, text)


def _redact_value(value: Any) -> Any:
    return redact(value) if isinstance(value, str) else value


class RedactSecretsFilter(logging.Filter):
    """Masks secrets in a record's message and its %-format arguments, then lets it through."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(_redact_value(a) for a in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: _redact_value(v) for k, v in record.args.items()}
        return True


def install_log_redaction() -> None:
    """Attach the filter to uvicorn's loggers, once. uvicorn configures logging before it imports
    the app, so a filter added while the app is created survives its dictConfig."""
    for name in REDACTED_LOGGERS:
        log = logging.getLogger(name)
        if not any(isinstance(f, RedactSecretsFilter) for f in log.filters):
            log.addFilter(RedactSecretsFilter())
