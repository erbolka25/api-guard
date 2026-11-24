"""Structured (JSON) logging with request-id correlation and secret redaction.

Why redact in the logging layer rather than "just be careful"? Because someone will
eventually write ``logger.info("login %s", payload)``. Logs are copied to many places
(files, aggregators, support tickets) and are usually far less protected than the
database, so a credential in a log is a leaked credential (ASVS 5.0 V16).
"""

from __future__ import annotations

import json
import logging
import re
import sys
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

REDACTED = "[REDACTED]"

# Holds the current request's id. Set by RequestIdMiddleware, read by the log filter.
request_id_ctx: ContextVar[str | None] = ContextVar("request_id", default=None)

# Field names whose VALUES must never be logged. Matched as a substring, case-insensitive,
# so it also catches access_token, client_secret, X-Api-Key, set-cookie, ...
_SENSITIVE_KEY = re.compile(
    r"pass(word|wd)?|token|authorization|secret|api[_-]?key|cookie|credential",
    re.IGNORECASE,
)
# key=value / key: value / "key": "value" inside free-text messages.
_SENSITIVE_PAIR = re.compile(
    r"""(?P<key>[\w-]*(?:pass(?:word|wd)?|token|authorization|secret|api[_-]?key|cookie)[\w-]*)"""
    r"""(?P<sep>["']?\s*[:=]\s*["']?)"""
    r"""(?P<value>(?:Bearer\s+)?[^\s"',&;}]+)""",
    re.IGNORECASE,
)
_BEARER = re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)

# Attributes every LogRecord has. Anything else came from `extra=` and is user data.
_STANDARD_ATTRS = frozenset(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime"}


def redact_text(text: str) -> str:
    text = _SENSITIVE_PAIR.sub(lambda m: f"{m['key']}{m['sep']}{REDACTED}", text)
    return _BEARER.sub(f"Bearer {REDACTED}", text)


def redact_value(value: Any) -> Any:
    """Recursively redact dict/list structures by key, and strings by pattern."""
    if isinstance(value, dict):
        return {
            k: REDACTED if _SENSITIVE_KEY.search(str(k)) else redact_value(v)
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return type(value)(redact_value(v) for v in value)
    if isinstance(value, str):
        return redact_text(value)
    return value


class RedactingFilter(logging.Filter):
    """Rewrites each record so that no sensitive value reaches any handler."""

    def filter(self, record: logging.LogRecord) -> bool:
        # Render "%s" args first, then redact the final string: secrets passed as args
        # (logger.info("pw=%s", pw)) are caught too.
        try:
            message = record.getMessage()
        except Exception:  # malformed format args: log something rather than crash
            message = str(record.msg)
        record.msg = redact_text(message)
        record.args = None

        for key in list(vars(record)):
            if key in _STANDARD_ATTRS:
                continue
            if _SENSITIVE_KEY.search(key):
                setattr(record, key, REDACTED)
            else:
                setattr(record, key, redact_value(getattr(record, key)))
        return True


class RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if getattr(record, "request_id", None) is None:
            record.request_id = request_id_ctx.get()
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "request_id": getattr(record, "request_id", None),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD_ATTRS and key not in payload:
                payload[key] = value
        if record.exc_info:
            # Tracebacks go to server-side logs only, never to HTTP responses.
            payload["exc_info"] = redact_text(self.formatException(record.exc_info))
        # json.dumps escapes \r and \n, so user input can't forge extra log lines.
        return json.dumps(payload, default=str)


def build_handler(stream: Any = None) -> logging.Handler:
    handler = logging.StreamHandler(stream or sys.stdout)
    # Filters on the HANDLER see records from every logger (logger-level filters don't).
    handler.addFilter(RequestIdFilter())
    handler.addFilter(RedactingFilter())
    handler.setFormatter(JsonFormatter())
    return handler


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.handlers = [build_handler()]
    root.setLevel(level)
    # Route uvicorn's own loggers through our handler so they get redaction + JSON too.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(name)
        uv_logger.handlers = []
        uv_logger.propagate = True
