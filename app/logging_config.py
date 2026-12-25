"""Structured logging: one JSON object per line, with repo / PR / delivery id on every line of a review.

Never log webhook bodies, tokens or API keys here: fields are added by explicit `extra={...}` only.
"""
import contextvars
import json
import logging
import os
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator

_context: contextvars.ContextVar[dict] = contextvars.ContextVar("log_context", default={})
_STANDARD = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime", "taskName"}
_HANDLER_FLAG = "_pr_reviewer_handler"


def bind_log_context(**fields) -> None:
    """Attach fields to every later log line in this request/task (e.g. the webhook delivery id)."""
    _context.set({**_context.get(), **fields})


@contextmanager
def log_context(**fields) -> Iterator[None]:
    """Same, but only inside the `with` block."""
    token = _context.set({**_context.get(), **fields})
    try:
        yield
    finally:
        _context.reset(token)


def _extras(record: logging.LogRecord) -> dict:
    explicit = {k: v for k, v in record.__dict__.items() if k not in _STANDARD and not k.startswith("_")}
    return {**getattr(record, "_log_context", {}), **explicit}  # an explicit extra={...} wins over the context


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = {"ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
                "level": record.levelname, "logger": record.name, "message": record.getMessage()}
        for key, value in _extras(record).items():
            data.setdefault(key, value)  # core fields cannot be overwritten by an extra with the same name
        if record.exc_info:
            data["exc_type"] = record.exc_info[0].__name__
            data["exception"] = self.formatException(record.exc_info)
        return json.dumps(data, default=str, ensure_ascii=False)


class TextFormatter(logging.Formatter):
    """For reading logs in a terminal while developing: the usual line, then key=value pairs."""

    def format(self, record: logging.LogRecord) -> str:
        base = super().format(record)
        extras = " ".join(f"{k}={v}" for k, v in _extras(record).items())
        return f"{base} | {extras}" if extras else base


def setup_logging(level: str | None = None, fmt: str | None = None, stream=None) -> None:
    """Configure the root logger. Safe to call twice; removes only the handler it installed itself."""
    level = (level or os.getenv("LOG_LEVEL") or "INFO").upper()
    fmt = (fmt or os.getenv("LOG_FORMAT") or "json").lower()
    root = logging.getLogger()
    for handler in [h for h in root.handlers if getattr(h, _HANDLER_FLAG, False)]:
        root.removeHandler(handler)  # do not touch handlers owned by others (pytest, uvicorn)
    handler = logging.StreamHandler(stream or sys.stderr)
    setattr(handler, _HANDLER_FLAG, True)
    handler.setFormatter(JsonFormatter() if fmt == "json" else
                         TextFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(level if level in logging.getLevelNamesMapping() else "INFO")
    _install_context_in_records()


def _install_context_in_records() -> None:
    """Remember the bound context on every LogRecord at creation time, whatever logger or handler is used.

    It goes into one private attribute, NOT into the record's own fields: logging raises KeyError when
    extra={"pr": ...} collides with an existing field, and a log call must never crash a review.
    """
    current = logging.getLogRecordFactory()
    if getattr(current, "_with_context", False):
        return

    def factory(*args, **kwargs):
        record = current(*args, **kwargs)
        record._log_context = dict(_context.get())
        return record

    factory._with_context = True
    logging.setLogRecordFactory(factory)
