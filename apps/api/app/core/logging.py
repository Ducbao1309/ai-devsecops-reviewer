"""Structured JSON logging with pr_id / delivery_id trace context for Grafana Loki."""

import json
import logging
from contextvars import ContextVar, Token
from datetime import UTC, datetime

log_trace_ctx: ContextVar[dict[str, str] | None] = ContextVar("log_trace_ctx", default=None)


def bind_log_context(**fields: str) -> Token[dict[str, str] | None]:
    """Bind request/worker correlation metadata (pr_id, delivery_id, scan_id) into log context."""
    current = dict(log_trace_ctx.get() or {})
    for key, val in fields.items():
        if val:
            current[key] = str(val)
    return log_trace_ctx.set(current)


def reset_log_context(token: Token[dict[str, str] | None]) -> None:
    """Restore previous correlation context cleanly after task completion."""
    log_trace_ctx.reset(token)


class JsonLogFormatter(logging.Formatter):
    """Format log records as single-line JSON for Grafana Loki parsing."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "service": "devsecops-reviewer",
            "logger": record.name,
            "message": record.getMessage(),
        }
        trace = log_trace_ctx.get()
        if trace:
            payload.update(trace)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def configure_structured_logging(level: int = logging.INFO) -> None:
    """Attach JSON formatter to the root application logger."""
    root = logging.getLogger("app")
    root.setLevel(level)
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        root.addHandler(handler)
    root.propagate = False
