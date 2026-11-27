"""Structured logging for offline DFIR workflows.

Logs use INFO / WARNING / ERROR / DEBUG. Messages must not embed raw evidence
bytes, full command lines with secrets, or unnecessary file contents.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b(\s*[:=]\s*|\s+)\S+"
)
_LONG_HEX = re.compile(r"\b[a-fA-F0-9]{64,}\b")


class JsonLineFormatter(logging.Formatter):
    """Emit one JSON object per log line without embedding evidence contents."""

    def format(self, record: logging.LogRecord) -> str:
        message = _redact(record.getMessage()).replace("\n", "\\n")
        payload: dict[str, object] = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": message,
        }
        module = getattr(record, "module_name", None)
        if module:
            payload["module"] = module
        case_id = getattr(record, "case_id", None)
        if case_id:
            payload["case_id"] = case_id
        if record.exc_info:
            payload["error"] = _redact(
                self.formatException(record.exc_info)
            ).replace("\n", "\\n")
        return json.dumps(payload, ensure_ascii=True)


def configure_module_logging(
    log_dir: Path,
    *,
    name: str = "dfir",
    level: int = logging.INFO,
) -> logging.Logger:
    """Attach a JSONL file handler under ``log_dir`` for module diagnostics.

    Args:
        log_dir: Directory that will receive ``dfir.jsonl``.
        name: Logger name.
        level: One of logging.DEBUG, INFO, WARNING, ERROR.

    Returns:
        Configured logger instance.
    """

    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False
    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)

    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "dfir.jsonl"
    handler = logging.FileHandler(log_path, encoding="utf-8")
    handler.setLevel(level)
    handler.setFormatter(JsonLineFormatter())
    logger.addHandler(handler)
    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a named logger suitable for INFO/WARNING/ERROR/DEBUG use."""

    logger = logging.getLogger(name)
    if not logger.handlers and not logging.getLogger("dfir").handlers:
        # Provide a safe default stderr handler at INFO when none configured.
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLineFormatter())
        handler.setLevel(logging.INFO)
        root = logging.getLogger("dfir")
        root.setLevel(logging.INFO)
        root.addHandler(handler)
        root.propagate = False
    return logger


def _redact(text: str) -> str:
    """Strip obvious secrets and truncate very long hex blobs from log text."""

    cleaned = _SECRET_PATTERN.sub(
        lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]",
        text,
    )
    return _LONG_HEX.sub("[HASH]", cleaned)
