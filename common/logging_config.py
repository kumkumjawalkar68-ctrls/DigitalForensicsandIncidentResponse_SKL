"""Structured JSON-line logging for offline DFIR workflows."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path


class JsonLineFormatter(logging.Formatter):
    """Emit one JSON object per log line without embedding evidence bytes."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage().replace("\n", "\\n"),
        }
        module = getattr(record, "module_name", None)
        if module:
            payload["module"] = module
        if record.exc_info:
            payload["error"] = self.formatException(record.exc_info).replace("\n", "\\n")
        return json.dumps(payload, ensure_ascii=True)


def configure_module_logging(log_dir: Path, *, name: str = "dfir") -> logging.Logger:
    """Attach a JSONL file handler under ``log_dir`` for module diagnostics.

    Args:
        log_dir: Directory that will receive ``dfir.jsonl``.
        name: Logger name.

    Returns:
        Configured logger instance.
    """

    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)

    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "dfir.jsonl"
    handler = logging.FileHandler(log_path, encoding="utf-8")
    handler.setFormatter(JsonLineFormatter())
    logger.addHandler(handler)
    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a named child logger under the DFIR logging tree."""

    return logging.getLogger(name)
