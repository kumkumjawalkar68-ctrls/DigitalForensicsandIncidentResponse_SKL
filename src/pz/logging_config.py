"""JSON lines logging into the case directory."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path


class JsonLineFormatter(logging.Formatter):
    """One JSON object per line, without evidence bytes or command lines."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage().replace("\n", "\\n"),
        }
        case_id = getattr(record, "case_id", None)
        if case_id:
            payload["case_id"] = case_id
        if record.exc_info:
            payload["error"] = self.formatException(record.exc_info).replace("\n", "\\n")
        return json.dumps(payload, ensure_ascii=True)


def configure_case_logging(case_dir: Path) -> logging.Logger:
    """Attach a single file handler for this case. Safe to call again."""

    logger = logging.getLogger("pz")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)

    log_path = case_dir / "logs" / "pz.jsonl"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(log_path, encoding="utf-8")
    handler.setFormatter(JsonLineFormatter())
    logger.addHandler(handler)
    return logger


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
