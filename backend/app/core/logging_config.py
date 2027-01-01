"""Structured logging configuration with secret redaction."""

from __future__ import annotations

import json
import logging


class EventFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps(
            dict(
                timestamp=self.formatTime(record),
                level=record.levelname,
                logger=record.name,
                message=record.getMessage(),
                **getattr(record, "fields", {}),
            ),
            default=str,
        )


import sys

from app.core.config import get_settings
from app.core.security import SecretRedactingFilter


def configure_logging() -> None:
    """Configure root logger with secret redaction filter."""
    settings = get_settings()
    level = getattr(logging, settings.log_level.upper(), logging.INFO)

    extra_secrets = [
        s
        for s in (
            settings.groq_api_key,
            settings.gemini_api_key,
            settings.openai_api_key,
            settings.github_token,
            settings.github_client_secret,
            settings.session_secret,
        )
        if s
    ]
    redactor = SecretRedactingFilter(extra_secrets=extra_secrets)

    handler = logging.StreamHandler(sys.stderr)
    handler.setLevel(level)
    handler.setFormatter(EventFormatter())
    handler.addFilter(redactor)

    root = logging.getLogger()
    root.setLevel(level)
    root.handlers.clear()
    root.addHandler(handler)
    root.addFilter(redactor)

    # Reduce noisy HTTP library logging
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
