"""Logging setup shared by the whole service.

Logs go to stdout/stderr, which is what CloudWatch (Lambda) and local runs
capture. Passwords, tokens and the signing key must never be logged; emails are
masked with `mask_email`.
"""

from __future__ import annotations

import logging
import sys

from . import config

_FORMAT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"


def configure_logging() -> None:
    """Set the root log level and make sure a handler exists.

    The Lambda runtime pre-installs a root handler, so `basicConfig` alone would
    be a no-op there and leave the level at WARNING. Setting the level on the
    root logger explicitly covers both Lambda and local runs.
    """
    level = getattr(logging, config.LOG_LEVEL.upper(), logging.INFO)
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(level=level, format=_FORMAT, stream=sys.stdout)
    root.setLevel(level)
    logging.getLogger("auth_service").setLevel(level)


def mask_email(email: str | None) -> str:
    """j***@example.com — enough to correlate log lines without storing PII."""
    if not email or "@" not in email:
        return "<invalid>"
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain}"
