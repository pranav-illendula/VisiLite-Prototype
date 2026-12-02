from __future__ import annotations

import hmac
import os
import secrets
import sys
from typing import Optional

from fastapi import Header, HTTPException

from app.core.config import settings

_EPHEMERAL_TOKEN: Optional[str] = None


def get_api_token() -> str:
    """Return configured local API token or generate an ephemeral per-process token."""
    global _EPHEMERAL_TOKEN
    configured = (settings.visilite_api_token or "").strip()
    if configured:
        return configured
    if _EPHEMERAL_TOKEN is None:
        _EPHEMERAL_TOKEN = secrets.token_urlsafe(32)
        if not os.getenv("PYTEST_CURRENT_TEST"):
            print(
                f"[VisiLite] VISILITE_API_TOKEN is not set. Generated ephemeral local API token: {_EPHEMERAL_TOKEN}",
                file=sys.stderr,
            )
    return _EPHEMERAL_TOKEN


def require_api_token(
    x_visilite_token: Optional[str] = Header(default=None, alias="X-VisiLite-Token"),
) -> str:
    expected = get_api_token()
    provided = (x_visilite_token or "").strip()
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Unauthorized: missing or invalid local API token.")
    return provided
