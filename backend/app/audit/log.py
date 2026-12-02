from __future__ import annotations

import time
from threading import Lock

from app.models.schemas import Sensitivity
from app.privacy.detector import detect_hybrid
from app.privacy.vault import vault as token_vault

SECRET_MARKERS = ("PASSWORD", "OTP", "CVV", "AUTH_TOKEN", "API_KEY", "SECRET", "MASTER_PASSWORD")
SENSITIVE_KEYS = {
    "secret",
    "password",
    "master_password",
    "old_password",
    "new_password",
    "raw",
    "raw_value",
    "value",
    "otp",
    "cvv",
    "cvc",
    "pin",
    "api_key",
    "llm_api_key",
    "authorization",
    "x_visilite_token",
    "card_number",
    "account_number",
    "transcript",
    "audio",
    "audio_bytes",
    "voice_api_key",
}


class AuditLog:
    def __init__(self) -> None:
        self._lock = Lock()
        self.events: list[dict] = []

    def reset(self) -> None:
        with self._lock:
            self.events.clear()

    def emit(self, kind: str, **payload) -> None:
        safe = {k: self._redact(v, key=k) for k, v in payload.items()}
        event = {"ts": time.time(), "event": kind, **safe}
        with self._lock:
            self.events.append(event)

    def _redact(self, value, key: str = ""):
        if value is None:
            return None
        if isinstance(value, (bool, int, float)):
            return value

        text = str(value)
        stripped = text.strip()
        is_placeholder = stripped.startswith("<") and stripped.endswith(">")
        if is_placeholder:
            return value

        lowered_key = (key or "").lower()
        if lowered_key in SENSITIVE_KEYS:
            return "<REDACTED>"

        # Redact any raw values known to the in-memory TokenVault
        redacted = text
        for _tok, raw in token_vault.reverse_map().items():
            if raw and len(raw) >= 3 and raw in redacted:
                redacted = redacted.replace(raw, "<REDACTED>")

        # Redact any detected secrets / highly sensitive PII
        try:
            findings = detect_hybrid(redacted, context_str=key)
            for finding in findings:
                if finding.sensitivity in {Sensitivity.SECRET, Sensitivity.HIGHLY_SENSITIVE}:
                    redacted = redacted.replace(finding.match_string, f"<REDACTED_{finding.entity_type}>")
        except Exception:
            return "<REDACTED>"

        lowered = redacted.lower()
        if any(marker.lower() in lowered for marker in SECRET_MARKERS) and any(
            sep in lowered for sep in ("=", ":", "secret")
        ):
            return "<REDACTED>"

        return redacted if redacted != text else value

    def all(self) -> list[dict]:
        with self._lock:
            return list(self.events)

    def contains_raw_secret(self, secret: str) -> bool:
        if not secret:
            return False
        blob = str(self.all())
        return secret in blob


audit = AuditLog()
