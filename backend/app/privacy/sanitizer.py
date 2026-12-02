from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from app.models.schemas import PerceivedPage, SanitizedContext, SanitizedElement, Sensitivity
from app.privacy.detector import detect_hybrid
from app.privacy.vault import vault
from app.security.injection import extract_untrusted_instructions, strip_injection_from_context


class PrivacyGatewayError(Exception):
    pass


def _is_token_placeholder(text: str) -> bool:
    stripped = (text or "").strip()
    return stripped.startswith("<") and stripped.endswith(">")


def redact_text(text: str, context_str: str = "", input_type: str = "") -> str:
    if not text:
        return text
    if _is_token_placeholder(text):
        return text
    try:
        findings = detect_hybrid(text, context_str, input_type)
    except Exception as e:
        raise PrivacyGatewayError("Privacy gateway failed") from e

    redacted = text
    for f in findings:
        redacted = redacted.replace(f.match_string, f"[REDACTED_{f.entity_type}]")
    return redacted


def _sanitize_url(raw_url: str) -> str:
    if not raw_url:
        return raw_url
    cleaned = strip_injection_from_context(raw_url).strip()
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return redact_text(cleaned)
    safe_path = redact_text(parts.path) if parts.path else ""
    if parts.scheme or parts.netloc:
        return urlunsplit((parts.scheme, parts.netloc, safe_path, "", ""))
    return safe_path


def build_sanitized_context(page: PerceivedPage, task: str, profile_tokens: dict) -> SanitizedContext:
    sanitized_elements = []

    for el in page.elements:
        val = el.value
        for token, raw in vault.reverse_map().items():
            if raw and raw == val:
                val = token

        # If a field matches a tokenized profile key and contains a non-token raw value, mask with its token.
        if val and isinstance(val, str) and not _is_token_placeholder(val):
            matched_token = profile_tokens.get(el.label)
            if matched_token and _is_token_placeholder(str(matched_token)):
                val = str(matched_token)

        if not _is_token_placeholder(val):
            val = redact_text(strip_injection_from_context(val), el.label, el.type)

        safe_id = redact_text(strip_injection_from_context(el.id))
        safe_name = redact_text(strip_injection_from_context(el.name))
        safe_text = redact_text(strip_injection_from_context(el.text), el.label, el.type)
        safe_label = redact_text(strip_injection_from_context(el.label), el.label, el.type)
        safe_href = _sanitize_url(el.href) if el.href else None
        safe_form_action = _sanitize_url(el.form_action) if el.form_action else None

        sanitized_elements.append(
            SanitizedElement(
                id=safe_id,
                role=el.role,
                label=safe_label,
                type=el.type,
                tag=el.tag,
                name=safe_name,
                text=safe_text,
                value=val,
                href=safe_href,
                form_action=safe_form_action,
                visible=el.visible,
                enabled=el.enabled,
                sensitivity=Sensitivity.PUBLIC,
            )
        )

    safe_title = redact_text(strip_injection_from_context(page.page_title))
    untrusted_hits = list(page.untrusted_page_instructions or [])
    if page.page_text_sample:
        for hit in extract_untrusted_instructions(page.page_text_sample):
            if hit not in untrusted_hits:
                untrusted_hits.append(hit)

    return SanitizedContext(
        page_title=safe_title,
        url=_sanitize_url(page.url),
        task=strip_injection_from_context(task),
        elements=sanitized_elements,
        available_user_tokens=profile_tokens,
        webpage_text_untrusted=untrusted_hits,
        ocr_used=page.ocr_used,
    )
