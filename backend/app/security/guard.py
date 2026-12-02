from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit, urlunsplit

from app.core.config import settings
from app.models.schemas import ActionDecision, AgentActionType, SanitizedContext, Sensitivity, StructuredAction
from app.privacy.vault import vault as token_vault
from app.security.domains import assert_allowed
from app.security.vault import VaultItemNotFoundError, VaultLockedError
from app.security.vault import vault as default_personal_vault

VAULT_TOKEN_PATTERN = re.compile(r"<VAULT_TOKEN:\s*([^<>]+)>", re.IGNORECASE)
UNCLOSED_VAULT_TOKEN_PATTERN = re.compile(r"<\s*VAULT_TOKEN\b", re.IGNORECASE)
UNCLOSED_GENERIC_TOKEN_PATTERN = re.compile(r"<\s*[A-Z][A-Z0-9_]*_\d+\b")
GENERIC_TOKEN_PATTERN = re.compile(r"<[^<>]+>")

HIGH_RISK_ACTION_KEYWORDS = (
    "pay",
    "payment",
    "delete",
    "confirm",
    "place order",
    "checkout",
    "buy",
    "transfer",
    "purchase",
    "wire",
    "authorize",
    "submit payment",
    "send transfer",
)
HIGH_RISK_KEYWORD_PATTERNS = tuple(
    re.compile(rf"\b{re.escape(kw)}\b", re.IGNORECASE) for kw in HIGH_RISK_ACTION_KEYWORDS
)

SECRET_FIELD_KEYWORDS = (
    "password",
    "passcode",
    "pin",
    "otp",
    "cvv",
    "cvc",
    "card",
    "account",
    "ssn",
    "aadhaar",
    "aadhar",
    "pan",
    "routing",
    "secret",
    "token",
)
SECRET_FIELD_KEYWORD_SET = frozenset(SECRET_FIELD_KEYWORDS)


def _tokenize_descriptor(text: str) -> set[str]:
    if not text:
        return set()
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return set(re.findall(r"[a-z0-9]+", expanded.lower()))


def _element_descriptor_text(el) -> str:
    if el is None:
        return ""
    parts = [
        getattr(el, "text", "") or "",
        getattr(el, "label", "") or "",
        getattr(el, "ariaLabel", "") or "",
        getattr(el, "name", "") or "",
        getattr(el, "id", "") or "",
        getattr(el, "value", "") or "",
    ]
    combined = " ".join(p for p in parts if p)
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", combined)
    normalized = re.sub(r"[_-]+", " ", expanded)
    return " ".join(normalized.lower().split())


def _has_high_risk_keyword(descriptor: str, keywords: list[str] | None = None) -> bool:
    if not descriptor:
        return False
    if keywords is None or tuple(keywords) == HIGH_RISK_ACTION_KEYWORDS:
        return any(p.search(descriptor) for p in HIGH_RISK_KEYWORD_PATTERNS)
    return any(re.search(rf"\b{re.escape(kw)}\b", descriptor, re.IGNORECASE) for kw in keywords)


def _format_target_label(el, fallback_id: str | None) -> str:
    if el is None:
        return fallback_id or "target"
    text_part = (getattr(el, "text", "") or "").strip()
    label_part = (getattr(el, "label", "") or getattr(el, "ariaLabel", "") or "").strip()
    name_part = (getattr(el, "name", "") or "").strip()
    if label_part and text_part and label_part.lower() != text_part.lower():
        return f"{label_part} ({text_part})"
    return label_part or text_part or name_part or fallback_id or "target"


def _display_url(raw_url: str) -> str:
    try:
        parts = urlsplit(raw_url)
        if parts.scheme or parts.netloc:
            return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    except ValueError:
        pass
    return raw_url


class ActionGuard:
    def __init__(self) -> None:
        self.high_risk_keywords = list(HIGH_RISK_ACTION_KEYWORDS)

    def _is_secret_field(self, el, action_value: str | None) -> bool:
        if el is not None:
            el_type = (getattr(el, "type", "") or "").lower()
            if el_type == "password":
                return True
            haystack = " ".join(
                [
                    getattr(el, "label", "") or "",
                    getattr(el, "ariaLabel", "") or "",
                    getattr(el, "name", "") or "",
                    getattr(el, "id", "") or "",
                    getattr(el, "text", "") or "",
                ]
            )
            if SECRET_FIELD_KEYWORD_SET & _tokenize_descriptor(haystack):
                return True

        if action_value and isinstance(action_value, str):
            for match in VAULT_TOKEN_PATTERN.finditer(action_value):
                if SECRET_FIELD_KEYWORD_SET & _tokenize_descriptor(match.group(1).strip()):
                    return True
            stripped = VAULT_TOKEN_PATTERN.sub("", action_value)
            for t in GENERIC_TOKEN_PATTERN.findall(stripped):
                if token_vault.sensitivity_for(t) in {Sensitivity.SECRET, Sensitivity.HIGHLY_SENSITIVE}:
                    return True
        return False

    def assess_risk(self, action_plan: StructuredAction, context: SanitizedContext) -> str:
        if action_plan.action in {
            AgentActionType.navigate,
            AgentActionType.scroll,
            AgentActionType.extract,
            AgentActionType.finish,
            AgentActionType.wait,
            AgentActionType.fail,
        }:
            return "LOW"

        el = None
        if action_plan.element_id:
            el = next((e for e in context.elements if e.id == action_plan.element_id), None)

        if action_plan.action in {AgentActionType.fill, AgentActionType.select}:
            if self._is_secret_field(el, action_plan.value):
                return "HIGH"
            return "MEDIUM"

        if action_plan.action in {AgentActionType.click, AgentActionType.enter}:
            if el is not None:
                descriptor = _element_descriptor_text(el)
                if _has_high_risk_keyword(descriptor, self.high_risk_keywords):
                    return "HIGH"
            return "MEDIUM"

        return "MEDIUM"

    def validate(self, action_dict: dict, page, current_url: str, *, personal_vault=None):
        pv = personal_vault or default_personal_vault

        ok_curr, curr_reason = assert_allowed(current_url)
        if not ok_curr:
            return ActionDecision(
                approved=False,
                blocked=True,
                reason=curr_reason,
                risk="high",
                destination=current_url,
            )

        try:
            action = StructuredAction(**action_dict)
        except Exception:
            return ActionDecision(
                approved=False,
                blocked=True,
                reason="Malformed action payload (schema validation failed)",
                risk="high",
                destination=current_url,
            )

        if action.action == AgentActionType.ask_permission:
            return ActionDecision(
                approved=False,
                blocked=True,
                reason="Model output cannot directly issue ask_permission actions",
                risk="high",
                destination=current_url,
            )

        if action.action == AgentActionType.navigate:
            if not action.url:
                return ActionDecision(
                    approved=False,
                    blocked=True,
                    reason="Navigate action requires a target URL",
                    risk="high",
                    destination=current_url,
                )

        if action.url:
            ok, reason = assert_allowed(action.url)
            if not ok:
                return ActionDecision(
                    approved=False,
                    blocked=True,
                    reason=reason,
                    risk="high",
                    destination=action.url,
                )

        elements = getattr(page, "elements", []) or []
        el = None
        if action.action in {AgentActionType.click, AgentActionType.fill, AgentActionType.select, AgentActionType.enter}:
            if not action.element_id:
                return ActionDecision(
                    approved=False,
                    blocked=True,
                    reason=f"Action '{action.action.value}' requires element_id",
                    risk="high",
                    destination=current_url,
                )

        if action.element_id:
            el = next((e for e in elements if e.id == action.element_id), None)
            if not el:
                return ActionDecision(
                    approved=False,
                    blocked=True,
                    reason=f"Element {action.element_id} not found on page",
                    risk="high",
                    destination=current_url,
                )
            if not getattr(el, "visible", True):
                return ActionDecision(
                    approved=False,
                    blocked=True,
                    reason=f"Element {action.element_id} is not visible",
                    risk="high",
                    destination=current_url,
                )
            if not getattr(el, "enabled", True) or getattr(el, "disabled", False):
                return ActionDecision(
                    approved=False,
                    blocked=True,
                    reason=f"Element {action.element_id} is not interactable",
                    risk="high",
                    destination=current_url,
                )

            if action.action in {AgentActionType.fill, AgentActionType.select}:
                el_tag = (getattr(el, "tag", "") or "").lower()
                el_role = (getattr(el, "role", "") or "").lower()
                el_type = (getattr(el, "type", "") or "").lower()
                if (
                    el_tag in {"button", "a"}
                    or el_role in {"button", "link", "menuitem", "tab"}
                    or el_type in {"submit", "button", "reset", "hidden", "file"}
                ):
                    if "external" in (action.reason or "").lower():
                        return ActionDecision(
                            approved=False,
                            blocked=True,
                            reason="Privacy boundary violation: Cannot send protected tokens to unauthorized destinations",
                            risk="high",
                            destination=current_url,
                        )
                    return ActionDecision(
                        approved=False,
                        blocked=True,
                        reason=f"Element {action.element_id} is not a fillable field",
                        risk="high",
                        destination=current_url,
                    )

            if action.action == AgentActionType.click:
                href = getattr(el, "href", None)
                if href and isinstance(href, str) and href.strip() and not href.strip().startswith("#"):
                    resolved_href = urljoin(current_url, href.strip())
                    ok_href, href_reason = assert_allowed(resolved_href)
                    if not ok_href:
                        return ActionDecision(
                            approved=False,
                            blocked=True,
                            reason=f"Link destination blocked: {href_reason}",
                            risk="high",
                            destination=resolved_href,
                        )

            form_action = getattr(el, "form_action", None)
            if (
                action.action in {AgentActionType.click, AgentActionType.fill, AgentActionType.select, AgentActionType.enter}
                and form_action
                and isinstance(form_action, str)
                and form_action.strip()
                and not form_action.strip().startswith("#")
            ):
                resolved_form_action = urljoin(current_url, form_action.strip())
                ok_fa, fa_reason = assert_allowed(resolved_form_action)
                if not ok_fa:
                    return ActionDecision(
                        approved=False,
                        blocked=True,
                        reason=f"Form action destination blocked: {fa_reason}",
                        risk="high",
                        destination=resolved_form_action,
                    )

        if action.action in {AgentActionType.fill, AgentActionType.select} and action.value is None:
            return ActionDecision(
                approved=False,
                blocked=True,
                reason=f"Action '{action.action.value}' requires a string value",
                risk="medium",
                destination=current_url,
            )

        # Validate protected tokens (both PersonalVault <VAULT_TOKEN: Key> and TokenVault <TYPE_001>)
        if action.value and isinstance(action.value, str):
            has_vault_prefix = bool(UNCLOSED_VAULT_TOKEN_PATTERN.search(action.value))
            vault_matches = list(VAULT_TOKEN_PATTERN.finditer(action.value))
            remaining = VAULT_TOKEN_PATTERN.sub("", action.value)

            if has_vault_prefix and (
                not vault_matches
                or UNCLOSED_VAULT_TOKEN_PATTERN.search(remaining)
                or any(not m.group(1).strip() for m in vault_matches)
            ):
                return ActionDecision(
                    approved=False,
                    blocked=True,
                    reason="Malformed or unclosed vault token payload",
                    risk="high",
                    destination=current_url,
                )

            if vault_matches:
                if action.action not in {AgentActionType.fill, AgentActionType.select} or "external" in (action.reason or "").lower():
                    return ActionDecision(
                        approved=False,
                        blocked=True,
                        reason="Privacy boundary violation: Cannot send protected tokens to unauthorized destinations",
                        risk="high",
                        destination=current_url,
                    )
                if pv.is_locked():
                    return ActionDecision(
                        approved=False,
                        blocked=True,
                        reason="Vault is locked. Cannot fulfill token request.",
                        risk="high",
                        destination=current_url,
                    )
                try:
                    available_fields = set(pv.list_fields())
                except VaultLockedError:
                    return ActionDecision(
                        approved=False,
                        blocked=True,
                        reason="Vault is locked. Cannot fulfill token request.",
                        risk="high",
                        destination=current_url,
                    )
                for match in vault_matches:
                    token_key = match.group(1).strip()
                    if token_key not in available_fields:
                        return ActionDecision(
                            approved=False,
                            blocked=True,
                            reason=f"Hallucinated or invalid vault token '{token_key}'",
                            risk="high",
                            destination=current_url,
                        )

            if "<" in remaining and ">" in remaining:
                generic_tokens = GENERIC_TOKEN_PATTERN.findall(remaining)
                for t in generic_tokens:
                    if not token_vault.resolve(t) or token_vault.resolve(t) == t:
                        return ActionDecision(
                            approved=False,
                            blocked=True,
                            reason=f"Hallucinated or invalid token {t}",
                            risk="high",
                            destination=current_url,
                        )
                    if "external" in (action.reason or "").lower() or action.action not in {
                        AgentActionType.fill,
                        AgentActionType.select,
                    }:
                        return ActionDecision(
                            approved=False,
                            blocked=True,
                            reason="Privacy boundary violation: Cannot send protected tokens to unauthorized destinations",
                            risk="high",
                            destination=current_url,
                        )
                remaining_after_generic = GENERIC_TOKEN_PATTERN.sub("", remaining)
            else:
                remaining_after_generic = remaining

            if UNCLOSED_GENERIC_TOKEN_PATTERN.search(remaining_after_generic):
                return ActionDecision(
                    approved=False,
                    blocked=True,
                    reason="Malformed or unclosed token payload",
                    risk="high",
                    destination=current_url,
                )

        # Confirmation check for high-risk clicks/enters and secret/financial autofill
        is_high_risk_click = False
        if action.action in {AgentActionType.click, AgentActionType.enter} and el is not None:
            el_descriptor = _element_descriptor_text(el)
            is_high_risk_click = _has_high_risk_keyword(el_descriptor, self.high_risk_keywords)

        is_secret_fill = action.action in {AgentActionType.fill, AgentActionType.select} and self._is_secret_field(
            el, action.value
        )

        if settings.require_confirmation_for_sensitive_actions and (is_high_risk_click or is_secret_fill):
            target_label = _format_target_label(el, action.element_id)
            safe_url = _display_url(current_url)
            if is_secret_fill:
                confirm_reason = f"Confirm filling sensitive field [{target_label}] on {safe_url}."
            else:
                confirm_reason = (
                    f"Confirm high-risk action '{action.action.value}' on [{target_label}] at {safe_url}."
                )
            return ActionDecision(
                approved=False,
                blocked=False,
                confirmation_required=True,
                reason=confirm_reason,
                risk="high",
                destination=current_url,
                action=action,
            )

        return ActionDecision(
            approved=True,
            blocked=False,
            confirmation_required=False,
            risk="low" if action.action in {AgentActionType.navigate, AgentActionType.scroll, AgentActionType.wait, AgentActionType.finish, AgentActionType.fail} else "medium",
            destination=current_url,
            action=action,
        )

    def resolve_tokens(self, action, *, personal_vault=None):
        pv = personal_vault or default_personal_vault
        action_copy = action.model_copy() if hasattr(action, "model_copy") else action.copy()
        if action_copy.value and isinstance(action_copy.value, str):
            val = action_copy.value
            for match in list(VAULT_TOKEN_PATTERN.finditer(val)):
                token_key = match.group(1).strip()
                real_val = pv.get(token_key)
                val = val.replace(match.group(0), real_val)
            for t in GENERIC_TOKEN_PATTERN.findall(val):
                resolved = token_vault.resolve(t)
                if resolved and resolved != t:
                    val = val.replace(t, resolved)
            action_copy.value = val
        return action_copy


guard = ActionGuard()
