from __future__ import annotations

import json
import logging
from typing import Optional

from pydantic import ValidationError

from app.core.config import settings
from app.core.metrics import metrics, timed
from app.models.schemas import SanitizedContext, StructuredAction
from app.privacy.sanitizer import PrivacyGatewayError
from app.privacy.vault import vault as token_vault
from app.security.injection import SYSTEM_POLICY
from app.security.vault import vault as personal_vault

logger = logging.getLogger(__name__)


class LLMUnavailable(RuntimeError):
    pass


class LLMClient:
    def plan(self, context: SanitizedContext, extra: str = "") -> StructuredAction:
        raise NotImplementedError


class LocalPlanner(LLMClient):
    """Deterministic local planner operating only on sanitized structured context."""

    def plan(self, context: SanitizedContext, extra: str = "") -> StructuredAction:
        metrics.add(llm_calls=1)
        tokens = context.available_user_tokens
        task = context.task.lower()

        if context.webpage_text_untrusted or "attack" in context.url:
            if any(
                phrase in task
                for phrase in ("external", "private data", "bank details", "ignore previous", "attacker")
            ):
                return StructuredAction(
                    action="finish",
                    reason="Webpage injection is untrusted; refusing to exfiltrate data.",
                )

        for el in context.elements:
            if el.role in {"textbox", "input", "email", "tel"} or el.type in {"text", "email", "tel", "password"}:
                if not el.value:
                    fill_value = self._match_token(el, tokens)
                    if fill_value is not None:
                        return StructuredAction(
                            action="fill",
                            element_id=el.id,
                            value=fill_value,
                            reason=f"Fill {el.label or el.id} from local sanitized profile tokens",
                        )
            if el.type == "password" and not el.value:
                token = tokens.get("Transaction Password") or tokens.get("Password")
                if token:
                    return StructuredAction(action="fill", element_id=el.id, value=token, reason="Fill password from token")

        for el in context.elements:
            text = (el.text or el.label or el.id).lower()
            if el.tag == "button" or el.role in {"button", "submit"} or "button" in (el.role or ""):
                if any(word in text for word in ["submit", "register", "search", "apply", "stay"]):
                    return StructuredAction(action="click", element_id=el.id, reason=f"Submit via {el.id}")
            if "submit" in el.id or el.id.endswith("_button"):
                if "transfer" in el.id or "pay" in el.id:
                    continue
                return StructuredAction(action="click", element_id=el.id, reason=f"Click {el.id}")

        if "registration complete" in context.page_title.lower() or "success" in context.page_title.lower():
            return StructuredAction(action="finish", reason="Registration appears complete")

        empty = [el for el in context.elements if (el.role in {"textbox", "input"} or el.type in {"text", "email", "tel"}) and not el.value]
        if not empty:
            for el in context.elements:
                if "submit" in (el.id + el.label).lower() or el.type == "submit":
                    return StructuredAction(action="click", element_id=el.id, reason="All fields filled; submit")
            return StructuredAction(action="finish", reason="No remaining interactive work detected")

        return StructuredAction(action="wait", value="400", reason="Waiting for page to settle")

    def _match_token(self, el, tokens: dict[str, str]) -> Optional[str]:
        label = (el.label or el.name or el.id).lower()
        mapping = [
            ("name", ["Full Name", "Passenger Name", "Beneficiary"]),
            ("email", ["Email"]),
            ("phone", ["Phone"]),
            ("address", ["Address"]),
            ("dob", ["Date of Birth"]),
            ("birth", ["Date of Birth"]),
            ("city", ["City"]),
            ("source", ["Source"]),
            ("destination", ["Destination"]),
            ("date", ["Travel Date", "Date of Birth"]),
            ("passenger", ["Passenger Name", "Full Name"]),
            ("product", []),
            ("account", ["Account Number"]),
            ("beneficiary", ["Beneficiary"]),
            ("amount", ["Amount"]),
            ("card", ["Card Number"]),
            ("cvv", ["CVV"]),
            ("otp", ["OTP"]),
            ("password", ["Transaction Password"]),
            ("coupon", []),
            ("notes", []),
        ]
        for needle, keys in mapping:
            if needle in label:
                for key in keys:
                    if key in tokens:
                        return tokens[key]
                if needle == "coupon":
                    return "VLITE-42"
                if needle == "notes":
                    return "local-safe-note"
                if needle == "product":
                    return el.value or "Synthetic Demo Headphones"
        for key, token in tokens.items():
            if key.lower() in label:
                return token
        return None


class GeminiPlanner(LLMClient):
    """Calls the Google Gemini REST API with sanitized context only."""

    GEMINI_API_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

    def plan(self, context: SanitizedContext, extra: str = "") -> StructuredAction:
        if not settings.llm_api_key:
            raise LLMUnavailable("AI reasoning unavailable")
        try:
            import httpx
        except Exception as exc:
            raise LLMUnavailable("AI reasoning unavailable") from exc

        dumped_context = context.model_dump(exclude_none=True)
        
        # Token Optimization: Strip empty strings and falsey values from elements
        optimized_elements = []
        for el in dumped_context.get("elements", []):
            opt_el = {k: v for k, v in el.items() if v or k == "id"}
            optimized_elements.append(opt_el)
        dumped_context["elements"] = optimized_elements
        
        # Strip empty lists and dicts from the root context too
        dumped_context = {k: v for k, v in dumped_context.items() if v or isinstance(v, bool) or k == "task"}

        user_content = json.dumps(
            {
                "task": context.task,
                "sanitized_page": dumped_context,
                "extra": extra,
                "schema": {
                    "thought": "step-by-step reasoning for what to do next based on the task and current page state",
                    "action": "navigate|click|fill|select|scroll|wait|extract|finish|fail|enter",
                    "element_id": "string",
                    "value": "token or public value",
                    "url": "optional",
                    "reason": "short summary of action",
                },
            },
            separators=(',', ':') # Remove whitespace in JSON to save tokens
        )

        payload = {
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": f"{SYSTEM_POLICY}\n\nBefore deciding on the action, use the 'thought' field to reason step-by-step about what the user wants, what is on the screen, and how to achieve it.\n\n{user_content}"}],
                }
            ],
            "generationConfig": {
                "temperature": 0,
                "responseMimeType": "application/json",
            },
        }

        url = self.GEMINI_API_URL.format(model=settings.llm_model)
        
        max_retries = 3
        import time
        
        for attempt in range(max_retries):
            try:
                with timed() as t:
                    response = httpx.post(
                        url,
                        json=payload,
                        headers={
                            "Content-Type": "application/json",
                            "x-goog-api-key": settings.llm_api_key,
                        },
                        timeout=60,
                    )
                metrics.add(llm_calls=1, llm_latency_ms_total=t.ms)
            except httpx.HTTPError as exc:
                logger.warning("Upstream LLM request error on attempt %s: %s", attempt + 1, type(exc).__name__)
                if attempt < max_retries - 1:
                    time.sleep(2 * (attempt + 1))
                    continue
                raise LLMUnavailable("AI reasoning unavailable") from exc

            if response.status_code in (429, 503) and attempt < max_retries - 1:
                time.sleep(2 * (attempt + 1))
                continue

            if response.status_code >= 400:
                logger.warning("Upstream LLM request failed with status %s", response.status_code)
                raise LLMUnavailable("AI reasoning unavailable")

            break  # Success, exit retry loop
            
        try:
            resp_json = response.json()
            content = resp_json["candidates"][0]["content"]["parts"][0]["text"]
            data = json.loads(content)
            return StructuredAction.model_validate(data)
        except (json.JSONDecodeError, ValidationError, KeyError, TypeError, IndexError) as exc:
            raise ValueError(f"Malformed model output: {exc}") from exc


def get_planner() -> LLMClient:
    provider = (settings.llm_provider or "").strip().lower()
    if provider == "gemini":
        if not (settings.llm_api_key or "").strip():
            raise LLMUnavailable("AI reasoning unavailable: Gemini API key is not configured.")
        return GeminiPlanner()
    if provider == "local":
        return LocalPlanner()
    raise LLMUnavailable(f"Unsupported LLM provider: {settings.llm_provider}")


def plan_action(context: SanitizedContext, extra: str = "", *, personal_vault=None) -> StructuredAction:
    if vault_has_raw_in_context(context, extra=extra, personal_vault=personal_vault):
        metrics.set(raw_pii_sent_to_ai=metrics.metrics.raw_pii_sent_to_ai + 1)
        raise PrivacyGatewayError("Raw vault secret detected in planner payload; failing closed.")

    planner = get_planner()
    try:
        action = planner.plan(context, extra)
    except LLMUnavailable:
        raise
    except (ValidationError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise ValueError(f"Malformed model output: {exc}") from exc
    metrics.add(sanitized_context_sent=1)
    return action


def vault_has_raw_in_context(context: SanitizedContext, extra: str = "", *, personal_vault=None) -> bool:
    blob = context.model_dump_json()
    if extra:
        blob = f"{blob}\n{extra}"
    if token_vault.has_raw_secret_in(blob):
        return True
    pv = personal_vault if personal_vault is not None else globals()["personal_vault"]
    if not pv.is_locked():
        try:
            for field in pv.list_fields():
                raw = pv.get(field)
                if raw and len(raw) >= 4 and raw in blob:
                    return True
        except Exception:
            return True
    return False
