from __future__ import annotations

import inspect
import secrets
import time
from dataclasses import dataclass
from threading import Lock
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import AliasChoices, BaseModel, ConfigDict, Field

from app.agent.llm import LLMUnavailable, plan_action
from app.audit.log import audit
from app.core.config import settings
from app.core.metrics import metrics
from app.models.schemas import (
    ActionDecision,
    AgentActionType,
    HealthResponse,
    PrivacyAnalyzeRequest,
    SanitizedContext,
    SanitizedElement,
    Sensitivity,
    StructuredAction,
    VoiceStatusResponse,
    VoiceTranscribeResponse,
)
from app.privacy.detector import detect_hybrid
from app.privacy.sanitizer import PrivacyGatewayError, redact_text
from app.security.auth import require_api_token
from app.security.domains import assert_allowed
from app.security.guard import guard
from app.security.injection import extract_untrusted_instructions, strip_injection_from_context
from app.security.vault import VaultItemNotFoundError, VaultLockedError, vault
from app.voice.transcriber import VoiceServiceError, get_voice_status, transcribe_audio

router = APIRouter()

MAX_TASK_LEN = 500
MAX_URL_LEN = 2048
MAX_TITLE_LEN = 256
MAX_PAGE_SAMPLE_LEN = 1000
MAX_ELEMENTS = 200
MAX_HISTORY_ITEMS = 15
MAX_HISTORY_ITEM_LEN = 160
MAX_FAILED_UNLOCKS = 5
UNLOCK_COOLDOWN_SECONDS = 30.0
CONFIRMATION_TTL_SECONDS = 180.0
MAX_PENDING_CONFIRMATIONS = 256


class ExtensionElement(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str = Field(..., max_length=128)
    tag: str = Field(..., max_length=32)
    type: Optional[str] = Field(default=None, max_length=32)
    role: Optional[str] = Field(default=None, max_length=32)
    name: Optional[str] = Field(default=None, max_length=128)
    text: str = Field(default="", max_length=256)
    value: str = Field(default="", max_length=256)
    placeholder: str = Field(default="", max_length=128)
    ariaLabel: Optional[str] = Field(default=None, max_length=128)
    label: Optional[str] = Field(default=None, max_length=128)
    describedBy: Optional[str] = Field(default=None, max_length=128)
    href: Optional[str] = Field(default=None, max_length=2048)
    form_action: Optional[str] = Field(
        default=None,
        max_length=2048,
        validation_alias=AliasChoices("form_action", "formAction"),
    )
    checked: Optional[bool] = None
    disabled: bool = False
    visible: bool = True


class ExtensionContext(BaseModel):
    url: str = Field(..., max_length=MAX_URL_LEN)
    title: str = Field(default="", max_length=MAX_TITLE_LEN)
    elements: list[ExtensionElement] = Field(default_factory=list)
    pageTextSample: str = Field(default="", max_length=2000)
    elementCount: int = 0


class ExtensionPlanRequest(BaseModel):
    task: str = Field(..., max_length=MAX_TASK_LEN)
    context: ExtensionContext
    history: list[str] = Field(default_factory=list)


class VaultUnlockRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=512)


class ActionConfirmRequest(BaseModel):
    confirmation_id: str = Field(..., min_length=8, max_length=128)
    approved: bool
    current_url: str = Field(..., max_length=MAX_URL_LEN)


class ActionValidateRequest(BaseModel):
    action: dict[str, Any]
    context: ExtensionContext


@dataclass
class _PendingConfirmation:
    action: StructuredAction
    bound_url: str
    target_label: str
    reason: str
    expires_at: float


class _PendingConfirmationStore:
    def __init__(self) -> None:
        self._lock = Lock()
        self._entries: dict[str, _PendingConfirmation] = {}

    def _prune(self, now: float) -> None:
        expired = [cid for cid, item in self._entries.items() if item.expires_at <= now]
        for cid in expired:
            self._entries.pop(cid, None)

    def create(self, action: StructuredAction, bound_url: str, target_label: str, reason: str) -> str:
        now = time.time()
        cid = secrets.token_urlsafe(24)
        with self._lock:
            self._prune(now)
            if len(self._entries) >= MAX_PENDING_CONFIRMATIONS:
                oldest_key = min(self._entries, key=lambda k: self._entries[k].expires_at)
                self._entries.pop(oldest_key, None)
            self._entries[cid] = _PendingConfirmation(
                action=action.model_copy(),
                bound_url=bound_url,
                target_label=target_label,
                reason=reason,
                expires_at=now + CONFIRMATION_TTL_SECONDS,
            )
        return cid

    def consume(self, confirmation_id: str, current_url: str) -> _PendingConfirmation:
        now = time.time()
        with self._lock:
            self._prune(now)
            entry = self._entries.pop(confirmation_id, None)
        if entry is None:
            raise HTTPException(status_code=404, detail="Confirmation request not found or expired.")
        if entry.bound_url != current_url:
            raise HTTPException(
                status_code=403,
                detail="Confirmation rejected: page URL changed before approval.",
            )
        return entry

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


pending_confirmations = _PendingConfirmationStore()

_unlock_lock = Lock()
_failed_unlocks = 0
_unlock_blocked_until = 0.0


def _reset_route_security_state() -> None:
    """Helper for tests to reset confirmation and rate-limit state."""
    global _failed_unlocks, _unlock_blocked_until
    pending_confirmations.clear()
    with _unlock_lock:
        _failed_unlocks = 0
        _unlock_blocked_until = 0.0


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


def _build_sanitized_extension_context(
    ctx: ExtensionContext,
    task: str,
    available_tokens: dict[str, str],
) -> SanitizedContext:
    elements: list[SanitizedElement] = []
    for el in ctx.elements[:MAX_ELEMENTS]:
        resolved_label = el.ariaLabel or el.label or el.placeholder or el.text or ""
        safe_resolved = strip_injection_from_context(resolved_label)[:128]

        safe_id = redact_text(strip_injection_from_context(el.id)[:128])
        safe_name = redact_text(strip_injection_from_context(el.name or "")[:128])
        safe_label = redact_text(safe_resolved, safe_resolved, el.type or "")
        safe_text = redact_text(strip_injection_from_context(el.text)[:256], safe_resolved, el.type or "")
        safe_value = redact_text(strip_injection_from_context(el.value)[:256], safe_resolved, el.type or "")
        safe_href = _sanitize_url(el.href)[:2048] if el.href else None
        safe_form_action = _sanitize_url(el.form_action)[:2048] if el.form_action else None

        elements.append(
            SanitizedElement(
                id=safe_id,
                role=(el.role or "")[:32],
                label=safe_label,
                type=(el.type or "")[:32],
                tag=el.tag[:32],
                name=safe_name,
                text=safe_text,
                value=safe_value,
                href=safe_href,
                form_action=safe_form_action,
                visible=bool(el.visible),
                enabled=not bool(el.disabled),
                sensitivity=Sensitivity.PUBLIC,
            )
        )

    sample = (ctx.pageTextSample or "")[:MAX_PAGE_SAMPLE_LEN]
    untrusted_hits = extract_untrusted_instructions(sample)
    safe_title = redact_text(strip_injection_from_context(ctx.title)[:MAX_TITLE_LEN])

    return SanitizedContext(
        page_title=safe_title,
        url=_sanitize_url(ctx.url),
        task=strip_injection_from_context(task),
        elements=elements,
        available_user_tokens=available_tokens,
        webpage_text_untrusted=untrusted_hits,
    )


@router.get("/system/health", response_model=HealthResponse)
async def health():
    llm_ok = settings.llm_provider.lower() == "local" or bool(settings.llm_api_key)
    return HealthResponse(
        status="ok",
        llm_provider=settings.llm_provider,
        llm_available=llm_ok,
        ocr_enabled=settings.enable_ocr,
        ocr_loaded=True,
        browser_ready=True,
        privacy_gateway="local",
    )


@router.get("/vault/status", dependencies=[Depends(require_api_token)])
async def vault_status():
    locked = vault.is_locked()
    fields: list[str] = []
    if not locked:
        try:
            fields = vault.list_fields()
        except VaultLockedError:
            locked = True
            fields = []
    return {
        "initialized": vault.is_initialized(),
        "locked": locked,
        "fields": fields,
    }


@router.post("/vault/unlock", dependencies=[Depends(require_api_token)])
async def vault_unlock(req: VaultUnlockRequest):
    global _failed_unlocks, _unlock_blocked_until
    now = time.time()
    with _unlock_lock:
        if now < _unlock_blocked_until:
            raise HTTPException(
                status_code=429,
                detail="Too many failed unlock attempts. Please wait before retrying.",
            )

    unlocked = await run_in_threadpool(vault.unlock, req.password)
    if not unlocked:
        with _unlock_lock:
            _failed_unlocks += 1
            if _failed_unlocks >= MAX_FAILED_UNLOCKS:
                _unlock_blocked_until = time.time() + UNLOCK_COOLDOWN_SECONDS
                _failed_unlocks = 0
        audit.emit("VAULT_UNLOCK_FAILED")
        raise HTTPException(status_code=401, detail="Invalid master password or vault not initialized.")

    with _unlock_lock:
        _failed_unlocks = 0
        _unlock_blocked_until = 0.0
    try:
        fields = vault.list_fields()
    except VaultLockedError:
        raise HTTPException(status_code=409, detail="Vault was locked concurrently during unlock.")
    audit.emit("VAULT_UNLOCKED", field_count=len(fields))
    return {"unlocked": True, "fields": fields}


@router.post("/vault/lock", dependencies=[Depends(require_api_token)])
async def vault_lock():
    vault.lock()
    pending_confirmations.clear()
    audit.emit("VAULT_LOCKED")
    return {"locked": True}


@router.post("/privacy/analyze", dependencies=[Depends(require_api_token)])
async def analyze_privacy(req: PrivacyAnalyzeRequest):
    findings = detect_hybrid(req.text[:5000], req.html_context[:1000], req.field_name[:128])
    return {
        "findings": [
            {"type": f.entity_type, "match": f.match_string, "sensitivity": f.sensitivity.value}
            for f in findings
        ]
    }


@router.get("/privacy/statistics", dependencies=[Depends(require_api_token)])
async def privacy_statistics():
    snap = metrics.snapshot()
    return {
        "pii_detected_locally": snap["pii_detected"],
        "pii_tokenized": snap["pii_tokenized"],
        "raw_pii_sent_to_ai": snap["raw_pii_sent_to_ai"],
        "sanitized_context_sent": bool(snap["sanitized_context_sent"]),
        "blocked_actions": snap["blocked_actions"],
    }


@router.get("/performance/statistics", dependencies=[Depends(require_api_token)])
async def performance_statistics():
    return metrics.snapshot()


@router.get("/audit/logs", dependencies=[Depends(require_api_token)])
async def audit_logs():
    return audit.all()


@router.post("/actions/validate", response_model=ActionDecision, dependencies=[Depends(require_api_token)])
async def validate_action(req: ActionValidateRequest):
    ok, reason = assert_allowed(req.context.url)
    if not ok:
        raise HTTPException(status_code=403, detail=reason)
    sanitized_ctx = _build_sanitized_extension_context(req.context, "validate", {})
    return guard.validate(req.action, sanitized_ctx, req.context.url, personal_vault=vault)


@router.post("/plan", dependencies=[Depends(require_api_token)])
async def extension_plan(req: ExtensionPlanRequest):
    task = req.task.strip()
    if not task:
        raise HTTPException(status_code=400, detail="Task must not be empty.")

    ok, reason = assert_allowed(req.context.url)
    safe_dest_url = _sanitize_url(req.context.url)
    if not ok:
        metrics.add(blocked_actions=1)
        audit.emit("PLAN_URL_BLOCKED", url=safe_dest_url, reason=reason)
        raise HTTPException(status_code=403, detail=reason)

    # Vault must NEVER auto-unlock during /api/plan and must NEVER enumerate fields while locked.
    available_tokens: dict[str, str] = {}
    if not vault.is_locked():
        try:
            available_tokens = {k: f"<VAULT_TOKEN: {k}>" for k in vault.list_fields()}
        except VaultLockedError:
            available_tokens = {}

    try:
        sanitized_ctx = _build_sanitized_extension_context(req.context, task, available_tokens)
    except PrivacyGatewayError as exc:
        raise HTTPException(status_code=503, detail="Privacy gateway unavailable.") from exc

    safe_history: list[str] = []
    for entry in req.history[-MAX_HISTORY_ITEMS:]:
        if isinstance(entry, str) and entry.strip():
            cleaned = redact_text(strip_injection_from_context(entry.strip()[:MAX_HISTORY_ITEM_LEN]))
            safe_history.append(cleaned)
    history_str = "Previous actions taken in this task loop: " + ", ".join(safe_history) if safe_history else ""

    try:
        plan_kwargs: dict[str, Any] = {"extra": history_str}
        if "personal_vault" in inspect.signature(plan_action).parameters:
            plan_kwargs["personal_vault"] = vault
        action_plan = await run_in_threadpool(plan_action, sanitized_ctx, **plan_kwargs)
    except PrivacyGatewayError:
        metrics.add(blocked_actions=1)
        audit.emit("PRIVACY_BOUNDARY_VIOLATION", url=safe_dest_url)
        raise HTTPException(status_code=403, detail="Privacy boundary violation detected.")
    except LLMUnavailable:
        raise HTTPException(status_code=503, detail="AI reasoning unavailable.")
    except ValueError:
        raise HTTPException(status_code=502, detail="Planner produced malformed action output.")

    decision = guard.validate(action_plan.model_dump(), sanitized_ctx, req.context.url, personal_vault=vault)

    if decision.blocked:
        metrics.add(blocked_actions=1)
        audit.emit(
            "ACTION_BLOCKED",
            action=action_plan.action.value,
            element_id=action_plan.element_id,
            destination=safe_dest_url,
            reason=decision.reason,
        )
        raise HTTPException(status_code=403, detail=decision.reason)

    if decision.confirmation_required:
        el = next((e for e in sanitized_ctx.elements if e.id == action_plan.element_id), None)
        if el is not None:
            text_part = (el.text or "").strip()
            label_part = (el.label or "").strip()
            if label_part and text_part and label_part.lower() != text_part.lower():
                target_label = f"{label_part} ({text_part})"
            else:
                target_label = label_part or text_part or (el.name or "").strip() or action_plan.element_id or "target"
        else:
            target_label = action_plan.element_id or "target"
        confirmation_id = pending_confirmations.create(
            action=action_plan,
            bound_url=req.context.url,
            target_label=target_label,
            reason=decision.reason,
        )
        audit.emit(
            "CONFIRMATION_REQUIRED",
            action=action_plan.action.value,
            element_id=action_plan.element_id,
            destination=safe_dest_url,
            risk=decision.risk,
        )
        return StructuredAction(
            action=AgentActionType.ask_permission,
            element_id=action_plan.element_id,
            value=None,
            url=action_plan.url,
            reason=decision.reason,
            confirmation_id=confirmation_id,
            pending_summary={
                "action": action_plan.action.value,
                "element_id": action_plan.element_id,
                "target_label": target_label,
                "destination": safe_dest_url,
                "risk": decision.risk,
            },
        )

    resolved_action = action_plan
    if action_plan.action in {AgentActionType.fill, AgentActionType.select} and action_plan.value:
        try:
            resolved_action = guard.resolve_tokens(action_plan, personal_vault=vault)
        except VaultLockedError:
            raise HTTPException(status_code=403, detail="Vault is locked. Cannot fulfill token request.")
        except VaultItemNotFoundError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    resolved_action = resolved_action.model_copy(update={"thought": None})
    metrics.add(completed_actions=1)
    audit.emit(
        "ACTION_APPROVED",
        action=resolved_action.action.value,
        element_id=resolved_action.element_id,
        destination=safe_dest_url,
    )
    return resolved_action


@router.post("/actions/confirm", dependencies=[Depends(require_api_token)])
async def confirm_action(req: ActionConfirmRequest):
    ok, reason = assert_allowed(req.current_url)
    if not ok:
        raise HTTPException(status_code=403, detail=reason)

    entry = pending_confirmations.consume(req.confirmation_id, req.current_url)
    safe_dest_url = _sanitize_url(req.current_url)

    if not req.approved:
        metrics.add(blocked_actions=1)
        audit.emit(
            "CONFIRMATION_DENIED",
            action=entry.action.action.value,
            element_id=entry.action.element_id,
            destination=safe_dest_url,
        )
        return StructuredAction(
            action=AgentActionType.fail,
            reason="Action Guard: User denied confirmation.",
        )

    action_to_run = entry.action.model_copy()
    if action_to_run.url:
        ok_nav, nav_reason = assert_allowed(action_to_run.url)
        if not ok_nav:
            raise HTTPException(status_code=403, detail=nav_reason)

    if action_to_run.action in {AgentActionType.fill, AgentActionType.select} and action_to_run.value:
        try:
            action_to_run = guard.resolve_tokens(action_to_run, personal_vault=vault)
        except VaultLockedError:
            raise HTTPException(status_code=403, detail="Vault is locked. Cannot fulfill token request.")
        except VaultItemNotFoundError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    action_to_run = action_to_run.model_copy(update={"thought": None})
    metrics.add(completed_actions=1)
    audit.emit(
        "CONFIRMATION_APPROVED",
        action=action_to_run.action.value,
        element_id=action_to_run.element_id,
        destination=safe_dest_url,
    )
    return action_to_run


@router.get("/voice/status", response_model=VoiceStatusResponse, dependencies=[Depends(require_api_token)])
async def voice_status():
    return get_voice_status()


@router.post("/voice/transcribe", response_model=VoiceTranscribeResponse, dependencies=[Depends(require_api_token)])
async def voice_transcribe(
    file: UploadFile = File(...),
    duration_ms: Optional[int] = Form(default=None),
):
    max_bytes = settings.voice_max_bytes
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            await file.close()
            max_mb = round(max_bytes / (1024 * 1024), 2)
            raise HTTPException(
                status_code=413,
                detail=f"Audio recording exceeds maximum allowed size ({max_mb} MB).",
            )
        chunks.append(chunk)

    audio_bytes = b"".join(chunks)
    content_type = file.content_type
    await file.close()

    try:
        result = await transcribe_audio(audio_bytes, content_type, duration_ms=duration_ms)
    except VoiceServiceError as exc:
        audit.emit("VOICE_TRANSCRIBE_FAILED", status_code=exc.status_code)
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    audit.emit(
        "VOICE_TRANSCRIBED",
        provider=result.provider,
        empty=result.empty,
        byte_size=len(audio_bytes),
    )
    return result
