"""Security and UI contract checks for opt-in Push-to-Talk Voice Mode."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_voice_mode_never_touches_untrusted_content_script():
    content_js = (ROOT / "extension" / "content.js").read_text(encoding="utf-8")
    assert "getUserMedia" not in content_js
    assert "MediaRecorder" not in content_js
    assert "/voice/transcribe" not in content_js


def test_extension_popup_implements_opt_in_ptt_review_cancel_and_error_states():
    popup_html = (ROOT / "extension" / "popup.html").read_text(encoding="utf-8")
    popup_js = (ROOT / "extension" / "popup.js").read_text(encoding="utf-8")
    mic_html = (ROOT / "extension" / "mic_permission.html").read_text(encoding="utf-8")
    mic_js = (ROOT / "extension" / "mic_permission.js").read_text(encoding="utf-8")

    # Accessible status/error regions and review controls
    assert 'id="voiceOptInToggle"' in popup_html
    assert 'id="voiceTranscriptInput"' in popup_html
    assert 'id="voiceConfirmBtn"' in popup_html
    assert 'id="voiceDiscardBtn"' in popup_html
    assert 'role="status"' in popup_html and 'aria-live="polite"' in popup_html
    assert 'role="alert"' in popup_html and 'aria-live="assertive"' in popup_html

    # Push-to-talk lifecycle, permission/unsupported handling, no automatic execution, no transcript logging
    assert "getUserMedia" in popup_js
    assert "MediaRecorder" in popup_js
    assert "NotAllowedError" in popup_js
    assert "AbortController" in popup_js
    assert "/voice/transcribe" in popup_js
    assert "submitTask(confirmedText)" in popup_js
    assert "mic_permission.html" in popup_js
    assert "getUserMedia" in mic_js and "grantMicBtn" in mic_html
    assert not re.search(r"log\([^)]*confirmedText|log\([^)]*voiceTranscriptInput", popup_js)


def test_frontend_voice_component_enforces_review_cancel_and_existing_task_path():
    voice_tsx = (ROOT / "frontend" / "src" / "components" / "VoiceInput.tsx").read_text(encoding="utf-8")
    cmd_tsx = (ROOT / "frontend" / "src" / "components" / "CommandBar.tsx").read_text(encoding="utf-8")
    api_ts = (ROOT / "frontend" / "src" / "services" / "api.ts").read_text(encoding="utf-8")

    assert "MediaRecorder" in voice_tsx
    assert "NotAllowedError" in voice_tsx
    assert "AbortController" in voice_tsx
    assert "Confirm &amp; Submit" in voice_tsx
    assert 'role="alert"' in voice_tsx
    assert "onConfirmTranscript" in voice_tsx
    assert "submitInstruction" in cmd_tsx
    assert "VoiceInput" in cmd_tsx
    assert "transcribeVoice" in api_ts
    assert "instanceof FormData" in api_ts
    assert "console.log" not in voice_tsx


def test_env_example_and_transcriber_have_safe_defaults_and_no_secrets():
    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "VOICE_ENABLED=false" in env_example
    assert "VOICE_PROVIDER=disabled" in env_example
    assert "VOICE_HOSTED_OPT_IN=false" in env_example
    assert "VOICE_API_KEY=" in env_example

    transcriber = (ROOT / "backend" / "app" / "voice" / "transcriber.py").read_text(encoding="utf-8")
    assert "VOICE_API_KEY" in transcriber
    assert "voice_hosted_opt_in" in transcriber
    # Ensure transcriber never imports DOM/vault/profile modules
    assert "app.security.vault" not in transcriber
    assert "app.privacy" not in transcriber


def test_audit_log_redacts_transcript_and_audio_fields():
    import sys

    sys.path.insert(0, str(ROOT / "backend"))
    from app.audit.log import SENSITIVE_KEYS

    assert "transcript" in SENSITIVE_KEYS
    assert "audio" in SENSITIVE_KEYS
    assert "voice_api_key" in SENSITIVE_KEYS
