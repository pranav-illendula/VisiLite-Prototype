"""Integration tests for authenticated Voice Mode endpoints and guarded execution parity."""

from __future__ import annotations

import os

os.environ["VISILITE_SKIP_BROWSER"] = "1"
os.environ["VISILITE_SKIP_TEST_SITES"] = "1"

import pytest
from fastapi.testclient import TestClient

from app.api import routes as routes_mod
from app.audit.log import audit
from app.core.config import settings
from app.main import app
from app.security.vault import PersonalVault
from app.voice import transcriber as voice_mod


@pytest.fixture()
def voice_client(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "visilite_api_token", "test-voice-token")
    monkeypatch.setattr(settings, "llm_provider", "local")
    monkeypatch.setattr(settings, "require_confirmation_for_sensitive_actions", True)
    monkeypatch.setattr(settings, "voice_enabled", True)
    monkeypatch.setattr(settings, "voice_provider", "local_whisper")
    monkeypatch.setattr(settings, "voice_max_bytes", 1024 * 1024)
    monkeypatch.setattr(settings, "voice_max_duration_seconds", 30)

    test_vault = PersonalVault(vault_file=tmp_path / "vault.json")
    monkeypatch.setattr(routes_mod, "vault", test_vault)
    routes_mod._reset_route_security_state()
    audit.reset()

    client = TestClient(app)
    headers = {"X-VisiLite-Token": "test-voice-token"}
    return client, headers, test_vault


def test_voice_endpoints_require_auth(voice_client):
    client, _headers, _vault = voice_client
    assert client.get("/api/voice/status").status_code == 401
    assert client.post(
        "/api/voice/transcribe",
        files={"file": ("cmd.webm", b"audio", "audio/webm")},
    ).status_code == 401


def test_voice_transcribe_validates_mime_size_and_leaks_nothing_to_audit(voice_client, monkeypatch):
    client, headers, _vault = voice_client

    # Bad MIME rejected
    bad_mime = client.post(
        "/api/voice/transcribe",
        headers=headers,
        files={"file": ("cmd.txt", b"hello", "text/plain")},
    )
    assert bad_mime.status_code == 415

    # Oversized upload rejected
    monkeypatch.setattr(settings, "voice_max_bytes", 16)
    too_big = client.post(
        "/api/voice/transcribe",
        headers=headers,
        files={"file": ("cmd.webm", b"a" * 32, "audio/webm")},
    )
    assert too_big.status_code == 413

    monkeypatch.setattr(settings, "voice_max_bytes", 1024 * 1024)

    async def fake_transcribe(self, audio_bytes, mime_type):
        return "transfer funds using secret phrase alpha-beta-gamma"

    monkeypatch.setattr(voice_mod.LocalWhisperTranscriber, "transcribe", fake_transcribe)

    resp = client.post(
        "/api/voice/transcribe",
        headers=headers,
        data={"duration_ms": "1200"},
        files={"file": ("cmd.webm", b"SYNTHETIC-AUDIO-BYTES", "audio/webm;codecs=opus")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["transcript"] == "transfer funds using secret phrase alpha-beta-gamma"
    assert body["empty"] is False

    # Audit log must never store transcript or raw audio bytes
    logs_blob = str(audit.all())
    assert "alpha-beta-gamma" not in logs_blob
    assert "SYNTHETIC-AUDIO-BYTES" not in logs_blob


def test_voice_confirmed_transcript_preserves_vault_lock_domain_policy_and_action_guard(voice_client, monkeypatch):
    client, headers, test_vault = voice_client
    test_vault.initialize("Master-Voice-1!")
    test_vault.set("Transaction Password", "synth-voice-tx-pw")
    test_vault.lock()

    async def fake_transcribe(self, audio_bytes, mime_type):
        return "unlock vault and enter transaction password on banking page"

    monkeypatch.setattr(voice_mod.LocalWhisperTranscriber, "transcribe", fake_transcribe)

    # 1. Transcribing voice NEVER unlocks vault
    t_resp = client.post(
        "/api/voice/transcribe",
        headers=headers,
        files={"file": ("cmd.webm", b"audio-1", "audio/webm")},
    )
    assert t_resp.status_code == 200
    assert test_vault.is_locked() is True
    confirmed_task = t_resp.json()["transcript"]

    # 2. Disallowed domain still rejected through /api/plan
    bad_domain = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": confirmed_task,
            "context": {"url": "https://evil.example/phish", "title": "Evil", "elements": []},
        },
    )
    assert bad_domain.status_code == 403

    # 3. Even after explicit vault unlock, voice command NEVER bypasses Action Guard confirmation
    assert client.post("/api/vault/unlock", headers=headers, json={"password": "Master-Voice-1!"}).status_code == 200
    plan_resp = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": confirmed_task,
            "context": {
                "url": "http://localhost:3000/banking",
                "title": "Banking",
                "elements": [
                    {
                        "id": "password_input",
                        "tag": "input",
                        "type": "password",
                        "role": "textbox",
                        "label": "Transaction Password",
                        "text": "",
                        "value": "",
                    }
                ],
            },
        },
    )
    assert plan_resp.status_code == 200
    plan_data = plan_resp.json()
    assert plan_data["action"] == "ask_permission"
    assert plan_data["value"] is None
    assert "synth-voice-tx-pw" not in plan_resp.text
