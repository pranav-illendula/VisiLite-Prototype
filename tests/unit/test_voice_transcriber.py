"""Unit tests for voice audio validation, Whisper providers, and temp-file cleanup."""

from __future__ import annotations

import asyncio
import io
import logging
import wave
from pathlib import Path

import httpx
import pytest

from app.core.config import settings
from app.voice import transcriber as voice_mod
from app.voice.transcriber import (
    HostedWhisperTranscriber,
    LocalWhisperTranscriber,
    VoiceUnavailableError,
    VoiceValidationError,
    get_voice_status,
    normalize_mime_type,
    secure_temp_audio_file,
    transcribe_audio,
    validate_audio_payload,
)


def _make_wav_bytes(duration_seconds: float = 0.5, sample_rate: int = 8000) -> bytes:
    buf = io.BytesIO()
    nframes = int(duration_seconds * sample_rate)
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(b"\x00\x00" * nframes)
    return buf.getvalue()


def test_normalize_mime_type_strips_codec_params():
    assert normalize_mime_type("audio/webm;codecs=opus") == "audio/webm"
    assert normalize_mime_type(" AUDIO/OGG ; codecs=opus ") == "audio/ogg"
    assert normalize_mime_type(None) == ""


def test_validate_audio_rejects_empty_oversize_bad_mime_and_duration(monkeypatch):
    monkeypatch.setattr(settings, "voice_max_bytes", 1024)
    monkeypatch.setattr(settings, "voice_max_duration_seconds", 5)

    with pytest.raises(VoiceValidationError) as exc_empty:
        validate_audio_payload(b"", "audio/webm")
    assert exc_empty.value.status_code == 400

    with pytest.raises(VoiceValidationError) as exc_big:
        validate_audio_payload(b"x" * 1025, "audio/webm")
    assert exc_big.value.status_code == 413

    with pytest.raises(VoiceValidationError) as exc_mime:
        validate_audio_payload(b"abc", "text/plain")
    assert exc_mime.value.status_code == 415

    with pytest.raises(VoiceValidationError) as exc_dur:
        validate_audio_payload(b"abc", "audio/webm", duration_ms=6000)
    assert exc_dur.value.status_code == 400

    # Malformed WAV header rejected
    with pytest.raises(VoiceValidationError):
        validate_audio_payload(b"not-a-wav", "audio/wav")

    # Real WAV exceeding max duration rejected
    long_wav = _make_wav_bytes(duration_seconds=6.0, sample_rate=40)
    with pytest.raises(VoiceValidationError):
        validate_audio_payload(long_wav, "audio/wav")


def test_voice_disabled_by_default_and_no_silent_cloud_fallback(monkeypatch):
    monkeypatch.setattr(settings, "voice_enabled", False)
    monkeypatch.setattr(settings, "voice_provider", "disabled")
    st = get_voice_status()
    assert st.enabled is False
    assert st.available is False

    # local_whisper must NEVER fall back to hosted_whisper even if hosted keys are set
    monkeypatch.setattr(settings, "voice_enabled", True)
    monkeypatch.setattr(settings, "voice_provider", "local_whisper")
    monkeypatch.setattr(settings, "voice_hosted_opt_in", True)
    monkeypatch.setattr(settings, "voice_api_key", "sk-synth-unused")
    monkeypatch.setattr(voice_mod, "_is_local_whisper_installed", lambda: False)

    st_local = get_voice_status()
    assert st_local.provider == "local_whisper"
    assert st_local.available is False

    with pytest.raises(VoiceUnavailableError):
        asyncio.run(transcribe_audio(_make_wav_bytes(0.2), "audio/wav"))


def test_hosted_whisper_requires_explicit_opt_in_and_sends_audio_only(monkeypatch):
    monkeypatch.setattr(settings, "voice_enabled", True)
    monkeypatch.setattr(settings, "voice_provider", "hosted_whisper")
    monkeypatch.setattr(settings, "voice_hosted_opt_in", False)
    monkeypatch.setattr(settings, "voice_api_key", "sk-synth-secret-key")

    with pytest.raises(VoiceUnavailableError) as exc_opt:
        asyncio.run(transcribe_audio(_make_wav_bytes(0.2), "audio/wav"))
    assert exc_opt.value.status_code == 403

    captured: dict = {}

    class FakeResponse:
        status_code = 200

        def json(self):
            return {"text": "  fill the registration form  "}

    class FakeAsyncClient:
        def __init__(self, timeout=None):
            captured["timeout"] = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def post(self, url, headers=None, data=None, files=None):
            captured["url"] = url
            captured["headers"] = headers
            captured["data"] = data
            captured["files"] = files
            return FakeResponse()

    monkeypatch.setattr(settings, "voice_hosted_opt_in", True)
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    res = asyncio.run(transcribe_audio(b"synthetic-audio-bytes", "audio/webm;codecs=opus", duration_ms=800))
    assert res.transcript == "fill the registration form"
    assert res.empty is False
    assert res.provider == "hosted_whisper"
    assert set(captured["data"].keys()) == {"model"}
    assert set(captured["files"].keys()) == {"file"}
    assert captured["headers"]["Authorization"] == "Bearer sk-synth-secret-key"


def test_hosted_whisper_timeout_and_upstream_error_do_not_leak_secrets(monkeypatch, caplog):
    monkeypatch.setattr(settings, "voice_enabled", True)
    monkeypatch.setattr(settings, "voice_provider", "hosted_whisper")
    monkeypatch.setattr(settings, "voice_hosted_opt_in", True)
    monkeypatch.setattr(settings, "voice_api_key", "sk-synth-never-leak-key")

    class TimeoutClient:
        def __init__(self, timeout=None):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def post(self, *_args, **_kwargs):
            raise httpx.ReadTimeout("timed out with sk-synth-never-leak-key")

    monkeypatch.setattr(httpx, "AsyncClient", TimeoutClient)
    with caplog.at_level(logging.INFO):
        with pytest.raises(VoiceUnavailableError) as exc_to:
            asyncio.run(HostedWhisperTranscriber().transcribe(b"raw-audio", "audio/webm"))
    assert exc_to.value.status_code == 504
    assert "sk-synth-never-leak-key" not in exc_to.value.message
    assert "sk-synth-never-leak-key" not in caplog.text

    class ErrorResp:
        status_code = 500
        text = "upstream error sk-synth-never-leak-key"

    class ErrorClient:
        def __init__(self, timeout=None):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def post(self, *_args, **_kwargs):
            return ErrorResp()

    monkeypatch.setattr(httpx, "AsyncClient", ErrorClient)
    with pytest.raises(VoiceUnavailableError) as exc_up:
        asyncio.run(HostedWhisperTranscriber().transcribe(b"raw-audio", "audio/webm"))
    assert exc_up.value.status_code == 502
    assert "sk-synth-never-leak-key" not in exc_up.value.message


def test_secure_temp_audio_file_cleans_up_on_success_and_error():
    created_paths: list[Path] = []
    with secure_temp_audio_file(b"abc", "audio/webm") as p:
        created_paths.append(p)
        assert p.exists()
        assert p.read_bytes() == b"abc"
    assert not created_paths[0].exists()

    with pytest.raises(RuntimeError):
        with secure_temp_audio_file(b"def", "audio/ogg") as p2:
            created_paths.append(p2)
            assert p2.exists()
            raise RuntimeError("boom")
    assert not created_paths[1].exists()


def test_local_whisper_empty_speech_returns_empty_flag(monkeypatch):
    monkeypatch.setattr(settings, "voice_enabled", True)
    monkeypatch.setattr(settings, "voice_provider", "local_whisper")
    monkeypatch.setattr(LocalWhisperTranscriber, "transcribe_sync", lambda _self, _b, _m: "   ")

    res = asyncio.run(transcribe_audio(_make_wav_bytes(0.2), "audio/wav", duration_ms=200))
    assert res.transcript == ""
    assert res.empty is True
    assert res.provider == "local_whisper"
