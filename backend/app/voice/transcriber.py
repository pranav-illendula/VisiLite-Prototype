from __future__ import annotations

import asyncio
from contextlib import contextmanager
import io
import logging
import os
import tempfile
import wave
from pathlib import Path
from typing import Iterator, Optional

import anyio
import httpx

from app.core.config import settings
from app.models.schemas import VoiceStatusResponse, VoiceTranscribeResponse

logger = logging.getLogger(__name__)

_MIME_EXTENSION_MAP = {
    "audio/webm": ".webm",
    "audio/ogg": ".ogg",
    "audio/wav": ".wav",
    "audio/x-wav": ".wav",
    "audio/mpeg": ".mp3",
    "audio/mp4": ".m4a",
}


class VoiceServiceError(Exception):
    def __init__(self, message: str, status_code: int = 500) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class VoiceValidationError(VoiceServiceError):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message, status_code=status_code)


class VoiceUnavailableError(VoiceServiceError):
    def __init__(self, message: str, status_code: int = 503) -> None:
        super().__init__(message, status_code=status_code)


def normalize_mime_type(raw_mime: Optional[str]) -> str:
    if not raw_mime or not isinstance(raw_mime, str):
        return ""
    return raw_mime.split(";", 1)[0].strip().lower()


def _is_local_whisper_installed() -> bool:
    try:
        import faster_whisper  # noqa: F401
        return True
    except ImportError:
        return False


def _wav_duration_seconds(audio_bytes: bytes) -> Optional[float]:
    try:
        with wave.open(io.BytesIO(audio_bytes), "rb") as wf:
            frames = wf.getnframes()
            rate = wf.getframerate()
            if rate <= 0:
                return None
            return frames / float(rate)
    except Exception:
        return None


def validate_audio_payload(
    audio_bytes: bytes,
    raw_mime: Optional[str],
    duration_ms: Optional[int] = None,
) -> tuple[str, Optional[float]]:
    if not isinstance(audio_bytes, (bytes, bytearray)) or len(audio_bytes) == 0:
        raise VoiceValidationError("Audio recording is empty.", status_code=400)

    if len(audio_bytes) > settings.voice_max_bytes:
        max_mb = round(settings.voice_max_bytes / (1024 * 1024), 2)
        raise VoiceValidationError(
            f"Audio recording exceeds maximum allowed size ({max_mb} MB).",
            status_code=413,
        )

    mime = normalize_mime_type(raw_mime)
    if not mime or mime not in settings.voice_allowed_mime_list:
        raise VoiceValidationError(
            "Unsupported audio MIME type. Allowed formats: "
            + ", ".join(settings.voice_allowed_mime_list)
            + ".",
            status_code=415,
        )

    duration_seconds: Optional[float] = None
    if duration_ms is not None:
        if duration_ms < 0:
            raise VoiceValidationError("Audio duration must not be negative.", status_code=400)
        duration_seconds = duration_ms / 1000.0
        if duration_seconds > settings.voice_max_duration_seconds:
            raise VoiceValidationError(
                f"Recording exceeds maximum duration of {settings.voice_max_duration_seconds}s.",
                status_code=400,
            )

    if mime in {"audio/wav", "audio/x-wav"}:
        wav_dur = _wav_duration_seconds(bytes(audio_bytes))
        if wav_dur is None:
            raise VoiceValidationError("Malformed WAV audio payload.", status_code=400)
        if wav_dur > settings.voice_max_duration_seconds:
            raise VoiceValidationError(
                f"Recording exceeds maximum duration of {settings.voice_max_duration_seconds}s.",
                status_code=400,
            )
        duration_seconds = wav_dur

    return mime, duration_seconds


@contextmanager
def secure_temp_audio_file(audio_bytes: bytes, mime_type: str) -> Iterator[Path]:
    """Create a 0600 unique temporary file and guarantee deletion on exit."""
    suffix = _MIME_EXTENSION_MAP.get(mime_type, ".audio")
    fd, tmp_name = tempfile.mkstemp(prefix="visilite-voice-", suffix=suffix)
    tmp_path = Path(tmp_name)
    try:
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as handle:
            handle.write(audio_bytes)
            handle.flush()
        yield tmp_path
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                logger.warning("Failed to remove temporary voice file cleanly.")


class LocalWhisperTranscriber:
    """In-process local Whisper transcription using faster-whisper (no network)."""

    _model_instance = None
    _model_name: Optional[str] = None

    def _get_model(self):
        try:
            from faster_whisper import WhisperModel
        except ImportError as exc:
            raise VoiceUnavailableError(
                "Local Whisper is selected, but 'faster-whisper' is not installed on the backend.",
                status_code=503,
            ) from exc

        model_name = (settings.voice_model or "base.en").strip() or "base.en"
        if LocalWhisperTranscriber._model_instance is None or LocalWhisperTranscriber._model_name != model_name:
            LocalWhisperTranscriber._model_instance = WhisperModel(model_name, device="cpu", compute_type="int8")
            LocalWhisperTranscriber._model_name = model_name
        return LocalWhisperTranscriber._model_instance

    def transcribe_sync(self, audio_bytes: bytes, mime_type: str) -> str:
        model = self._get_model()
        audio_stream = io.BytesIO(audio_bytes)
        try:
            segments, _info = model.transcribe(audio_stream, beam_size=1, vad_filter=True)
            return " ".join((getattr(seg, "text", "") or "").strip() for seg in segments).strip()
        except TypeError:
            # Fallback if a decoder version requires a filesystem path
            with secure_temp_audio_file(audio_bytes, mime_type) as tmp_path:
                segments, _info = model.transcribe(str(tmp_path), beam_size=1, vad_filter=True)
                return " ".join((getattr(seg, "text", "") or "").strip() for seg in segments).strip()

    async def transcribe(self, audio_bytes: bytes, mime_type: str) -> str:
        try:
            return await asyncio.wait_for(
                anyio.to_thread.run_sync(self.transcribe_sync, audio_bytes, mime_type),
                timeout=settings.voice_timeout_seconds,
            )
        except TimeoutError as exc:
            raise VoiceUnavailableError("Local transcription timed out.", status_code=504) from exc
        except VoiceServiceError:
            raise
        except Exception as exc:
            logger.warning("Local Whisper transcription failed (%s)", type(exc).__name__)
            raise VoiceServiceError("Failed to transcribe audio locally.", status_code=422) from exc


class HostedWhisperTranscriber:
    """Explicit opt-in hosted Whisper transcription over backend HTTPS only."""

    async def transcribe(self, audio_bytes: bytes, mime_type: str) -> str:
        if not settings.voice_hosted_opt_in:
            raise VoiceUnavailableError(
                "Hosted Whisper transcription requires explicit VOICE_HOSTED_OPT_IN=true.",
                status_code=403,
            )
        api_key = (settings.voice_api_key or "").strip()
        if not api_key:
            raise VoiceUnavailableError(
                "Hosted Whisper API key (VOICE_API_KEY) is not configured on the backend.",
                status_code=503,
            )

        endpoint = (settings.voice_hosted_endpoint or "").strip()
        if not endpoint.startswith("https://"):
            raise VoiceUnavailableError("Hosted Whisper endpoint must use HTTPS.", status_code=503)

        ext = _MIME_EXTENSION_MAP.get(mime_type, ".webm")
        model_name = (settings.voice_model or "whisper-1").strip() or "whisper-1"
        if model_name == "base.en":
            model_name = "whisper-1"

        try:
            async with httpx.AsyncClient(timeout=settings.voice_timeout_seconds) as client:
                response = await client.post(
                    endpoint,
                    headers={"Authorization": f"Bearer {api_key}"},
                    data={"model": model_name},
                    files={"file": (f"voice-command{ext}", audio_bytes, mime_type)},
                )
        except httpx.TimeoutException as exc:
            logger.warning("Hosted Whisper request timed out after %ss", settings.voice_timeout_seconds)
            raise VoiceUnavailableError("Transcription request timed out.", status_code=504) from exc
        except httpx.HTTPError as exc:
            logger.warning("Hosted Whisper transport failure (%s)", type(exc).__name__)
            raise VoiceUnavailableError("Hosted transcription service unreachable.", status_code=502) from exc

        if response.status_code >= 400:
            logger.warning("Hosted Whisper upstream returned HTTP %s", response.status_code)
            raise VoiceUnavailableError(
                f"Hosted transcription failed (upstream status {response.status_code}).",
                status_code=502,
            )

        try:
            payload = response.json()
            text = payload.get("text", "")
            if not isinstance(text, str):
                raise ValueError("Invalid text field")
            return text.strip()
        except Exception as exc:
            logger.warning("Hosted Whisper returned malformed JSON payload")
            raise VoiceServiceError("Transcription provider returned an invalid response.", status_code=502) from exc


def get_voice_status() -> VoiceStatusResponse:
    provider = (settings.voice_provider or "disabled").strip().lower()
    allowed_mimes = settings.voice_allowed_mime_list

    if not settings.voice_enabled or provider == "disabled":
        return VoiceStatusResponse(
            enabled=False,
            provider="disabled",
            mode_label="Disabled (opt-in required)",
            hosted_opt_in=bool(settings.voice_hosted_opt_in),
            available=False,
            max_bytes=settings.voice_max_bytes,
            max_duration_seconds=settings.voice_max_duration_seconds,
            allowed_mime_types=allowed_mimes,
            disclosure=(
                "Voice Mode is disabled. Enable VOICE_ENABLED=true and choose "
                "local_whisper (on-device) or hosted_whisper (explicit cloud opt-in)."
            ),
            unavailable_reason="Voice Mode is disabled in backend configuration.",
        )

    if provider == "local_whisper":
        installed = _is_local_whisper_installed()
        return VoiceStatusResponse(
            enabled=True,
            provider="local_whisper",
            mode_label="Local Whisper (on-device)",
            hosted_opt_in=False,
            available=installed,
            max_bytes=settings.voice_max_bytes,
            max_duration_seconds=settings.voice_max_duration_seconds,
            allowed_mime_types=allowed_mimes,
            disclosure=(
                "Push-to-talk audio stays on your local machine and is processed by "
                "local Whisper only after you stop recording. Nothing is sent until you confirm."
            ),
            unavailable_reason=None if installed else "faster-whisper is not installed on the backend.",
        )

    if provider == "hosted_whisper":
        opted_in = bool(settings.voice_hosted_opt_in)
        has_key = bool((settings.voice_api_key or "").strip())
        available = opted_in and has_key
        reason = None
        if not opted_in:
            reason = "Hosted Whisper requires VOICE_HOSTED_OPT_IN=true."
        elif not has_key:
            reason = "VOICE_API_KEY is missing in backend configuration."
        return VoiceStatusResponse(
            enabled=True,
            provider="hosted_whisper",
            mode_label="Hosted Whisper (cloud opt-in)",
            hosted_opt_in=opted_in,
            available=available,
            max_bytes=settings.voice_max_bytes,
            max_duration_seconds=settings.voice_max_duration_seconds,
            allowed_mime_types=allowed_mimes,
            disclosure=(
                "Audio recorded after you stop push-to-talk is transmitted to the configured "
                "hosted Whisper provider solely for transcription. No DOM, vault, or profile data is sent."
            ),
            unavailable_reason=reason,
        )

    return VoiceStatusResponse(
        enabled=True,
        provider=provider,
        mode_label="Unconfigured provider",
        hosted_opt_in=False,
        available=False,
        max_bytes=settings.voice_max_bytes,
        max_duration_seconds=settings.voice_max_duration_seconds,
        allowed_mime_types=allowed_mimes,
        disclosure="Configured voice provider is unsupported.",
        unavailable_reason=f"Unsupported VOICE_PROVIDER '{provider}'.",
    )


def get_transcriber():
    provider = (settings.voice_provider or "disabled").strip().lower()
    if not settings.voice_enabled or provider == "disabled":
        raise VoiceUnavailableError("Voice Mode is disabled in backend configuration.", status_code=503)
    if provider == "local_whisper":
        return LocalWhisperTranscriber()
    if provider == "hosted_whisper":
        return HostedWhisperTranscriber()
    raise VoiceUnavailableError(f"Unsupported voice provider '{provider}'.", status_code=503)


async def transcribe_audio(
    audio_bytes: bytes,
    raw_mime: Optional[str],
    duration_ms: Optional[int] = None,
) -> VoiceTranscribeResponse:
    # Check provider availability/opt-in BEFORE processing audio (never silently falls back)
    transcriber = get_transcriber()
    provider = (settings.voice_provider or "disabled").strip().lower()
    mime_type, duration_seconds = validate_audio_payload(audio_bytes, raw_mime, duration_ms=duration_ms)

    logger.info(
        "Voice transcription requested (provider=%s, mime=%s, bytes=%d)",
        provider,
        mime_type,
        len(audio_bytes),
    )

    transcript = await transcriber.transcribe(audio_bytes, mime_type)
    cleaned = transcript.strip()
    return VoiceTranscribeResponse(
        transcript=cleaned,
        provider=provider,
        duration_seconds=duration_seconds,
        empty=(len(cleaned) == 0),
    )
