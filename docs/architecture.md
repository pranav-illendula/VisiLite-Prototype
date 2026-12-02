# Architecture

See `README.md` and `DOCUMENTATION.md` for the full runtime pipeline and trust boundary.

Modules:
- `extension/` — Chrome extension MV3 (`manifest.json` scoped to local `:8000` and `:3000`; `background.js` run/cancellation orchestration; `content.js` safe DOM extraction, `textContent` Action Guard modal, and pre-execution checks; `privacy.js` local PII scanner/overlays)
- `backend/app/security/` — `auth.py` (`X-VisiLite-Token`), `vault.py` (Argon2id + AES-256-GCM with cryptographic verifier), `domains.py` (URL/scheme allowlist), `guard.py` (shared fail-closed `ActionGuard`), `injection.py`
- `backend/app/api/routes.py` — authenticated planning, two-step confirmation (`/api/actions/confirm`), explicit vault unlock/lock, opt-in voice transcription (`/api/voice/{status,transcribe}`), and telemetry endpoints
- `backend/app/voice/transcriber.py` — opt-in push-to-talk Whisper provider adapter (`local_whisper` via `faster-whisper` or explicit `hosted_whisper` via `httpx`) with strict MIME/size/duration validation and no silent cloud fallback
- `backend/app/privacy/` — hybrid PII detector, sanitizer, in-memory `TokenVault`
- `backend/app/agent/` — `LocalPlanner` and `GeminiPlanner` with raw-secret context guard
- `backend/app/audit/` — redacted event log
- `frontend/src/services/api.ts` — consolidated API client with non-2xx `ApiError` handling
- `test-sites/` — local synthetic demo websites (`localhost:3000`)
