# VisiLite: Architecture & Developer Reference

This reference documents the actual implemented runtime behavior across the Chrome extension, FastAPI backend, encrypted vault, and React telemetry dashboard.

---

## 1. Trust Boundary & Core Security Invariants

1. **Local API Authentication:** Sensitive backend routes require `X-VisiLite-Token` (configured via `VISILITE_API_TOKEN` or generated ephemerally at backend startup).
2. **Narrowed Origins:** Backend CORS allows only configured local frontend origins (`http://localhost:5173`, `http://127.0.0.1:5173`) and Chrome extension origins (`chrome-extension://...`) with `allow_credentials=False`. `extension/manifest.json` restricts `host_permissions` and `content_scripts` to `localhost`/`127.0.0.1` (`:8000` and `:3000`).
3. **Fail-Closed Vault:** `backend/app/security/vault.py` derives keys with Argon2id and verifies an AES-256-GCM encrypted verifier record inside `vault.json` on `unlock()`. Wrong passwords fail immediately and leave the vault locked, failed item decryption clears the key and locks the vault, `initialize()` refuses to overwrite an existing vault unless `overwrite=True`, and vault operations are guarded by a reentrant lock. Request-time auto-unlock is disabled.
4. **No Raw Secrets in Model Payloads or Logs:** `GeminiPlanner` / `LocalPlanner` receive only redacted DOM context (with URL query strings/fragments stripped) and `<VAULT_TOKEN: Key>` names (only when explicitly unlocked). `plan_action()` verifies `vault_has_raw_in_context()` against the active vault before calling any planner and fails closed if any raw secret appears; `get_planner()` fails closed (`503`) if `LLM_PROVIDER=gemini` has no API key. `AuditLog` redacts sensitive keys and detected/vault secrets.
5. **Shared Action Guard Policy:** `ActionGuard.validate()` enforces domain/port allowlisting (`localhost`/`127.0.0.1`, `http`/`https` only, blocking backend API port `:8000` self-targeting on navigations, `href`s, and `form_action`s), schema validation, target element existence/visibility/enabled/fillable checks, token validity (rejecting unclosed/malformed `<VAULT_TOKEN:` strings), and confirmation requirements across `/api/plan` and `/api/actions/validate`.

---

## 2. Repository Components

### `/extension` (Chrome Extension MV3)
- `manifest.json`: Narrowed permissions (`activeTab`, `scripting`, `storage`) and local-only host/content-script matches (`:8000`, `:3000`).
- `background.js`: Manages `activeRun` (`runId`, `step`, `history` persisted in `chrome.storage.session`), `sender.id === chrome.runtime.id` verification, `AbortController` cancellation, `STOP_AGENT` cleanup, `X-VisiLite-Token` headers, `CALL_BACKEND` (`/api/plan`), post-execution `history` recording (`ACTION_EXECUTED`), and `CONFIRM_ACTION` (`/api/actions/confirm`), dropping stale or cross-origin responses.
- `content.js`: Extracts bounded, privacy-redacted DOM context (including `<form action>`/`formaction` and query/hash-stripped URLs); renders safe `textContent`-only Action Guard modals inside a closed Shadow DOM (`attachShadow({ mode: "closed" })`, zero `innerHTML`); enforces client-side pre-execution checks (allowed local URLs excluding `:8000`, interactable targets, `<form action>` validation, modal URL stability, cancellation inside `typeText()`, no unresolved tokens, and mandatory confirmation for sensitive fields).
- `privacy.js`: `window.PrivacyScanner` performs DOM heuristic (across `input`, `textarea`, `select`, and `contenteditable`) and regex PII redaction plus blurred visual overlays.
- `popup.html` / `popup.js` / `popup.css`: Provides task input, **Stop** cancellation, local API token storage (`chrome.storage.local`), explicit vault unlock/lock controls, and opt-in Push-to-Talk Voice Mode (transcript review/edit + explicit Confirm before submission).
- `mic_permission.html` / `mic_permission.js`: Extension-origin microphone permission helper tab for Chrome MV3.

### `/backend` (FastAPI Privacy Gateway & Planner)
- `app/main.py`: FastAPI app with narrowed CORS and startup token initialization.
- `app/api/routes.py`: Authenticated `/api/plan`, `/api/actions/confirm`, `/api/actions/validate`, `/api/vault/{status,unlock,lock}`, `/api/voice/{status,transcribe}`, `/api/privacy/{analyze,statistics}`, `/api/performance/statistics`, `/api/audit/logs`, plus public `/api/system/health`.
- `app/voice/transcriber.py`: Opt-in Push-to-Talk Whisper service (`local_whisper` via `faster-whisper` or explicit opt-in `hosted_whisper` via `httpx`), validating MIME type, upload size, and duration without silent local-to-cloud fallback or secret/transcript logging.
- `app/security/vault.py`: `PersonalVault` (Argon2id + AES-256-GCM with cryptographic key verification and atomic writes).
- `app/security/guard.py`: `ActionGuard` shared fail-closed validation and confirmation policy.
- `app/security/domains.py`: `host_allowed` / `assert_allowed` (`http`/`https`, rejects dangerous schemes and embedded credentials).
- `app/security/auth.py`: Constant-time `X-VisiLite-Token` verification.
- `app/agent/llm.py`: `LocalPlanner` and `GeminiPlanner` (uses `x-goog-api-key` header, no `api_error.log` dumps).
- `app/privacy/`: `detector.py`, `sanitizer.py`, `vault.py` (`TokenVault`), `profile.py` (synthetic fixture helpers).

### `/frontend` (React Telemetry Dashboard)
- `src/services/api.ts`: Single consolidated HTTP client checking `response.ok` on all calls, throwing typed `ApiError`, and forwarding `X-VisiLite-Token` from `sessionStorage` / `VITE_API_TOKEN`.
- `src/types/index.ts`: Shared TypeScript types.
- `src/App.tsx` & `src/components/*`: Inline error banners (`role="alert"`), local API token & vault unlock/lock sidebar controls, and live telemetry cards.

---

## 3. Extension Execution & Confirmation Flow

1. User saves `X-VisiLite-Token` and (if needed) unlocks the vault in the extension popup.
2. User enters a task and clicks **Run Agent**. `background.js` validates the active tab origin (`localhost` / `127.0.0.1`), creates a `runId`, and sends `START_AGENT` to `content.js`.
3. `content.js` runs `PrivacyScanner`, extracts bounded DOM elements, and sends `CALL_BACKEND` to `background.js`.
4. `background.js` posts `{task, context, history}` with `X-VisiLite-Token` to `POST /api/plan`.
5. Backend validates the URL, reduces/redacts inputs, strips prompt-injection strings, plans with `<VAULT_TOKEN: ...>` names (if unlocked), and validates via `ActionGuard`.
6. If high-risk or secret autofill:
   - Backend stores a single-use, URL-bound `confirmation_id` and returns `action: "ask_permission"` with `value: null` (no raw secret).
   - `content.js` renders a safe DOM confirmation modal using `textContent`.
   - On Approve, `background.js` calls `POST /api/actions/confirm`, which consumes `confirmation_id`, verifies `current_url`, resolves the token, and returns the executable action.
7. `content.js` runs final pre-execution checks and executes the action, then schedules the next step (which can be cancelled at any time via **Stop** or tab close/navigation).

---

## 4. Known Limitations

- Designed for local single-user prototype execution on `localhost` / `127.0.0.1` test sites; HTTP is used locally without TLS.
- Cross-origin iframes and shadow DOM inside closed roots are not inspected by `content.js`.
- Server-side Playwright task orchestration (`/api/tasks*`) has been removed in favor of Chrome extension execution; the frontend CommandBar displays a clear error if `/api/tasks` is invoked.
- Pending confirmations and `AuditLog` entries are in-memory per backend process.
