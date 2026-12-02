# VisiLite

Privacy-Preserving Visual Agent for Secure Web Automation.

VisiLite places a **local privacy enforcement gateway** between the user's browser and the AI reasoning layer. The model receives only sanitized, task-relevant context and `<VAULT_TOKEN: ...>` placeholders. Sensitive values stay in a locally encrypted Argon2id + AES-256-GCM vault (`vault.json`, untracked) and are resolved only after explicit unlock and Action Guard authorization.

This prototype does **not** claim perfect privacy, zero risk, or coverage of every website. It demonstrates a measurable local trust boundary for included localhost workflows.

## Architecture

```
Chrome Extension (popup + background + content/privacy)
    -> Local API boundary (X-VisiLite-Token + narrowed CORS)
    -> Privacy gateway (PII redaction, injection stripping, input reduction)
    -> Sanitized context -> AI reasoner (Gemini or LocalPlanner, JSON only)
    -> Action Guard (destination allowlist, schema/target validation, confirmation gate)
    -> Two-step confirmation (ask_permission -> /api/actions/confirm) for high-risk & secret autofill
    -> Safe DOM execution in extension
```

Trusted locally: Chrome extension (`localhost:3000` / `127.0.0.1:3000`), FastAPI backend (`127.0.0.1:8000`), PII detector, encrypted personal vault, Action Guard, and redacted audit logs.

Untrusted: cloud LLM (if configured), external websites, webpage text (prompt-injection stripped and treated as untrusted data).

## Requirements

- Python 3.11+
- Node.js 20+ (for the React dashboard)
- Ordinary CPU laptop (no GPU required)

Optional:
- EasyOCR (`requirements/optional.txt`) for visual-only fallback

## Quick start

```bash
copy .env.example .env
# Set VISILITE_API_TOKEN in .env (recommended) or copy the ephemeral token printed at startup.

python -m venv .venv
.venv\Scripts\activate
pip install -r requirements/backend.txt

set PYTHONPATH=backend
uvicorn app.main:app --port 8000
```

In a second terminal (optional web telemetry dashboard):

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. The backend also starts local test sites on `http://localhost:3000`.

### LLM configuration

In `.env`:
- `LLM_PROVIDER=local` uses `LocalPlanner` on sanitized structured context (no external API calls).
- `LLM_PROVIDER=gemini` with `LLM_API_KEY` sends sanitized context to Gemini via `x-goog-api-key` header. If the key is missing or upstream fails, `/api/plan` fails closed (`503`).

Never commit `.env`, `vault.json`, backup `.bak` files, or real user profile data. `backend/data/user_profile.json` is strictly a minimal synthetic fixture.

## Personal Vault & Rotation

1. Initialize and populate the encrypted vault locally:
   ```bash
   python manage_vault.py
   ```
2. Unlock the vault for the current backend session via the Chrome Extension popup (**Local Security & Vault**), the frontend sidebar, or `POST /api/vault/unlock` with `X-VisiLite-Token`.
   - Wrong-password unlock fails immediately (`401`) and leaves the vault locked.
   - `POST /api/plan` never auto-unlocks the vault and never enumerates vault fields while locked.
3. Rotate the vault master password safely (creates an encrypted `.bak` backup, re-keys all existing fields dynamically, verifies decryption, and swaps atomically):
   ```bash
   python rotate_vault.py
   ```

## Local Trust Boundary & Extension Security

- **API authentication:** All sensitive endpoints (`/api/plan`, `/api/actions/confirm`, `/api/actions/validate`, `/api/vault/*`, `/api/privacy/*`, `/api/performance/statistics`, `/api/audit/logs`) require `X-VisiLite-Token`.
- **Narrowed CORS & extension permissions:** Backend CORS only allows configured local frontend origins (`localhost:5173`, `127.0.0.1:5173`) and Chrome extension origins; `extension/manifest.json` restricts host permissions and content-script injection to `localhost`/`127.0.0.1` (`:8000` and `:3000`).
- **Action Guard & two-step confirmation:** High-risk clicks (`pay`, `delete`, `confirm`, `place order`, `transfer`, etc.) and secret/financial autofill (`password`, `otp`, `cvv`, `card`, `account`, etc.) return `ask_permission` with a single-use, URL-bound `confirmation_id` and **no raw secrets**. The extension renders a safe DOM confirmation modal (`textContent` only, no `innerHTML`) and resolves the secret only via `POST /api/actions/confirm` after explicit user approval.
- **Pre-execution & staleness checks:** `background.js` tracks `runId`/`stepId` and aborts stale/cancelled requests; `content.js` re-validates action type, local destination allowlist, element visibility/interactability, and unresolved tokens immediately before execution.

## API Endpoints

- `GET /api/system/health` (public status check)
- `GET /api/vault/status` (authenticated)
- `POST /api/vault/unlock` (authenticated)
- `POST /api/vault/lock` (authenticated)
- `POST /api/plan` (authenticated)
- `POST /api/actions/confirm` (authenticated)
- `POST /api/actions/validate` (authenticated)
- `POST /api/privacy/analyze` (authenticated)
- `GET /api/privacy/statistics` (authenticated)
- `GET /api/performance/statistics` (authenticated)
- `GET /api/audit/logs` (authenticated)

*Note: Server-side Playwright task endpoints (`/api/tasks*`) are not active in this extension-driven backend; if invoked from the frontend CommandBar, the UI surfaces the HTTP error inline.*

## Tests

```bash
set PYTHONPATH=backend
set VISILITE_SKIP_BROWSER=1
set VISILITE_SKIP_TEST_SITES=1
pytest tests/unit tests/security tests/integration
```

Frontend production build check:

```bash
cd frontend
npm run build
```
