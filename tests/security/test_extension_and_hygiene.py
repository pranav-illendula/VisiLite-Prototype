"""Static security & data-hygiene regression checks for extension, frontend, and committed fixtures."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_committed_user_profile_has_no_financial_or_secret_fields():
    profile_path = ROOT / "backend" / "data" / "user_profile.json"
    data = json.loads(profile_path.read_text(encoding="utf-8"))
    forbidden_keys = {"Card Number", "CVV", "Transaction Password", "OTP", "Account Number", "Phone", "Date of Birth"}
    assert not (forbidden_keys & set(data.keys()))
    blob = json.dumps(data).lower()
    assert "4111111111111111" not in blob
    assert "demo-password" not in blob
    assert "654321" not in blob


def test_rotate_vault_has_no_hardcoded_passwords():
    text = (ROOT / "rotate_vault.py").read_text(encoding="utf-8")
    assert "Vivek@0570" not in text
    assert "SecurePass123!" not in text
    assert "getpass" in text


def test_extension_manifest_narrows_permissions():
    manifest = json.loads((ROOT / "extension" / "manifest.json").read_text(encoding="utf-8"))
    host_perms = manifest.get("host_permissions", [])
    assert "<all_urls>" not in host_perms
    for entry in host_perms:
        assert entry.startswith("http://127.0.0.1:") or entry.startswith("http://localhost:")

    for cs in manifest.get("content_scripts", []):
        matches = cs.get("matches", [])
        assert "<all_urls>" not in matches
        for entry in matches:
            assert entry.startswith("http://127.0.0.1:") or entry.startswith("http://localhost:")


def test_content_script_uses_safe_dom_and_preflight_checks():
    content_js = (ROOT / "extension" / "content.js").read_text(encoding="utf-8")
    assert not re.search(r"\.innerHTML\s*=", content_js), "content.js must never assign innerHTML"
    assert "textContent" in content_js
    assert 'attachShadow({ mode: "closed" })' in content_js
    assert "isAllowedLocalUrl" in content_js
    assert "isUnresolvedToken" in content_js
    assert "isSensitiveFillTarget" in content_js
    assert "sanitizeUrlForContext" in content_js
    assert "formAction" in content_js
    assert "modalUrl" in content_js
    assert "STOP_AGENT" in content_js
    assert "BACKEND_PORT" in content_js
    assert 'closest("a[href]")' in content_js
    assert "if (!_sender || _sender.id !== chrome.runtime.id)" in content_js


def test_background_script_handles_auth_cancellation_and_staleness():
    bg_js = (ROOT / "extension" / "background.js").read_text(encoding="utf-8")
    assert "X-VisiLite-Token" in bg_js
    assert "AbortController" in bg_js
    assert "CANCEL_AGENT_FROM_POPUP" in bg_js
    assert "CONFIRM_ACTION" in bg_js
    assert "ACTION_EXECUTED" in bg_js
    assert "chrome.storage.session" in bg_js
    assert "sender.id !== chrome.runtime.id" in bg_js
    assert "BACKEND_PORT" in bg_js
    assert "isAllowedLocalUrl" in bg_js
    assert "awaitingConfirmation" in bg_js


def test_privacy_scanner_covers_textarea_and_select():
    privacy_js = (ROOT / "extension" / "privacy.js").read_text(encoding="utf-8")
    assert "isSensitiveFormNode" in privacy_js
    assert "TEXTAREA" in privacy_js
    assert "SELECT" in privacy_js


def test_vault_scripts_require_explicit_overwrite_and_rotate_safely():
    manage_py = (ROOT / "manage_vault.py").read_text(encoding="utf-8")
    rotate_py = (ROOT / "rotate_vault.py").read_text(encoding="utf-8")
    assert "OVERWRITE" in manage_py
    assert "overwrite=True" in rotate_py


def test_frontend_api_client_consolidated_and_checks_status():
    assert not (ROOT / "frontend" / "src" / "api.ts").exists()
    api_ts = (ROOT / "frontend" / "src" / "services" / "api.ts").read_text(encoding="utf-8")
    assert "if (!response.ok)" in api_ts
    assert "X-VisiLite-Token" in api_ts


def test_privacy_benchmark_html_has_no_real_phone_numbers():
    html = (ROOT / "test_privacy.html").read_text(encoding="utf-8")
    assert "7019847443" not in html
    assert "9876543210" not in html
    assert "+91 9000000001" in html
    assert "9000000002" in html
    number_candidate_re = re.compile(
        r"\b(?:\+?1[-. ]?)?\(?[0-9]{3}\)?[-. ]?[0-9]{3}[-. ]?[0-9]{4}\b|\b(?:\+?91[\-\s]?)?[6-9]\d{9}\b|\b\d{9,18}\b"
    )
    matches = number_candidate_re.findall(html)
    assert any("9000000001" in m for m in matches)
    assert matches.count("9000000002") == 2


def test_root_helper_scripts_follow_security_hygiene():
    test_api_py = (ROOT / "test_api.py").read_text(encoding="utf-8")
    assert "params=" not in test_api_py
    assert "x-goog-api-key" in test_api_py
    assert 'or "gemini-2.0-flash"' in test_api_py

    test_planner_py = (ROOT / "test_planner.py").read_text(encoding="utf-8")
    assert "app.schemas.context" not in test_planner_py
    assert "app.models.schemas" in test_planner_py
    assert "amazon.com" not in test_planner_py
    assert "http://localhost:3000/" in test_planner_py
