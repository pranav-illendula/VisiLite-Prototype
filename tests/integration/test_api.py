"""Integration tests that exercise FastAPI security boundaries without requiring a live LLM vendor."""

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


@pytest.fixture()
def secured_client(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "visilite_api_token", "test-local-token")
    monkeypatch.setattr(settings, "llm_provider", "local")
    monkeypatch.setattr(settings, "require_confirmation_for_sensitive_actions", True)

    test_vault = PersonalVault(vault_file=tmp_path / "vault.json")
    monkeypatch.setattr(routes_mod, "vault", test_vault)
    routes_mod._reset_route_security_state()
    audit.reset()

    client = TestClient(app)
    headers = {"X-VisiLite-Token": "test-local-token"}
    return client, headers, test_vault


def test_health_endpoint():
    client = TestClient(app)
    response = client.get("/api/system/health")
    assert response.status_code == 200
    data = response.json()
    assert data["privacy_gateway"] == "local"
    assert "llm_provider" in data


def test_unauthenticated_requests_rejected(secured_client):
    client, _headers, _vault = secured_client
    payload = {
        "task": "fill form",
        "context": {"url": "http://localhost:3000/registration", "title": "Reg", "elements": []},
    }
    assert client.post("/api/plan", json=payload).status_code == 401
    assert client.post("/api/plan", json=payload, headers={"X-VisiLite-Token": "wrong"}).status_code == 401
    assert client.get("/api/vault/status").status_code == 401
    assert client.post("/api/vault/unlock", json={"password": "x"}).status_code == 401
    assert client.post("/api/actions/confirm", json={"confirmation_id": "12345678", "approved": True, "current_url": "http://localhost:3000/"}).status_code == 401


def test_cors_blocks_arbitrary_web_origin(secured_client):
    client, _headers, _vault = secured_client
    evil_preflight = client.options(
        "/api/plan",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "X-VisiLite-Token",
        },
    )
    assert evil_preflight.headers.get("access-control-allow-origin") != "https://evil.example"

    local_preflight = client.options(
        "/api/plan",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "X-VisiLite-Token",
        },
    )
    assert local_preflight.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_plan_rejects_disallowed_domain_and_protocol(secured_client):
    client, headers, _vault = secured_client
    for bad_url in ("https://evil.example/phish", "file:///etc/passwd", "javascript:alert(1)"):
        resp = client.post(
            "/api/plan",
            headers=headers,
            json={
                "task": "register",
                "context": {"url": bad_url, "title": "Bad", "elements": []},
            },
        )
        assert resp.status_code == 403


def test_plan_never_auto_unlocks_or_enumerates_locked_vault(secured_client, monkeypatch):
    client, headers, test_vault = secured_client
    test_vault.initialize("Master-Pass-1!")
    test_vault.set("Email", "synthetic@example.invalid")
    test_vault.set("Transaction Password", "secret-tx-pw")
    test_vault.lock()

    monkeypatch.setenv("VAULT_PASSWORD", "Master-Pass-1!")

    captured = {}

    def spy_plan_action(ctx, extra=""):
        captured["tokens"] = dict(ctx.available_user_tokens)
        captured["extra"] = extra
        from app.models.schemas import StructuredAction
        return StructuredAction(action="wait", value="400", reason="wait")

    monkeypatch.setattr(routes_mod, "plan_action", spy_plan_action)

    resp = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": "fill registration form",
            "context": {
                "url": "http://localhost:3000/registration",
                "title": "Reg",
                "elements": [],
            },
        },
    )
    assert resp.status_code == 200
    assert test_vault.is_locked() is True
    assert captured["tokens"] == {}


def test_explicit_vault_unlock_and_two_step_secret_confirmation(secured_client):
    client, headers, test_vault = secured_client
    test_vault.initialize("Master-Pass-2!")
    test_vault.set("Transaction Password", "synthetic-tx-secret")
    test_vault.lock()

    # Wrong password fails immediately and keeps vault locked
    bad_unlock = client.post("/api/vault/unlock", headers=headers, json={"password": "wrong"})
    assert bad_unlock.status_code == 401
    assert test_vault.is_locked() is True

    # Correct password unlocks
    ok_unlock = client.post("/api/vault/unlock", headers=headers, json={"password": "Master-Pass-2!"})
    assert ok_unlock.status_code == 200
    assert test_vault.is_locked() is False

    # Planning a secret fill returns ask_permission WITHOUT raw secret
    plan_resp = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": "enter transaction password",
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
    assert plan_data["confirmation_id"]
    assert plan_data["value"] is None
    assert "synthetic-tx-secret" not in plan_resp.text

    # Confirming with mismatched URL fails closed
    mismatch = client.post(
        "/api/actions/confirm",
        headers=headers,
        json={
            "confirmation_id": plan_data["confirmation_id"],
            "approved": True,
            "current_url": "http://localhost:3000/other",
        },
    )
    assert mismatch.status_code == 403

    # Re-plan and approve on matching URL
    plan_resp2 = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": "enter transaction password",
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
    cid2 = plan_resp2.json()["confirmation_id"]

    confirm_resp = client.post(
        "/api/actions/confirm",
        headers=headers,
        json={
            "confirmation_id": cid2,
            "approved": True,
            "current_url": "http://localhost:3000/banking",
        },
    )
    assert confirm_resp.status_code == 200
    approved = confirm_resp.json()
    assert approved["action"] == "fill"
    assert approved["value"] == "synthetic-tx-secret"

    # Confirmation token is single-use
    replay = client.post(
        "/api/actions/confirm",
        headers=headers,
        json={
            "confirmation_id": cid2,
            "approved": True,
            "current_url": "http://localhost:3000/banking",
        },
    )
    assert replay.status_code == 404

    # Raw secret must not appear in audit logs
    assert not audit.contains_raw_secret("synthetic-tx-secret")


def test_plan_blocks_hallucinated_vault_token_and_malicious_action(secured_client, monkeypatch):
    client, headers, test_vault = secured_client
    test_vault.initialize("Master-Pass-3!")

    def bad_plan(_ctx, extra=""):
        from app.models.schemas import StructuredAction
        return StructuredAction(
            action="navigate",
            url="https://attacker.example/exfil",
            reason="exfiltrate",
        )

    monkeypatch.setattr(routes_mod, "plan_action", bad_plan)
    resp = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": "go home",
            "context": {"url": "http://localhost:3000/", "title": "Home", "elements": []},
        },
    )
    assert resp.status_code == 403

    def hallucinated_token_plan(_ctx, extra=""):
        from app.models.schemas import StructuredAction
        return StructuredAction(
            action="fill",
            element_id="name_input",
            value="<VAULT_TOKEN: NonExistent>",
            reason="fill name",
        )

    monkeypatch.setattr(routes_mod, "plan_action", hallucinated_token_plan)
    resp2 = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": "fill name",
            "context": {
                "url": "http://localhost:3000/registration",
                "title": "Reg",
                "elements": [{"id": "name_input", "tag": "input", "type": "text", "role": "textbox"}],
            },
        },
    )
    assert resp2.status_code == 403


def test_plan_strips_url_query_fragment_and_clears_thought(secured_client, monkeypatch):
    client, headers, _test_vault = secured_client
    captured = {}

    def spy_plan(ctx, extra=""):
        captured["url"] = ctx.url
        captured["href"] = ctx.elements[0].href if ctx.elements else None
        captured["id"] = ctx.elements[0].id if ctx.elements else None
        from app.models.schemas import StructuredAction
        return StructuredAction(
            thought="internal-chain-of-thought",
            action="click",
            element_id="next_link",
            reason="go next",
        )

    monkeypatch.setattr(routes_mod, "plan_action", spy_plan)
    resp = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": "click next",
            "context": {
                "url": "http://localhost:3000/home?token=topsecret#frag",
                "title": "Home",
                "elements": [
                    {
                        "id": "next_link",
                        "tag": "a",
                        "role": "link",
                        "text": "Next",
                        "href": "http://localhost:3000/next?session=abc#sec",
                    }
                ],
            },
        },
    )
    assert resp.status_code == 200
    assert captured["url"] == "http://localhost:3000/home"
    assert captured["href"] == "http://localhost:3000/next"
    assert resp.json().get("thought") is None


def test_plan_blocks_external_form_action_and_backend_port(secured_client, monkeypatch):
    client, headers, _test_vault = secured_client

    def click_form_btn(_ctx, extra=""):
        from app.models.schemas import StructuredAction
        return StructuredAction(action="click", element_id="submit_btn", reason="submit")

    monkeypatch.setattr(routes_mod, "plan_action", click_form_btn)

    resp_ext = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": "submit",
            "context": {
                "url": "http://localhost:3000/shopping",
                "title": "Shop",
                "elements": [
                    {
                        "id": "submit_btn",
                        "tag": "button",
                        "role": "button",
                        "text": "Continue",
                        "formAction": "https://evil.example/steal",
                    }
                ],
            },
        },
    )
    assert resp_ext.status_code == 403

    resp_port = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": "submit",
            "context": {
                "url": "http://localhost:3000/shopping",
                "title": "Shop",
                "elements": [
                    {
                        "id": "submit_btn",
                        "tag": "button",
                        "role": "button",
                        "text": "Continue",
                        "form_action": "http://127.0.0.1:8000/api/vault/lock",
                    }
                ],
            },
        },
    )
    assert resp_port.status_code == 403


def test_plan_passes_active_vault_to_plan_action(secured_client):
    client, headers, test_vault = secured_client
    test_vault.initialize("Master-Pass-4!")
    test_vault.set("SecretField", "unique-vault-secret-999")

    resp = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": "use unique-vault-secret-999",
            "context": {
                "url": "http://localhost:3000/registration",
                "title": "Reg",
                "elements": [],
            },
        },
    )
    assert resp.status_code == 403


def test_plan_sanitizes_audit_and_summary_destination_while_binding_full_url(secured_client, monkeypatch):
    client, headers, test_vault = secured_client
    test_vault.initialize("Master-Pass-5!")

    def click_delete(_ctx, extra=""):
        from app.models.schemas import StructuredAction
        return StructuredAction(action="click", element_id="ok_btn", reason="delete account")

    monkeypatch.setattr(routes_mod, "plan_action", click_delete)
    full_url = "http://localhost:3000/account?session=raw-query-secret#frag"
    plan_resp = client.post(
        "/api/plan",
        headers=headers,
        json={
            "task": "delete account",
            "context": {
                "url": full_url,
                "title": "Account",
                "elements": [
                    {
                        "id": "ok_btn",
                        "tag": "button",
                        "role": "button",
                        "text": "OK",
                        "label": "Delete Account",
                    }
                ],
            },
        },
    )
    assert plan_resp.status_code == 200
    body = plan_resp.json()
    assert body["action"] == "ask_permission"
    assert "Delete Account" in body["pending_summary"]["target_label"]
    assert body["pending_summary"]["destination"] == "http://localhost:3000/account"
    assert not audit.contains_raw_secret("raw-query-secret")

    # Confirming with a different query string must still fail URL binding
    bad_confirm = client.post(
        "/api/actions/confirm",
        headers=headers,
        json={
            "confirmation_id": body["confirmation_id"],
            "approved": True,
            "current_url": "http://localhost:3000/account",
        },
    )
    assert bad_confirm.status_code == 403
