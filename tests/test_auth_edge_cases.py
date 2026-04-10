import time

from app import SESSION_STORE, app
from tests.helpers_auth import (
    create_client_keypair,
    decrypt_transport_packet,
    derive_shared_key,
)


def _start_session(client, aadhaar: str = "123456789012") -> dict:
    response = client.post("/api/session/start", json={"aadhaar": aadhaar})
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["ok"] is True
    return payload


def _issue_passkey(client, started_payload: dict) -> tuple[bytes, str]:
    client_private, client_public_pem = create_client_keypair()
    issue = client.post(
        "/api/get-key",
        json={
            "session_id": started_payload["session_id"],
            "client_public_key": client_public_pem,
        },
    )
    assert issue.status_code == 200
    issue_payload = issue.get_json()
    assert issue_payload["ok"] is True

    shared_key = derive_shared_key(
        client_private,
        started_payload["server_public_key"],
        started_payload["hkdf_salt"],
    )
    packet = decrypt_transport_packet(issue_payload["packet"], shared_key)
    return shared_key, str(packet["passkey"])


def test_captcha_blocks_after_three_wrong_attempts():
    app.config["TESTING"] = True
    with app.test_client() as client:
        started = _start_session(client)
        session_id = started["session_id"]

        for _ in range(2):
            wrong = client.post(
                "/api/captcha/verify",
                json={"session_id": session_id, "answer": "WRONG1"},
            )
            assert wrong.status_code == 403
            payload = wrong.get_json()
            assert payload["ok"] is False
            assert "CAPTCHA failed" in payload["error"]

        third = client.post(
            "/api/captcha/verify",
            json={"session_id": session_id, "answer": "WRONG1"},
        )
        assert third.status_code == 403
        third_payload = third.get_json()
        assert third_payload["ok"] is False
        assert "blocked" in third_payload["error"].lower()

        after_block = client.post(
            "/api/captcha/verify",
            json={"session_id": session_id, "answer": started["captcha"]},
        )
        assert after_block.status_code == 403
        blocked_payload = after_block.get_json()
        assert blocked_payload["ok"] is False
        assert "blocked" in blocked_payload["error"].lower()


def test_passkey_expiry_rejected():
    app.config["TESTING"] = True
    with app.test_client() as client:
        started = _start_session(client)
        session_id = started["session_id"]
        captcha = started["captcha"]

        captcha_ok = client.post(
            "/api/captcha/verify",
            json={"session_id": session_id, "answer": captcha},
        )
        assert captcha_ok.status_code == 200

        _, passkey = _issue_passkey(client, started)

        session = SESSION_STORE.get(session_id)
        assert session is not None
        # Force passkey to be older than TTL without touching global TTL settings.
        session["passkey_issued_at"] = time.time() - 200

        expired = client.post(
            "/api/passkey/verify",
            json={"session_id": session_id, "passkey": passkey},
        )
        assert expired.status_code == 403
        payload = expired.get_json()
        assert payload["ok"] is False
        assert payload["error"] == "Passkey verification failed."


def test_passkey_replay_after_success_is_rejected():
    app.config["TESTING"] = True
    with app.test_client() as client:
        started = _start_session(client)
        session_id = started["session_id"]
        captcha = started["captcha"]

        captcha_ok = client.post(
            "/api/captcha/verify",
            json={"session_id": session_id, "answer": captcha},
        )
        assert captcha_ok.status_code == 200

        _, passkey = _issue_passkey(client, started)

        first = client.post(
            "/api/passkey/verify",
            json={"session_id": session_id, "passkey": passkey},
        )
        assert first.status_code == 200
        assert first.get_json()["ok"] is True

        replay = client.post(
            "/api/passkey/verify",
            json={"session_id": session_id, "passkey": passkey},
        )
        assert replay.status_code == 403
        replay_payload = replay.get_json()
        assert replay_payload["ok"] is False
        assert replay_payload.get("locked") is True
        assert replay_payload["error"] == "Passkey verification failed."
