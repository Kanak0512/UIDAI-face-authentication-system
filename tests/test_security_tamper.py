import base64

import pytest
from cryptography.exceptions import InvalidSignature

from app import app
from tests.helpers_auth import (
    bootstrap_verified_session,
    create_client_keypair,
    derive_shared_key,
    decrypt_transport_packet,
    unwrap_model_key,
    verify_model_signature,
)


def test_invalid_client_public_key_is_rejected():
    app.config["TESTING"] = True
    with app.test_client() as client:
        started = client.post("/api/session/start", json={"aadhaar": "123456789012"})
        payload = started.get_json()
        assert started.status_code == 200

        captcha_ok = client.post(
            "/api/captcha/verify",
            json={"session_id": payload["session_id"], "answer": payload["captcha"]},
        )
        assert captcha_ok.status_code == 200

        invalid_key = client.post(
            "/api/get-key",
            json={
                "session_id": payload["session_id"],
                "client_public_key": "-----BEGIN PUBLIC KEY-----\nBAD\n-----END PUBLIC KEY-----",
            },
        )
        assert invalid_key.status_code == 400
        invalid_payload = invalid_key.get_json()
        assert invalid_payload["ok"] is False


def test_passkey_lock_after_three_invalid_attempts():
    app.config["TESTING"] = True
    with app.test_client() as client:
        started = client.post("/api/session/start", json={"aadhaar": "123456789012"}).get_json()
        session_id = started["session_id"]
        captcha = started["captcha"]
        assert client.post(
            "/api/captcha/verify", json={"session_id": session_id, "answer": captcha}
        ).status_code == 200

        client_private, client_public_pem = create_client_keypair()
        issued = client.post(
            "/api/get-key", json={"session_id": session_id, "client_public_key": client_public_pem}
        )
        assert issued.status_code == 200
        shared_key = derive_shared_key(
            client_private, started["server_public_key"], started["hkdf_salt"]
        )
        packet = decrypt_transport_packet(issued.get_json()["packet"], shared_key)
        assert len(packet["passkey"]) == 6

        for attempt in range(1, 4):
            response = client.post(
                "/api/passkey/verify",
                json={"session_id": session_id, "passkey": "000000"},
            )
            if attempt < 3:
                assert response.status_code == 403
                assert response.get_json()["ok"] is False
            else:
                assert response.status_code == 403
                final_payload = response.get_json()
                assert final_payload["ok"] is False
                assert final_payload["locked"] is True


def test_signature_validation_and_tampered_hash_failure():
    app.config["TESTING"] = True
    with app.test_client() as client:
        ctx = bootstrap_verified_session(client)
        session_id = ctx["session_id"]
        signing_key = ctx["signing_public_key"]

        wrap_payload = client.get(f"/api/model/wrap-key?session_id={session_id}").get_json()
        assert wrap_payload["ok"] is True

        # Valid signature check must pass.
        verify_model_signature(wrap_payload["hash"], wrap_payload["signature"], signing_key)

        # Tampered hash must fail signature verification.
        bad_hash = ("0" if wrap_payload["hash"][0] != "0" else "1") + wrap_payload["hash"][1:]
        with pytest.raises(InvalidSignature):
            verify_model_signature(bad_hash, wrap_payload["signature"], signing_key)


def test_model_wrap_key_replay_and_tamper_rejected():
    app.config["TESTING"] = True
    with app.test_client() as client:
        s1 = bootstrap_verified_session(client)
        s2 = bootstrap_verified_session(client)

        wrap_payload = client.get(f"/api/model/wrap-key?session_id={s1['session_id']}").get_json()
        assert wrap_payload["ok"] is True

        # Correct key+AAD decrypts.
        unwrapped = unwrap_model_key(
            wrapped_key_b64=wrap_payload["wrapped_key"],
            wrap_iv_b64=wrap_payload["wrap_iv"],
            session_key=s1["shared_key"],
            session_id=s1["session_id"],
        )
        assert len(unwrapped) == 32

        # Replay against a different session key/AAD must fail.
        with pytest.raises(ValueError):
            unwrap_model_key(
                wrapped_key_b64=wrap_payload["wrapped_key"],
                wrap_iv_b64=wrap_payload["wrap_iv"],
                session_key=s2["shared_key"],
                session_id=s2["session_id"],
            )

        # Tampering with wrapped payload must fail even with correct key/AAD.
        raw = bytearray(base64.b64decode(wrap_payload["wrapped_key"]))
        raw[5] ^= 0x01
        tampered_b64 = base64.b64encode(bytes(raw)).decode("utf-8")
        with pytest.raises(ValueError):
            unwrap_model_key(
                wrapped_key_b64=tampered_b64,
                wrap_iv_b64=wrap_payload["wrap_iv"],
                session_key=s1["shared_key"],
                session_id=s1["session_id"],
            )
