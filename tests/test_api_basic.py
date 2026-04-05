from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app import app


def _client_public_key_pem() -> str:
    private_key = ec.generate_private_key(ec.SECP256R1())
    return (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )


def _start_session(client, aadhaar: str = "123456789012") -> dict:
    response = client.post("/api/session/start", json={"aadhaar": aadhaar})
    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True
    return data


def test_health_ok():
    app.config["TESTING"] = True
    with app.test_client() as client:
        response = client.get("/health")
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["ok"] is True
        assert payload["service"] == "uidai-browser-face-auth-v2"


def test_runtime_status_json():
    app.config["TESTING"] = True
    with app.test_client() as client:
        response = client.get("/api/runtime/status")
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["ok"] is True
        assert payload["status"] == "ok"
        assert "runtime" in payload
        assert "face_verification_ready" in payload


def test_session_start_rejects_invalid_aadhaar():
    app.config["TESTING"] = True
    with app.test_client() as client:
        response = client.post("/api/session/start", json={"aadhaar": "1234"})
        assert response.status_code == 400
        payload = response.get_json()
        assert payload["ok"] is False


def test_captcha_verify_and_get_key_flow():
    app.config["TESTING"] = True
    with app.test_client() as client:
        session_data = _start_session(client)
        session_id = session_data["session_id"]
        captcha = session_data["captcha"]

        # Passkey route should fail before captcha verification.
        precheck = client.post(
            "/api/get-key",
            json={"session_id": session_id, "client_public_key": _client_public_key_pem()},
        )
        assert precheck.status_code == 403

        captcha_verify = client.post(
            "/api/captcha/verify",
            json={"session_id": session_id, "answer": captcha},
        )
        assert captcha_verify.status_code == 200
        assert captcha_verify.get_json()["ok"] is True

        key_response = client.post(
            "/api/get-key",
            json={"session_id": session_id, "client_public_key": _client_public_key_pem()},
        )
        assert key_response.status_code == 200
        payload = key_response.get_json()
        assert payload["ok"] is True
        assert "packet" in payload
        assert "iv" in payload["packet"]
        assert "ciphertext" in payload["packet"]


def test_audit_recent_endpoint_json():
    app.config["TESTING"] = True
    with app.test_client() as client:
        response = client.get("/api/audit/recent?limit=5")
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["ok"] is True
        assert "events" in payload
        assert isinstance(payload["events"], list)
