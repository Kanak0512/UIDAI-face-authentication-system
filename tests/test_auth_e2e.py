from app import app
from tests.helpers_auth import bootstrap_verified_session


def test_end_to_end_authentication_flow_success():
    app.config["TESTING"] = True
    with app.test_client() as client:
        ctx = bootstrap_verified_session(client)
        session_id = ctx["session_id"]

        status_res = client.get(f"/api/model/status?session_id={session_id}")
        assert status_res.status_code == 200
        status_payload = status_res.get_json()
        assert status_payload["ok"] is True
        assert "hash" in status_payload
        assert "cipher_hash" in status_payload

        wrap_res = client.get(f"/api/model/wrap-key?session_id={session_id}")
        assert wrap_res.status_code == 200
        wrap_payload = wrap_res.get_json()
        assert wrap_payload["ok"] is True
        assert "wrapped_key" in wrap_payload
        assert "signature" in wrap_payload

        final_res = client.post(
            "/api/auth/result",
            json={
                "session_id": session_id,
                "matched": True,
                "distance": 0.21,
                "liveness_score": 0.92,
            },
        )
        assert final_res.status_code == 200
        final_payload = final_res.get_json()
        assert final_payload["ok"] is True
        assert final_payload["user"]["aadhaar"] == ctx["aadhaar"]

        audit_res = client.get(f"/api/audit/recent?session_id={session_id}&limit=30")
        assert audit_res.status_code == 200
        audit_payload = audit_res.get_json()
        assert audit_payload["ok"] is True
        assert any(event["stage"] == "auth_result" for event in audit_payload["events"])
