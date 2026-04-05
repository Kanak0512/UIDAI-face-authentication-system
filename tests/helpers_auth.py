import base64
import json
from typing import Any

from Crypto.Cipher import AES
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as ec_utils
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def create_client_keypair() -> tuple[Any, str]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return private_key, public_pem


def derive_shared_key(private_key: Any, server_public_key_pem: str, hkdf_salt_b64: str) -> bytes:
    server_public = serialization.load_pem_public_key(server_public_key_pem.encode("utf-8"))
    shared_secret = private_key.exchange(ec.ECDH(), server_public)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=base64.b64decode(hkdf_salt_b64),
        info=b"uidai-browser-model-session-v2",
    ).derive(shared_secret)


def decrypt_transport_packet(packet: dict[str, str], key: bytes) -> dict[str, Any]:
    iv = base64.b64decode(packet["iv"])
    raw = base64.b64decode(packet["ciphertext"])
    ciphertext, tag = raw[:-16], raw[-16:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    plain = cipher.decrypt_and_verify(ciphertext, tag)
    return json.loads(plain.decode("utf-8"))


def unwrap_model_key(
    *, wrapped_key_b64: str, wrap_iv_b64: str, session_key: bytes, session_id: str
) -> bytes:
    iv = base64.b64decode(wrap_iv_b64)
    raw = base64.b64decode(wrapped_key_b64)
    ciphertext, tag = raw[:-16], raw[-16:]
    cipher = AES.new(session_key, AES.MODE_GCM, nonce=iv)
    cipher.update(session_id.encode("utf-8"))
    return cipher.decrypt_and_verify(ciphertext, tag)


def verify_model_signature(hash_hex: str, signature_b64: str, signing_public_key_pem: str) -> None:
    public_key = serialization.load_pem_public_key(signing_public_key_pem.encode("utf-8"))
    raw = base64.b64decode(signature_b64)
    r = int.from_bytes(raw[:32], byteorder="big")
    s = int.from_bytes(raw[32:], byteorder="big")
    der = ec_utils.encode_dss_signature(r, s)
    public_key.verify(der, hash_hex.encode("utf-8"), ec.ECDSA(hashes.SHA256()))


def bootstrap_verified_session(client, aadhaar: str = "123456789012") -> dict[str, Any]:
    started = client.post("/api/session/start", json={"aadhaar": aadhaar})
    assert started.status_code == 200, started.get_data(as_text=True)
    started_payload = started.get_json()
    assert started_payload["ok"] is True

    captcha_response = client.post(
        "/api/captcha/verify",
        json={"session_id": started_payload["session_id"], "answer": started_payload["captcha"]},
    )
    assert captcha_response.status_code == 200, captcha_response.get_data(as_text=True)
    assert captcha_response.get_json()["ok"] is True

    client_private, client_public_pem = create_client_keypair()
    issued = client.post(
        "/api/get-key",
        json={
            "session_id": started_payload["session_id"],
            "client_public_key": client_public_pem,
        },
    )
    assert issued.status_code == 200, issued.get_data(as_text=True)
    issued_payload = issued.get_json()
    assert issued_payload["ok"] is True

    shared_key = derive_shared_key(
        client_private,
        started_payload["server_public_key"],
        started_payload["hkdf_salt"],
    )
    packet = decrypt_transport_packet(issued_payload["packet"], shared_key)
    passkey = packet["passkey"]

    verify = client.post(
        "/api/passkey/verify",
        json={"session_id": started_payload["session_id"], "passkey": passkey},
    )
    assert verify.status_code == 200, verify.get_data(as_text=True)
    assert verify.get_json()["ok"] is True

    return {
        "session_id": started_payload["session_id"],
        "aadhaar": aadhaar,
        "shared_key": shared_key,
        "signing_public_key": started_payload["signing_public_key"],
    }
