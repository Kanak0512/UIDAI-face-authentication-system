import base64
import hashlib
import json
import secrets

from Crypto.Cipher import AES


MODEL_SIZE_BYTES = 5_500_000
MODEL_SEPARATOR = b"\n__UIDAI_SECURE_MODEL_PAYLOAD__\n"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("utf-8"))


def _stream_padding(remaining: int) -> bytes:
    digest_stream = bytearray()
    counter = 0
    while len(digest_stream) < remaining:
        digest_stream.extend(hashlib.sha256(f"uidai-model-padding-{counter}".encode("utf-8")).digest())
        counter += 1
    return bytes(digest_stream[:remaining])


def generate_model_blob(model_cache: dict) -> bytes:
    if model_cache.get("plain_blob"):
        return model_cache["plain_blob"]

    # A compact TF.js-style dense model definition embedded in the secure blob header.
    # The large payload section pads the binary to ~5.5MB to emulate UIDAI model size.
    manifest = {
        "model_id": "uidai-browser-liveness-v2",
        "runtime": "tfjs-dense-liveness",
        "version": "2.0.0",
        "created_at": "2026-03-26T00:00:00Z",
        "input_features": ["motion", "area_delta", "blink_score"],
        "thresholds": {
            "min_real_score": 0.55,
            "identity_distance": 0.58,
            "min_frames": 18,
            "min_blinks": 1,
        },
        "liveness_model": {
            "dense1_kernel": [
                [1.9, -0.8, 0.7, 0.2],
                [0.6, 1.5, -0.2, 0.4],
                [0.5, 0.3, 2.1, -0.6],
            ],
            "dense1_bias": [-0.3, -0.2, -0.5, 0.1],
            "dense2_kernel": [[1.4], [1.2], [1.8], [0.7]],
            "dense2_bias": [-0.6],
            "activation": ["relu", "sigmoid"],
        },
        "anti_tamper": {
            "integrity": "sha256+ecdsa",
            "cipher": "aes-gcm",
            "cache_policy": "encrypted-at-rest",
            "decrypt_policy": "in-memory-only",
        },
    }

    header = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    remaining = MODEL_SIZE_BYTES - len(header) - len(MODEL_SEPARATOR)
    if remaining <= 0:
        raise ValueError("Model header is larger than target model size.")

    blob = header + MODEL_SEPARATOR + _stream_padding(remaining)
    model_cache["plain_blob"] = blob
    model_cache["manifest"] = manifest
    model_cache["model_hash_hex"] = hashlib.sha256(blob).hexdigest()
    model_cache["model_size_bytes"] = len(blob)
    return blob


def encrypt_json_for_transport(data: dict, key: bytes) -> dict:
    nonce = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(json.dumps(data).encode("utf-8"))
    return {"iv": b64e(nonce), "ciphertext": b64e(ciphertext + tag)}


def encrypt_model_blob_with_content_key(model_blob: bytes, content_key: bytes) -> dict:
    nonce = secrets.token_bytes(12)
    cipher = AES.new(content_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(model_blob)
    return {
        "iv": b64e(nonce),
        "ciphertext": b64e(ciphertext + tag),
        "size_bytes": len(model_blob),
    }


def wrap_model_content_key(session_key: bytes, content_key: bytes, aad: bytes) -> dict:
    nonce = secrets.token_bytes(12)
    cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    wrapped, tag = cipher.encrypt_and_digest(content_key)
    return {"iv": b64e(nonce), "wrapped_key": b64e(wrapped + tag)}
