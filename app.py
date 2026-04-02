import base64
import hashlib
import os
import pickle
import secrets
import socket
import time
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as ec_utils
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import Flask, jsonify, render_template, request, send_from_directory
from flask_cors import CORS

from encryption import (
    encrypt_json_for_transport,
    encrypt_model_blob_with_content_key,
    generate_model_blob,
    wrap_model_content_key,
)


BASE_DIR = Path(__file__).resolve().parent
MODELS_DIR = BASE_DIR / "models"
DATASET_DIR = BASE_DIR / "dataset"
ENCODINGS_PATH = BASE_DIR / "encodings.pkl"

SESSION_TTL_SECONDS = 15 * 60
MAX_PASSKEY_ATTEMPTS = 3
MODEL_MIN_SIZE_BYTES = 5_000_000
AADHAAR_USER_MAP = {
    "123456789012": "Kanak Sankhala",
}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config["DEMO_MODE"] = os.environ.get("DEMO_MODE", "1") == "1"
CORS(app)

SESSIONS = {}
MODEL_CACHE = {}
ENCODINGS_CACHE = {}

try:
    import cv2
except ImportError:  # pragma: no cover - runtime dependency
    cv2 = None

try:
    import face_recognition
except ImportError:  # pragma: no cover - runtime dependency
    face_recognition = None


SIGNING_PRIVATE_KEY = ec.generate_private_key(ec.SECP256R1())
SIGNING_PUBLIC_KEY_PEM = (
    SIGNING_PRIVATE_KEY.public_key()
    .public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    .decode("utf-8")
)


@app.before_request
def log_request():
    print(f"[request] {request.method} {request.path}")


def cleanup_sessions() -> None:
    now = time.time()
    expired_ids = [
        session_id
        for session_id, session in SESSIONS.items()
        if now - session["created_at"] > SESSION_TTL_SECONDS
    ]
    for session_id in expired_ids:
        del SESSIONS[session_id]


def create_captcha() -> tuple[str, str]:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    length = 5 + secrets.randbelow(2)
    text = "".join(secrets.choice(alphabet) for _ in range(length))
    return text, text


def resolve_username(aadhaar: str) -> str:
    return AADHAAR_USER_MAP.get(aadhaar, "UIDAI User")


def export_public_key_pem(private_key) -> str:
    return (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )


def get_session(session_id: str):
    cleanup_sessions()
    return SESSIONS.get(session_id)


def load_encodings_cache() -> tuple[bool, str]:
    global ENCODINGS_CACHE

    if face_recognition is None or cv2 is None:
        return False, "Face verification dependencies are missing (face_recognition/cv2)."
    if not ENCODINGS_PATH.exists():
        return False, f"Encodings file not found: {ENCODINGS_PATH}"

    try:
        with ENCODINGS_PATH.open("rb") as handle:
            raw = pickle.load(handle)
    except Exception as exc:  # pragma: no cover - defensive runtime path
        return False, f"Unable to read encodings file: {exc}"

    normalized = {}
    for aadhaar, vectors in (raw or {}).items():
        valid_vectors = []
        for vector in vectors or []:
            arr = np.asarray(vector, dtype=np.float32).reshape(-1)
            if arr.size == 128:
                valid_vectors.append(arr)
        if valid_vectors:
            normalized[str(aadhaar)] = valid_vectors

    ENCODINGS_CACHE = normalized
    if not ENCODINGS_CACHE:
        return False, "Encodings file loaded but no valid Aadhaar vectors were found."

    return True, ""


def derive_session_key(server_private_key, client_public_key, hkdf_salt: bytes) -> bytes:
    shared_secret = server_private_key.exchange(ec.ECDH(), client_public_key)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hkdf_salt,
        info=b"uidai-browser-model-session-v2",
    ).derive(shared_secret)


def sign_model_hash(model_hash_hex: str) -> str:
    # Emit ECDSA signature in raw IEEE-P1363 format (r||s) for browser/runtime compatibility.
    der_signature = SIGNING_PRIVATE_KEY.sign(
        model_hash_hex.encode("utf-8"),
        ec.ECDSA(hashes.SHA256()),
    )
    r, s = ec_utils.decode_dss_signature(der_signature)
    raw_signature = r.to_bytes(32, byteorder="big") + s.to_bytes(32, byteorder="big")
    return base64.b64encode(raw_signature).decode("utf-8")


def initialize_model_cache() -> None:
    # Build one plaintext model blob at release/startup, then keep only encrypted payload for delivery.
    plain_blob = generate_model_blob(MODEL_CACHE)
    if len(plain_blob) < MODEL_MIN_SIZE_BYTES:
        raise RuntimeError(
            f"Generated model blob too small ({len(plain_blob)} bytes). Expected >= {MODEL_MIN_SIZE_BYTES}."
        )

    content_key = secrets.token_bytes(32)
    encrypted_blob = encrypt_model_blob_with_content_key(plain_blob, content_key)
    model_hash_hex = MODEL_CACHE["model_hash_hex"]
    cipher_hash_hex = hashlib.sha256(base64.b64decode(encrypted_blob["ciphertext"])).hexdigest()

    MODEL_CACHE["content_key"] = content_key
    MODEL_CACHE["encrypted_blob"] = encrypted_blob
    MODEL_CACHE["signature_b64"] = sign_model_hash(model_hash_hex)
    MODEL_CACHE["public_signing_key_pem"] = SIGNING_PUBLIC_KEY_PEM
    MODEL_CACHE["cipher_hash_hex"] = cipher_hash_hex


def require_verified_session(session_id: str):
    session = get_session(session_id)
    if session and session.get("blocked"):
        return None, (jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403)
    if not session or not session.get("passkey_verified"):
        return None, (jsonify({"ok": False, "error": "Passkey validation required."}), 403)
    if not session.get("shared_key"):
        return None, (jsonify({"ok": False, "error": "Session key not initialized."}), 403)
    return session, None


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/dashboard")
def dashboard():
    session_id = str(request.args.get("session_id", "")).strip()
    session = get_session(session_id) if session_id else None
    user_name = "Kanak Sankhala"
    aadhaar = "123456789012"
    if session:
        user_name = session.get("username", user_name)
        aadhaar = session.get("aadhaar", aadhaar)
    return render_template("dashboard.html", user_name=user_name, aadhaar=aadhaar)


@app.get("/backend-status")
def backend_status():
    return "Backend is running successfully"


@app.get("/health")
def health():
    return jsonify({"ok": True, "service": "uidai-browser-face-auth-v2"})


@app.get("/models/<path:filename>")
def serve_models(filename: str):
    return send_from_directory(MODELS_DIR, filename)


@app.post("/api/session/start")
def start_session():
    payload = request.get_json(force=True)
    aadhaar = str(payload.get("aadhaar", "")).strip()
    if not aadhaar.isdigit() or len(aadhaar) != 12:
        return jsonify({"ok": False, "error": "Enter a valid 12-digit Aadhaar number."}), 400

    captcha_question, captcha_answer = create_captcha()
    server_ecdh_key = ec.generate_private_key(ec.SECP256R1())
    session_id = secrets.token_urlsafe(24)

    SESSIONS[session_id] = {
        "id": session_id,
        "aadhaar": aadhaar,
        "username": resolve_username(aadhaar),
        "created_at": time.time(),
        "captcha_answer": captcha_answer,
        "captcha_verified": False,
        "server_ecdh_key": server_ecdh_key,
        "hkdf_salt": secrets.token_bytes(16),
        "shared_key": None,
        "passkey": None,
        "passkey_issued_at": 0,
        "passkey_attempts": 0,
        "passkey_verified": False,
        "blocked": False,
    }

    return jsonify(
        {
            "ok": True,
            "session_id": session_id,
            "captcha": captcha_question,
            "username": SESSIONS[session_id]["username"],
            "server_public_key": export_public_key_pem(server_ecdh_key),
            "hkdf_salt": base64.b64encode(SESSIONS[session_id]["hkdf_salt"]).decode("utf-8"),
            "signing_public_key": MODEL_CACHE["public_signing_key_pem"],
            "model": {
                "model_id": MODEL_CACHE["manifest"]["model_id"],
                "version": MODEL_CACHE["manifest"]["version"],
                "hash": MODEL_CACHE["model_hash_hex"],
                "size_bytes": MODEL_CACHE["model_size_bytes"],
            },
        }
    )


@app.post("/api/captcha/verify")
def verify_captcha():
    payload = request.get_json(force=True)
    session = get_session(str(payload.get("session_id", "")))
    if not session:
        return jsonify({"ok": False, "error": "Session expired. Restart authentication."}), 400
    if session.get("blocked"):
        return jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403

    answer = str(payload.get("answer", "")).strip().upper()
    if not answer:
        return jsonify({"ok": False, "error": "Invalid CAPTCHA answer."}), 400

    if answer != str(session["captcha_answer"]).upper():
        return jsonify({"ok": False, "error": "CAPTCHA failed. Access denied."}), 403

    session["captcha_verified"] = True
    return jsonify({"ok": True})


@app.post("/api/captcha/refresh")
def refresh_captcha():
    payload = request.get_json(force=True)
    session = get_session(str(payload.get("session_id", "")))
    if not session:
        return jsonify({"ok": False, "error": "Session expired. Restart authentication."}), 400
    if session.get("blocked"):
        return jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403

    captcha_question, captcha_answer = create_captcha()
    session["captcha_answer"] = captcha_answer
    session["captcha_verified"] = False
    return jsonify({"ok": True, "captcha": captcha_question})


@app.post("/api/get-passkey")
@app.post("/api/get-key")
@app.post("/get-passkey")
def get_passkey():
    payload = request.get_json(force=True)
    session = get_session(str(payload.get("session_id", "")))
    if not session or not session.get("captcha_verified"):
        return jsonify({"ok": False, "error": "CAPTCHA verification required."}), 403
    if session.get("blocked"):
        return jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403

    client_public_key_pem = str(payload.get("client_public_key", "")).encode("utf-8")
    try:
        client_public_key = serialization.load_pem_public_key(client_public_key_pem)
    except ValueError:
        return jsonify({"ok": False, "error": "Invalid client public key."}), 400

    shared_key = derive_session_key(
        session["server_ecdh_key"],
        client_public_key,
        session["hkdf_salt"],
    )
    session["shared_key"] = shared_key

    passkey = f"{secrets.randbelow(10**6):06d}"
    session["passkey"] = passkey
    session["passkey_issued_at"] = time.time()
    session["passkey_attempts"] = 0

    secure_packet = encrypt_json_for_transport(
        {
            "passkey": passkey,
            "expires_in_seconds": 30,
            "delivery": "ecdh-aesgcm",
        },
        shared_key,
    )

    response = {"ok": True, "packet": secure_packet}
    if app.config["DEMO_MODE"]:
        response["demo_note"] = "Prototype mode: passkey displayed after secure transport decrypt in browser."
    return jsonify(response)


@app.post("/api/passkey/validate")
@app.post("/verify-key")
def validate_passkey():
    payload = request.get_json(force=True)
    session = get_session(str(payload.get("session_id", "")))
    if not session or not session.get("shared_key"):
        return jsonify({"ok": False, "error": "Passkey channel not initialized."}), 403
    if session.get("blocked"):
        return jsonify({"ok": False, "error": "Session blocked due to suspicious activity.", "locked": True}), 403
    if time.time() - float(session.get("passkey_issued_at", 0)) > 30:
        session["blocked"] = True
        return jsonify({"ok": False, "error": "Decryption key expired. Session blocked.", "locked": True}), 403

    session["passkey_attempts"] += 1
    submitted = str(payload.get("passkey", "")).strip()
    if submitted != session["passkey"]:
        remaining = max(0, MAX_PASSKEY_ATTEMPTS - session["passkey_attempts"])
        if remaining == 0:
            session["blocked"] = True
            return jsonify({"ok": False, "error": "Maximum passkey attempts exceeded. User flagged as BOT.", "locked": True}), 403
        return jsonify({"ok": False, "error": "Incorrect passkey.", "remaining_attempts": remaining}), 403

    session["passkey_attempts"] = 0
    session["passkey_verified"] = True
    return jsonify({"ok": True, "remaining_attempts": MAX_PASSKEY_ATTEMPTS})


@app.get("/api/model/status")
def model_status():
    session, error_response = require_verified_session(request.args.get("session_id", ""))
    if error_response:
        return error_response

    return jsonify(
        {
            "ok": True,
            "model_id": MODEL_CACHE["manifest"]["model_id"],
            "version": MODEL_CACHE["manifest"]["version"],
            "hash": MODEL_CACHE["model_hash_hex"],
            "size_bytes": MODEL_CACHE["model_size_bytes"],
            "cipher_hash": MODEL_CACHE["cipher_hash_hex"],
        }
    )


@app.get("/api/model/wrap-key")
def model_wrap_key():
    session, error_response = require_verified_session(request.args.get("session_id", ""))
    if error_response:
        return error_response

    # Per-session wrapping key: cached encrypted model can be reused, raw model key changes per session.
    wrapped = wrap_model_content_key(
        session_key=session["shared_key"],
        content_key=MODEL_CACHE["content_key"],
        aad=session["id"].encode("utf-8"),
    )
    return jsonify(
        {
            "ok": True,
            "model_id": MODEL_CACHE["manifest"]["model_id"],
            "version": MODEL_CACHE["manifest"]["version"],
            "hash": MODEL_CACHE["model_hash_hex"],
            "signature": MODEL_CACHE["signature_b64"],
            "signature_format": "raw-p1363",
            "wrap_iv": wrapped["iv"],
            "wrapped_key": wrapped["wrapped_key"],
        }
    )


@app.get("/api/model/secure")
def secure_model_bundle():
    session, error_response = require_verified_session(request.args.get("session_id", ""))
    if error_response:
        return error_response

    include_blob = request.args.get("include_blob", "1") != "0"
    # Same encrypted model blob for all clients; content key is wrapped with this session key.
    wrapped = wrap_model_content_key(
        session_key=session["shared_key"],
        content_key=MODEL_CACHE["content_key"],
        aad=session["id"].encode("utf-8"),
    )

    payload = {
        "ok": True,
        "model_id": MODEL_CACHE["manifest"]["model_id"],
        "version": MODEL_CACHE["manifest"]["version"],
        "hash": MODEL_CACHE["model_hash_hex"],
        "signature": MODEL_CACHE["signature_b64"],
        "signature_format": "raw-p1363",
        "wrap_iv": wrapped["iv"],
        "wrapped_key": wrapped["wrapped_key"],
            "size_bytes": MODEL_CACHE["model_size_bytes"],
            "cipher_hash": MODEL_CACHE["cipher_hash_hex"],
        }
    if include_blob:
        payload["model_iv"] = MODEL_CACHE["encrypted_blob"]["iv"]
        payload["model_ciphertext"] = MODEL_CACHE["encrypted_blob"]["ciphertext"]

    return jsonify(payload)


@app.get("/api/aadhaar-images")
def get_aadhaar_images():
    session, error_response = require_verified_session(request.args.get("session_id", ""))
    if error_response:
        return error_response

    aadhaar = str(request.args.get("aadhaar", "")).strip()
    if aadhaar != session["aadhaar"]:
        return jsonify({"ok": False, "error": "Aadhaar mismatch for this session."}), 403

    aadhaar_dir = DATASET_DIR / aadhaar
    if not aadhaar_dir.exists() or not aadhaar_dir.is_dir():
        return jsonify({"ok": False, "error": f"No dataset found for Aadhaar {aadhaar}."}), 404

    allowed_ext = {".jpg", ".jpeg", ".png", ".webp"}
    images = [
        file_path.name
        for file_path in sorted(aadhaar_dir.iterdir())
        if file_path.is_file() and file_path.suffix.lower() in allowed_ext
    ]
    if not images:
        return jsonify({"ok": False, "error": "No usable dataset images found."}), 404

    urls = [
        f"/api/aadhaar-image?session_id={session['id']}&aadhaar={aadhaar}&filename={image_name}"
        for image_name in images
    ]
    return jsonify({"ok": True, "aadhaar": aadhaar, "images": urls})


@app.get("/api/aadhaar-image")
def get_aadhaar_image():
    session, error_response = require_verified_session(request.args.get("session_id", ""))
    if error_response:
        return error_response

    aadhaar = str(request.args.get("aadhaar", "")).strip()
    filename = str(request.args.get("filename", "")).strip()
    if aadhaar != session["aadhaar"]:
        return jsonify({"ok": False, "error": "Aadhaar mismatch for this session."}), 403

    aadhaar_dir = DATASET_DIR / aadhaar
    if not aadhaar_dir.exists():
        return jsonify({"ok": False, "error": "Dataset folder missing for Aadhaar."}), 404

    return send_from_directory(aadhaar_dir, filename)


@app.post("/api/identity/match")
def identity_match():
    payload = request.get_json(force=True)
    session, error_response = require_verified_session(str(payload.get("session_id", "")))
    if error_response:
        return error_response

    if face_recognition is None or cv2 is None:
        return jsonify({"ok": False, "error": "Face verification dependencies are missing."}), 503

    aadhaar = str(payload.get("aadhaar", "")).strip()
    if aadhaar != session["aadhaar"]:
        return jsonify({"ok": False, "error": "Aadhaar mismatch for this session."}), 403

    if aadhaar not in ENCODINGS_CACHE:
        loaded, message = load_encodings_cache()
        if not loaded:
            return jsonify({"ok": False, "error": message}), 500
    enrolled = ENCODINGS_CACHE.get(aadhaar) or []
    if not enrolled:
        return jsonify({"ok": False, "error": f"No enrolled descriptors found for Aadhaar {aadhaar}."}), 404

    image_payload = str(payload.get("image", "")).strip()
    if not image_payload:
        return jsonify({"ok": False, "error": "Missing live image payload."}), 400

    if "," in image_payload and image_payload.startswith("data:"):
        _, image_payload = image_payload.split(",", 1)

    try:
        image_bytes = base64.b64decode(image_payload, validate=True)
    except Exception:
        return jsonify({"ok": False, "error": "Invalid base64 image payload."}), 400

    frame = cv2.imdecode(np.frombuffer(image_bytes, dtype=np.uint8), cv2.IMREAD_COLOR)
    if frame is None:
        return jsonify({"ok": False, "error": "Unable to decode image frame."}), 400

    started_at = time.time()
    rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
    face_locations = face_recognition.face_locations(rgb, model="hog")
    if len(face_locations) == 0:
        return jsonify({"ok": False, "error": "No face detected in live frame."}), 422
    if len(face_locations) > 1:
        return jsonify({"ok": False, "error": "Multiple faces detected. Show only one face."}), 422

    live_encodings = face_recognition.face_encodings(rgb, known_face_locations=face_locations)
    if not live_encodings:
        return jsonify({"ok": False, "error": "Unable to generate live face descriptor."}), 422

    live_encoding = live_encodings[0]
    reference_matrix = np.asarray(enrolled, dtype=np.float32)
    distances = face_recognition.face_distance(reference_matrix, live_encoding)
    min_distance = float(np.min(distances))
    best_index = int(np.argmin(distances))
    tolerance = float(payload.get("tolerance", 0.62))
    matched = min_distance <= tolerance
    elapsed_ms = int((time.time() - started_at) * 1000)

    print(
        "[identity] "
        f"aadhaar={aadhaar} vectors={len(enrolled)} faces={len(face_locations)} "
        f"distance={min_distance:.4f} tolerance={tolerance:.3f} matched={matched} "
        f"time_ms={elapsed_ms}"
    )

    return jsonify(
        {
            "ok": True,
            "matched": matched,
            "distance": min_distance,
            "threshold": tolerance,
            "best_index": best_index,
            "compared_count": len(enrolled),
            "elapsed_ms": elapsed_ms,
            "user": {
                "name": session.get("username", "UIDAI User"),
                "aadhaar": aadhaar,
            },
        }
    )


@app.post("/api/auth/result")
def auth_result():
    payload = request.get_json(force=True)
    session = get_session(str(payload.get("session_id", "")))
    if not session:
        return jsonify({"ok": False, "error": "Session expired. Restart authentication."}), 400
    if session.get("blocked"):
        return jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403
    if not session.get("passkey_verified"):
        return jsonify({"ok": False, "error": "Passkey validation required."}), 403

    matched = bool(payload.get("matched", False))
    liveness_score = float(payload.get("liveness_score", 0))
    distance = float(payload.get("distance", 1))

    if not matched:
        return jsonify(
            {
                "ok": False,
                "error": "Authentication failed.",
                "user": {
                    "name": session.get("username", "UIDAI User"),
                    "aadhaar": session["aadhaar"],
                },
                "metrics": {
                    "liveness_score": liveness_score,
                    "distance": distance,
                },
            }
        ), 401

    return jsonify(
        {
            "ok": True,
            "message": "Authentication successful.",
            "user": {
                "name": session.get("username", "UIDAI User"),
                "aadhaar": session["aadhaar"],
            },
            "metrics": {
                "liveness_score": liveness_score,
                "distance": distance,
            },
        }
    )


def is_port_available(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return sock.connect_ex(("127.0.0.1", port)) != 0


def choose_runtime_port() -> int:
    configured_port = int(os.environ.get("PORT", "5000"))
    if is_port_available(configured_port):
        return configured_port
    if configured_port != 8000 and is_port_available(8000):
        print(f"Port {configured_port} is busy. Switching to 8000.")
        return 8000
    return configured_port


initialize_model_cache()
encodings_ok, encodings_message = load_encodings_cache()
if encodings_ok:
    total_vectors = sum(len(vectors) for vectors in ENCODINGS_CACHE.values())
    print(f"[startup] loaded Aadhaar encodings: users={len(ENCODINGS_CACHE)} vectors={total_vectors}")
else:
    print(f"[startup] warning: {encodings_message}")


if __name__ == "__main__":
    runtime_port = choose_runtime_port()
    print("Starting UIDAI browser-based secure face auth backend...")
    print(f"Backend on http://127.0.0.1:{runtime_port} and http://localhost:{runtime_port}")
    app.run(host="0.0.0.0", port=runtime_port, debug=True)
