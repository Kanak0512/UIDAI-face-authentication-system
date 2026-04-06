import base64
import hashlib
import logging
import os
import pickle
import secrets
import socket
import time
from functools import wraps
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as ec_utils
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import Flask, g, jsonify, render_template, request, send_from_directory
from werkzeug.exceptions import HTTPException
from flask_cors import CORS

from encryption import (
    encrypt_json_for_transport,
    encrypt_model_blob_with_content_key,
    generate_model_blob,
    wrap_model_content_key,
)
from auth_repository import SQLiteAuthRepository
from audit_store import SQLiteAuditStore
from session_store import InMemorySessionStore


BASE_DIR = Path(__file__).resolve().parent
MODELS_DIR = BASE_DIR / "models"
DATASET_DIR = BASE_DIR / "dataset"
ENCODINGS_PATH = BASE_DIR / "encodings.pkl"
AUDIT_DB_PATH = BASE_DIR / os.environ.get("AUDIT_DB_FILE", "auth_audit.db")

SESSION_TTL_SECONDS = int(os.environ.get("SESSION_TTL_SECONDS", "1800"))
PASSKEY_TTL_SECONDS = int(os.environ.get("PASSKEY_TTL_SECONDS", "90"))
MAX_PASSKEY_ATTEMPTS = 3
MODEL_MIN_SIZE_BYTES = 5_000_000
AADHAAR_USER_MAP = {
    "123456789012": "Kanak Sankhala",
}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config["DEMO_MODE"] = os.environ.get("DEMO_MODE", "1") == "1"
app.config["PRODUCTION_MODE"] = os.environ.get("PRODUCTION_MODE", "0") == "1"
CORS(app)

SESSION_STORE = InMemorySessionStore()
MODEL_CACHE = {}
ENCODINGS_CACHE = {}
RATE_LIMIT_STATE = {}
AUDIT_STORE = SQLiteAuditStore(AUDIT_DB_PATH)
AUTH_REPO = SQLiteAuthRepository(AUDIT_DB_PATH)

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
LOGGER = logging.getLogger("uidai-auth")

try:
    import cv2
except ImportError:  # pragma: no cover - runtime dependency
    cv2 = None

try:
    import face_recognition
except ImportError:  # pragma: no cover - runtime dependency
    face_recognition = None


def missing_face_verification_dependencies() -> list[str]:
    missing = []
    if cv2 is None:
        missing.append("opencv-python")
    if face_recognition is None:
        missing.append("face_recognition")
    return missing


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
    g.request_id = request.headers.get("X-Request-ID") or secrets.token_hex(12)
    remote = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
    payload = request.get_json(silent=True) if request.method in {"POST", "PUT", "PATCH"} else None
    session_id = (
        request.args.get("session_id")
        or request.form.get("session_id")
        or (payload or {}).get("session_id")
        or ""
    )
    g.session_id = str(session_id).strip()
    if not app.config["PRODUCTION_MODE"]:
        sid_hint = f" session={g.session_id[:8]}..." if g.session_id else ""
        LOGGER.info(
            "[request] id=%s ip=%s%s %s %s",
            g.request_id,
            remote,
            sid_hint,
            request.method,
            request.path,
        )


@app.after_request
def add_security_headers(response):
    request_id = getattr(g, "request_id", None)
    if request_id:
        response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=()"
    return response


def log_event(message: str) -> None:
    if app.config["PRODUCTION_MODE"]:
        return
    request_id = getattr(g, "request_id", "-")
    LOGGER.info("[log] id=%s %s", request_id, message)


def audit_event(
    *,
    stage: str,
    status: str,
    session: dict | None = None,
    aadhaar: str = "",
    details: dict | None = None,
) -> None:
    try:
        session_id = str((session or {}).get("id", "")) if session else ""
        resolved_aadhaar = str(aadhaar or (session or {}).get("aadhaar", ""))
        request_id = getattr(g, "request_id", "")
        severity = _severity_for_status(status)
        AUDIT_STORE.log_event(
            request_id=request_id,
            session_id=session_id,
            aadhaar=resolved_aadhaar,
            stage=stage,
            status=status,
            event_type=stage,
            severity=severity,
            details=details or {},
        )
        if session_id:
            persist_session_state(
                session_id=session_id,
                aadhaar=resolved_aadhaar,
                stage=stage,
                status=status,
                ttl_seconds=SESSION_TTL_SECONDS,
                details=details or {},
                last_error="" if severity == "info" else str((details or {}).get("reason", status)),
            )
    except Exception as exc:  # pragma: no cover - audit logging must not break auth flow
        if not app.config["PRODUCTION_MODE"]:
            log_event(f"audit_log_failed stage={stage} error={exc}")


def _severity_for_status(status: str) -> str:
    status_lower = str(status or "").lower()
    if status_lower in {"ok", "passed", "success"}:
        return "info"
    if status_lower in {"failed", "invalid", "blocked", "expired", "session_expired"}:
        return "error"
    return "warning"


def persist_session_state(
    *,
    session_id: str,
    aadhaar: str,
    stage: str,
    status: str,
    ttl_seconds: int | None = None,
    details: dict | None = None,
    last_error: str = "",
) -> None:
    """Best-effort persistence for auth session telemetry without breaking auth flow."""
    if not session_id:
        return
    try:
        AUTH_REPO.update_session(
            session_id,
            stage=stage,
            status=status,
            ttl_seconds=ttl_seconds,
            request_id=getattr(g, "request_id", ""),
            metadata=details,
            last_error=last_error,
        )
    except Exception as exc:  # pragma: no cover - persistence should never break auth flow
        if not app.config["PRODUCTION_MODE"]:
            log_event(f"session_state_persist_failed session={session_id[:8]}... error={exc}")


def persist_user_record(aadhaar: str, full_name: str) -> None:
    if not aadhaar:
        return
    try:
        AUTH_REPO.upsert_user(aadhaar, full_name)
    except Exception as exc:  # pragma: no cover - persistence should never break auth flow
        if not app.config["PRODUCTION_MODE"]:
            log_event(f"user_persist_failed aadhaar={aadhaar} error={exc}")


def cleanup_sessions() -> None:
    expired_ids = SESSION_STORE.pop_expired_session_ids(
        SESSION_TTL_SECONDS, created_at_key="last_activity"
    )
    removed = len(expired_ids)
    if removed:
        for sid in expired_ids:
            persist_session_state(
                session_id=sid,
                aadhaar="",
                stage="session_cleanup",
                status="expired",
                last_error="session_ttl_expired",
            )
        log_event(f"session_cleanup removed={removed} ttl_seconds={SESSION_TTL_SECONDS}")
    try:
        AUTH_REPO.mark_expired_sessions()
    except Exception as exc:  # pragma: no cover - metadata sweep should not break flow
        if not app.config["PRODUCTION_MODE"]:
            log_event(f"session_repo_expiry_sweep_failed error={exc}")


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
    if not session_id:
        return None
    session = SESSION_STORE.get(str(session_id))
    if not session:
        log_event(f"session_lookup miss session={str(session_id)[:8]}...")
        persist_session_state(
            session_id=str(session_id),
            aadhaar="",
            stage="session_lookup",
            status="session_expired",
            last_error="session_missing",
        )
        return None
    session["last_activity"] = time.time()
    persist_session_state(
        session_id=str(session_id),
        aadhaar=str(session.get("aadhaar", "")),
        stage="session_active",
        status="active",
        ttl_seconds=SESSION_TTL_SECONDS,
        details={"last_activity": session["last_activity"]},
    )
    log_event(f"session_touch session={str(session_id)[:8]}...")
    return session


def check_rate_limit(bucket: str, limit: int, window_seconds: int) -> tuple[bool, int]:
    now = time.time()
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()
    key = f"{bucket}:{ip}"
    history = RATE_LIMIT_STATE.get(key, [])
    history = [timestamp for timestamp in history if now - timestamp < window_seconds]
    if len(history) >= limit:
        retry_after = max(1, int(window_seconds - (now - history[0])))
        RATE_LIMIT_STATE[key] = history
        return False, retry_after
    history.append(now)
    RATE_LIMIT_STATE[key] = history
    return True, 0


def rate_limit(bucket: str, limit: int, window_seconds: int):
    def decorator(func):
        @wraps(func)
        def wrapped(*args, **kwargs):
            allowed, retry_after = check_rate_limit(bucket, limit=limit, window_seconds=window_seconds)
            if not allowed:
                return (
                    jsonify(
                        {
                            "ok": False,
                            "error": "Too many requests. Retry shortly.",
                            "retry_after_seconds": retry_after,
                        }
                    ),
                    429,
                )
            return func(*args, **kwargs)

        return wrapped

    return decorator


def load_encodings_cache() -> tuple[bool, str]:
    global ENCODINGS_CACHE

    missing = missing_face_verification_dependencies()
    if missing:
        return False, f"Face verification dependencies are missing ({', '.join(missing)})."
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
        audit_event(stage="session_guard", status="blocked", session=session)
        return None, (jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403)
    if not session or not session.get("passkey_verified"):
        audit_event(
            stage="session_guard",
            status="passkey_required",
            session=session or None,
            aadhaar=(session or {}).get("aadhaar", ""),
            details={"reason": "passkey_not_verified"},
        )
        return None, (jsonify({"ok": False, "error": "Passkey validation required."}), 403)
    if not session.get("shared_key"):
        audit_event(stage="session_guard", status="channel_not_initialized", session=session)
        return None, (jsonify({"ok": False, "error": "Session key not initialized."}), 403)
    return session, None


@app.get("/")
def index():
    return render_template("index.html", production_mode=app.config["PRODUCTION_MODE"])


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


@app.get("/api/audit/recent")
def audit_recent():
    limit = request.args.get("limit", "25")
    session_id = str(request.args.get("session_id", "")).strip() or None
    try:
        safe_limit = max(1, min(int(limit), 200))
    except ValueError:
        safe_limit = 25

    events = AUDIT_STORE.fetch_recent(limit=safe_limit, session_id=session_id)
    return jsonify({"ok": True, "count": len(events), "events": events})


@app.get("/api/runtime/status")
@app.get("/api/runtime-status")
@app.get("/runtime-status")
def runtime_status():
    missing = missing_face_verification_dependencies()
    return jsonify(
        {
            "status": "ok",
            "ok": True,
            "runtime": "tfjs",
            "model_loaded": True,
            "face_api_models_base": "/models",
            "face_verification_ready": len(missing) == 0,
            "missing_dependencies": missing,
        }
    )


@app.get("/models/<path:filename>")
def serve_models(filename: str):
    return send_from_directory(MODELS_DIR, filename)


@app.post("/api/session/start")
@rate_limit("session_start", limit=25, window_seconds=60)
def start_session():
    payload = request.get_json(force=True)
    aadhaar = str(payload.get("aadhaar", "")).strip()
    if not aadhaar.isdigit() or len(aadhaar) != 12:
        audit_event(
            stage="session_start",
            status="invalid_aadhaar",
            aadhaar=aadhaar,
            details={"reason": "aadhaar_format"},
        )
        return jsonify({"ok": False, "error": "Enter a valid 12-digit Aadhaar number."}), 400

    captcha_question, captcha_answer = create_captcha()
    server_ecdh_key = ec.generate_private_key(ec.SECP256R1())
    session_id = secrets.token_urlsafe(24)

    session_payload = {
        "id": session_id,
        "aadhaar": aadhaar,
        "username": resolve_username(aadhaar),
        "created_at": time.time(),
        "last_activity": time.time(),
        "captcha_answer": captcha_answer,
        "captcha_attempts": 0,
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
    SESSION_STORE.set(session_id, session_payload)
    persist_user_record(aadhaar, session_payload["username"])
    try:
        AUTH_REPO.create_session(
            session_id=session_id,
            aadhaar=aadhaar,
            stage="session_start",
            status="ok",
            ttl_seconds=SESSION_TTL_SECONDS,
            request_id=getattr(g, "request_id", ""),
            metadata={"captcha_length": len(captcha_answer)},
        )
    except Exception as exc:  # pragma: no cover - persistence should never break auth flow
        if not app.config["PRODUCTION_MODE"]:
            log_event(f"session_create_persist_failed session={session_id[:8]}... error={exc}")
    log_event(f"session_created aadhaar={aadhaar} session={session_id[:8]}...")
    audit_event(
        stage="session_start",
        status="ok",
        session=session_payload,
        details={"captcha_length": len(captcha_answer)},
    )

    return jsonify(
        {
            "ok": True,
            "session_id": session_id,
            "captcha": captcha_question,
            "username": session_payload["username"],
            "server_public_key": export_public_key_pem(server_ecdh_key),
            "hkdf_salt": base64.b64encode(session_payload["hkdf_salt"]).decode("utf-8"),
            "signing_public_key": MODEL_CACHE["public_signing_key_pem"],
            "model": {
                "model_id": MODEL_CACHE["manifest"]["model_id"],
                "version": MODEL_CACHE["manifest"]["version"],
                "hash": MODEL_CACHE["model_hash_hex"],
                "size_bytes": MODEL_CACHE["model_size_bytes"],
            },
            "timeouts": {
                "session_ttl_seconds": SESSION_TTL_SECONDS,
                "passkey_ttl_seconds": PASSKEY_TTL_SECONDS,
            },
        }
    )


@app.post("/api/captcha/verify")
def verify_captcha():
    payload = request.get_json(force=True)
    session = get_session(str(payload.get("session_id", "")))
    if not session:
        audit_event(
            stage="captcha_verify",
            status="session_expired",
            details={"reason": "session_missing"},
        )
        return jsonify({"ok": False, "error": "Session expired. Restart authentication."}), 400
    if session.get("blocked"):
        audit_event(stage="captcha_verify", status="blocked", session=session)
        return jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403
    if int(session.get("captcha_attempts", 0)) >= 3:
        session["blocked"] = True
        audit_event(
            stage="captcha_verify",
            status="blocked",
            session=session,
            details={"reason": "captcha_attempts_exhausted"},
        )
        return jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403

    answer = str(payload.get("answer", "")).strip().upper()
    if not answer:
        audit_event(
            stage="captcha_verify",
            status="invalid_input",
            session=session,
            details={"reason": "empty_answer"},
        )
        return jsonify({"ok": False, "error": "Invalid CAPTCHA answer."}), 400

    if answer != str(session["captcha_answer"]).upper():
        session["captcha_attempts"] = int(session.get("captcha_attempts", 0)) + 1
        attempts = int(session.get("captcha_attempts", 0))
        if attempts >= 3:
            session["blocked"] = True
            audit_event(
                stage="captcha_verify",
                status="blocked",
                session=session,
                details={"reason": "captcha_attempts_exhausted", "attempts": attempts},
            )
            return jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403
        audit_event(
            stage="captcha_verify",
            status="failed",
            session=session,
            details={"attempts": attempts},
        )
        return jsonify({"ok": False, "error": "CAPTCHA failed. Access denied."}), 403

    session["captcha_attempts"] = 0
    session["captcha_verified"] = True
    audit_event(stage="captcha_verify", status="ok", session=session)
    return jsonify({"ok": True})


@app.post("/api/captcha/refresh")
def refresh_captcha():
    payload = request.get_json(force=True)
    session = get_session(str(payload.get("session_id", "")))
    if not session:
        audit_event(
            stage="captcha_refresh",
            status="session_expired",
            details={"reason": "session_missing"},
        )
        return jsonify({"ok": False, "error": "Session expired. Restart authentication."}), 400
    if session.get("blocked"):
        audit_event(stage="captcha_refresh", status="blocked", session=session)
        return jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403

    captcha_question, captcha_answer = create_captcha()
    session["captcha_answer"] = captcha_answer
    session["captcha_verified"] = False
    audit_event(stage="captcha_refresh", status="ok", session=session)
    return jsonify({"ok": True, "captcha": captcha_question})


@app.post("/api/get-passkey")
@app.post("/api/get-key")
@app.post("/get-passkey")
@rate_limit("passkey_issue", limit=20, window_seconds=60)
def get_passkey():
    payload = request.get_json(force=True)
    session = get_session(str(payload.get("session_id", "")))
    if not session or not session.get("captcha_verified"):
        audit_event(
            stage="passkey_issue",
            status="captcha_required",
            details={"reason": "captcha_not_verified"},
        )
        return jsonify({"ok": False, "error": "CAPTCHA verification required."}), 403
    if session.get("blocked"):
        audit_event(stage="passkey_issue", status="blocked", session=session)
        return jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403

    client_public_key_pem = str(payload.get("client_public_key", "")).encode("utf-8")
    try:
        client_public_key = serialization.load_pem_public_key(client_public_key_pem)
    except ValueError:
        audit_event(
            stage="passkey_issue",
            status="invalid_client_key",
            session=session,
            details={"reason": "pem_parse_failed"},
        )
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
    session["passkey_verified"] = False
    session["passkey_used"] = False
    session["passkey_session_id"] = str(session.get("id", ""))

    secure_packet = encrypt_json_for_transport(
        {
            "passkey": passkey,
            "expires_in_seconds": PASSKEY_TTL_SECONDS,
            "delivery": "ecdh-aesgcm",
        },
        shared_key,
    )
    log_event(
        f"passkey_issued session={session['id'][:8]}... expires_in={PASSKEY_TTL_SECONDS}s attempts=0"
    )
    audit_event(
        stage="passkey_issue",
        status="ok",
        session=session,
        details={"expires_in_seconds": PASSKEY_TTL_SECONDS},
    )

    response = {"ok": True, "packet": secure_packet}
    if app.config["DEMO_MODE"]:
        response["demo_note"] = "Prototype mode: passkey displayed after secure transport decrypt in browser."
    return jsonify(response)


@app.post("/api/passkey/validate")
@app.post("/api/passkey/verify")
@app.post("/verify-key")
@rate_limit("passkey_validate", limit=30, window_seconds=60)
def validate_passkey():
    payload = request.get_json(force=True)
    requested_session_id = str(payload.get("session_id", ""))
    session = get_session(requested_session_id)
    if not session or not session.get("shared_key"):
        audit_event(
            stage="passkey_verify",
            status="channel_not_initialized",
            details={"reason": "missing_shared_key"},
        )
        return jsonify({"ok": False, "error": "Passkey verification failed."}), 403
    if session.get("blocked"):
        audit_event(stage="passkey_verify", status="blocked", session=session)
        return jsonify({"ok": False, "error": "Passkey verification failed.", "locked": True}), 403
    if str(session.get("id", "")) != requested_session_id:
        audit_event(
            stage="passkey_verify",
            status="session_mismatch",
            session=session,
            details={"reason": "session_id_mismatch"},
        )
        return jsonify({"ok": False, "error": "Passkey verification failed.", "locked": False}), 403
    if str(session.get("passkey_session_id", session.get("id", ""))) != requested_session_id:
        audit_event(
            stage="passkey_verify",
            status="session_mismatch",
            session=session,
            details={"reason": "passkey_session_binding_mismatch"},
        )
        return jsonify({"ok": False, "error": "Passkey verification failed.", "locked": False}), 403
    if int(session.get("passkey_attempts", 0)) >= MAX_PASSKEY_ATTEMPTS:
        session["blocked"] = True
        audit_event(
            stage="passkey_verify",
            status="blocked",
            session=session,
            details={"reason": "attempts_exhausted_precheck"},
        )
        return jsonify({"ok": False, "error": "Passkey verification failed.", "locked": True}), 403
    if session.get("passkey_used"):
        audit_event(
            stage="passkey_verify",
            status="replay_blocked",
            session=session,
            details={"reason": "passkey_already_used"},
        )
        return jsonify({"ok": False, "error": "Passkey verification failed.", "locked": True}), 403
    if time.time() - float(session.get("passkey_issued_at", 0)) > PASSKEY_TTL_SECONDS:
        session["passkey"] = None
        session["passkey_verified"] = False
        log_event(
            f"passkey_expired session={session['id'][:8]}... ttl={PASSKEY_TTL_SECONDS}s"
        )
        audit_event(stage="passkey_verify", status="expired", session=session)
        return (
            jsonify(
                {
                    "ok": False,
                    "error": "Passkey verification failed.",
                    "code": "verification_failed",
                    "locked": False,
                }
            ),
            403,
        )

    session["passkey_attempts"] += 1
    submitted = str(payload.get("passkey", "")).strip()
    if submitted != session["passkey"]:
        remaining = max(0, MAX_PASSKEY_ATTEMPTS - session["passkey_attempts"])
        if remaining == 0:
            session["blocked"] = True
            log_event(f"passkey_blocked session={session['id'][:8]}... attempts_exhausted")
            audit_event(stage="passkey_verify", status="blocked", session=session)
            return jsonify({"ok": False, "error": "Passkey verification failed.", "locked": True}), 403
        log_event(
            f"passkey_invalid session={session['id'][:8]}... remaining={remaining}"
        )
        audit_event(
            stage="passkey_verify",
            status="invalid",
            session=session,
            details={"remaining_attempts": remaining},
        )
        return jsonify({"ok": False, "error": "Passkey verification failed.", "remaining_attempts": remaining}), 403

    session["passkey_attempts"] = 0
    session["passkey_verified"] = True
    session["passkey_used"] = True
    session["passkey"] = None
    session["passkey_issued_at"] = 0
    log_event(f"passkey_verified session={session['id'][:8]}...")
    audit_event(stage="passkey_verify", status="ok", session=session)
    return jsonify({"ok": True, "remaining_attempts": MAX_PASSKEY_ATTEMPTS})


@app.errorhandler(404)
def handle_not_found(error):
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": "API endpoint not found.", "path": request.path}), 404
    return error


@app.errorhandler(405)
def handle_method_not_allowed(error):
    if request.path.startswith("/api/"):
        return (
            jsonify(
                {
                    "ok": False,
                    "error": "Method not allowed for API endpoint.",
                    "path": request.path,
                    "method": request.method,
                }
            ),
            405,
        )
    return error


@app.errorhandler(Exception)
def handle_unexpected_error(error):
    if isinstance(error, HTTPException):
        return error
    if request.path.startswith("/api/"):
        if not app.config["PRODUCTION_MODE"]:
            log_event(f"unhandled_exception path={request.path} error={error}")
        return jsonify({"ok": False, "error": "Internal server error.", "path": request.path}), 500
    raise error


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
            "delivery": {
                "binary_endpoint": "/api/model/secure.bin",
                "json_endpoint": "/api/model/secure",
            },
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
        "delivery_mode": "json-base64",
    }
    if include_blob:
        payload["model_iv"] = MODEL_CACHE["encrypted_blob"]["iv"]
        payload["model_ciphertext"] = MODEL_CACHE["encrypted_blob"]["ciphertext"]

    return jsonify(payload)


@app.get("/api/model/secure.bin")
def secure_model_binary():
    session, error_response = require_verified_session(request.args.get("session_id", ""))
    if error_response:
        return error_response

    encrypted_blob = MODEL_CACHE["encrypted_blob"]
    cipher_bytes = base64.b64decode(encrypted_blob["ciphertext"])
    response = app.response_class(cipher_bytes, mimetype="application/octet-stream")
    response.headers["Content-Disposition"] = 'inline; filename="model.secure.bin"'
    response.headers["X-Model-ID"] = MODEL_CACHE["manifest"]["model_id"]
    response.headers["X-Model-Version"] = MODEL_CACHE["manifest"]["version"]
    response.headers["X-Model-Hash"] = MODEL_CACHE["model_hash_hex"]
    response.headers["X-Model-Cipher-Hash"] = MODEL_CACHE["cipher_hash_hex"]
    response.headers["X-Model-IV"] = encrypted_blob["iv"]
    response.headers["X-Model-Size"] = str(MODEL_CACHE["model_size_bytes"])
    log_event(f"secure_model_binary_served bytes={len(cipher_bytes)}")
    return response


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

    missing = missing_face_verification_dependencies()
    if missing:
        return (
            jsonify(
                {
                    "ok": False,
                    "error": "Face verification dependencies are missing.",
                    "missing_dependencies": missing,
                    "hint": "Install missing packages and restart backend.",
                }
            ),
            503,
        )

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

    if not app.config["PRODUCTION_MODE"]:
        LOGGER.info(
            "[identity] aadhaar=%s vectors=%s faces=%s distance=%.4f tolerance=%.3f matched=%s time_ms=%s",
            aadhaar,
            len(enrolled),
            len(face_locations),
            min_distance,
            tolerance,
            matched,
            elapsed_ms,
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
        audit_event(
            stage="auth_result",
            status="session_expired",
            details={"reason": "session_missing"},
        )
        return jsonify({"ok": False, "error": "Session expired. Restart authentication."}), 400
    if session.get("blocked"):
        audit_event(stage="auth_result", status="blocked", session=session)
        return jsonify({"ok": False, "error": "Session blocked due to suspicious activity."}), 403
    if not session.get("passkey_verified"):
        audit_event(stage="auth_result", status="passkey_required", session=session)
        return jsonify({"ok": False, "error": "Passkey validation required."}), 403

    matched = bool(payload.get("matched", False))
    liveness_score = float(payload.get("liveness_score", 0))
    distance = float(payload.get("distance", 1))

    if not matched:
        audit_event(
            stage="auth_result",
            status="failed",
            session=session,
            details={"distance": distance, "liveness_score": liveness_score},
        )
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

    audit_event(
        stage="auth_result",
        status="ok",
        session=session,
        details={"distance": distance, "liveness_score": liveness_score},
    )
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
        LOGGER.warning("Port %s is busy. Switching to 8000.", configured_port)
        return 8000
    return configured_port


AUDIT_STORE.initialize()
AUTH_REPO.initialize()
AUTH_REPO.mark_expired_sessions()
initialize_model_cache()
encodings_ok, encodings_message = load_encodings_cache()
if encodings_ok:
    total_vectors = sum(len(vectors) for vectors in ENCODINGS_CACHE.values())
    LOGGER.info(
        "[startup] loaded Aadhaar encodings: users=%s vectors=%s",
        len(ENCODINGS_CACHE),
        total_vectors,
    )
else:
    LOGGER.warning("[startup] warning: %s", encodings_message)


if __name__ == "__main__":
    runtime_port = choose_runtime_port()
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1" and not app.config["PRODUCTION_MODE"]
    LOGGER.info("Starting UIDAI browser-based secure face auth backend...")
    LOGGER.info("Backend on http://127.0.0.1:%s and http://localhost:%s", runtime_port, runtime_port)
    app.run(host="0.0.0.0", port=runtime_port, debug=debug_mode)
