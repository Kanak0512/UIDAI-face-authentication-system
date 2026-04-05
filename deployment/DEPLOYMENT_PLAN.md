# Production Deployment Plan

## 1. Runtime architecture

```mermaid
flowchart LR
  U["Browser Client (Aadhaar + Liveness)"] --> A["API Service (Flask app via ASGI wrapper)"]
  A --> D["SQLite (users, auth_sessions, auth_audit_events)"]
  A --> M["Encrypted Model Pipeline (ECDH + AES-GCM + Signature)"]
  A --> F["Face Match + Liveness Engine"]
```

## 2. App server strategy

Current backend is Flask. To support ASGI deployment tools:
- `asgi.py` wraps Flask using `WsgiToAsgi`.
- Production command:
  - `gunicorn -c deployment/gunicorn.conf.py asgi:app`
- Uvicorn-only alternative:
  - `uvicorn asgi:app --host 0.0.0.0 --port 8000 --workers 2`

## 3. Environment management

Use `.env` (from `.env.example`) and inject secrets using deployment platform secret store.

Required variables:
- `FLASK_SECRET_KEY`
- `PRODUCTION_MODE`
- `DEMO_MODE`
- `PORT`
- `SESSION_TTL_SECONDS`
- `PASSKEY_TTL_SECONDS`
- `AUDIT_DB_FILE`
- `LOG_LEVEL`

## 4. Secure key management

- Never commit runtime private keys or `.env` with real values.
- Use environment secrets manager (GitHub Secrets, AWS SSM/Secrets Manager, Azure Key Vault).
- Rotate `FLASK_SECRET_KEY` and signing material periodically.
- Restrict key access to backend runtime identity only.

## 5. Staging vs production

### Staging
- `PRODUCTION_MODE=0`, `DEMO_MODE=1`
- Dataset sanitized and non-production Aadhaar samples
- Verbose logs enabled

### Production
- `PRODUCTION_MODE=1`, `DEMO_MODE=0`
- Strict logging policy, no sensitive payload logging
- Secure transport and limited ingress
- Backup/retention policy for SQLite or migration to managed DB

## 6. Deployment checklist

1. Build image: `docker build -t uidai-auth:latest .`
2. Run smoke tests in staging.
3. Verify CI checks + manual auth flow.
4. Promote same image digest to production.
5. Monitor `/health`, `/api/runtime/status`, and audit event stream.

## 7. FastAPI migration note

If full FastAPI migration is planned later:
- Keep repository and service modules unchanged.
- Replace Flask route layer only.
- Preserve endpoint contracts to avoid frontend breakage.
