# UIDAI Secure Model Delivery + Local Face Authentication

This prototype separates concerns:

- Web portal: secure model delivery only
- Local Python app: webcam access and face authentication

The browser does not run face recognition.

## Components

- Backend: `app.py`, `encryption.py`
- Frontend: `templates/index.html`, `static/css/style.css`, `static/js/app.js`
- Local app: `local_app/local_auth.py`
- Dataset: `dataset/<aadhaar>/...`
- Encodings: `encodings.pkl`

## Secure delivery flow

1. User enters Aadhaar and solves CAPTCHA.
2. Browser requests secure passkey via ECDH transport.
3. User validates passkey (max 3 attempts).
4. Browser checks IndexedDB cache.
5. If cache is invalid/missing, browser downloads encrypted model from `/download-model`.
6. Browser decrypts payload and stores model bytes in IndexedDB (`uidai-edge-face-v1`).
7. Browser triggers real file download (`.secure`) for local app usage.

## Local authentication flow

1. User runs:

```bash
python local_app/local_auth.py --aadhaar 123456789012 --model "C:\path\to\downloaded_model.secure" --encodings encodings.pkl
```

2. Script decrypts model file locally.
3. Script opens webcam using OpenCV.
4. Script extracts live embedding with `face_recognition`.
5. Script compares with Aadhaar embeddings from `encodings.pkl`.
6. Script prints `Authentication Successful` or `Authentication Failed`.

## Key endpoints

- `POST /api/session/start`
- `POST /api/captcha/verify`
- `POST /get-passkey`
- `POST /api/passkey/validate`
- `GET /download-model` (encrypted binary file, requires validated passkey)
- `POST /api/cache/verify`
- `GET /health`

## Run

```bash
pip install -r requirements.txt
python app.py
```

Open: `http://127.0.0.1:5000`
