# Local Authentication App

Run local face recognition after downloading the encrypted model from the portal.

## Usage

```bash
python local_app/local_auth.py --aadhaar 123456789012 --model "C:\path\to\model.secure" --encodings encodings.pkl
```

## Notes

- The browser only downloads and stores the secured model.
- Webcam, liveness check, and face recognition run locally in this Python app.
- `encodings.pkl` must exist and include the Aadhaar user.
