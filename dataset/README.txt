Add Aadhaar-linked face images here using this structure:

dataset/
  123456789012/
    img_front.jpg
    img_left.jpg
    img_right.jpg
  987654321098/
    img_front.jpg
    img_left.jpg
    img_right.jpg

What is already prepared:
- `dataset/123456789012/` for the uploaded sample person
- `dataset/987654321098/` as a second example Aadhaar identity

Recommended mapping for the uploaded sample images:
- straight-facing photo -> `dataset/123456789012/img_front.jpg`
- left profile / left-looking photo -> `dataset/123456789012/img_left.jpg`
- right profile / right-looking photo -> `dataset/123456789012/img_right.jpg`

Guidelines:
- Each folder name must be a 12-digit Aadhaar number
- Add multiple face images per Aadhaar for better matching
- Use `.jpg`, `.jpeg`, `.png`, or `.webp`
- Keep faces clear, front-facing or slightly rotated, and reasonably well lit

Model usage in this project:
- The protected browser model is downloaded only after CAPTCHA + passkey validation
- The model package is AES-encrypted on the backend and decrypted in the browser
- The decrypted package is cached in IndexedDB
- Face detection uses the local TinyFaceDetector files in `models/`
- Liveness uses local challenge-response motion checks after the secure model unlock
- Aadhaar identity verification uses `encodings.pkl` generated from these dataset folders

After adding images, generate embeddings with:

python encode_faces.py

That creates:

encodings.pkl

The project is already running at:
http://127.0.0.1:5000
