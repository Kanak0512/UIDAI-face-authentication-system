# 🧠 AI Face Authentication System (UIDAI-Inspired)

## 📌 Overview
This project is a browser-based face authentication system using AI, computer vision, and encrypted ML models. It simulates Aadhaar-style identity verification with liveness detection and face recognition.

## 🚀 Features
- Aadhaar + CAPTCHA authentication flow
- Secure decryption key for ML model loading
- Encrypted model execution in browser
- Real-time camera access (WebRTC)
- Liveness detection (eye blink + head movement)
- Face recognition using face-api.js
- Dataset-based identity matching
- IndexedDB caching for performance

## 🔄 Flow
Aadhaar → CAPTCHA → Decryption Key → Camera → Liveness Check → Face Match → Result

## 🧠 Tech Stack
HTML, CSS, JavaScript, face-api.js, TensorFlow.js, WebRTC, IndexedDB, AES Encryption

## 🔐 Security
- Encrypted ML model
- Browser-side inference only
- Anti-spoof liveness detection

## 🎯 Result
Authentication Successful / Failed based on face match + liveness check
