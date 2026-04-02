import argparse
import base64
import json
import pickle
import subprocess
import sys
from pathlib import Path

import cv2
import numpy as np
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

try:
    import face_recognition
except ImportError:
    face_recognition = None


MODEL_KEY = b"UIDAIModelKey123"
MODEL_MIN_BYTES = 5_000_000
MANIFEST_SEPARATOR = b"\n__SECURE_MODEL_PAYLOAD__\n"
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL_PATH = PROJECT_ROOT / "model" / "model.secure"
DEFAULT_ENCODINGS_PATH = PROJECT_ROOT / "encodings.pkl"
DEFAULT_DATASET_PATH = PROJECT_ROOT / "dataset"


def eye_aspect_ratio(points):
    pts = np.array(points, dtype=np.float32)
    vertical_a = np.linalg.norm(pts[1] - pts[5])
    vertical_b = np.linalg.norm(pts[2] - pts[4])
    horizontal = np.linalg.norm(pts[0] - pts[3])
    if horizontal == 0:
        return 0.0
    return (vertical_a + vertical_b) / (2.0 * horizontal)


def load_encodings(encodings_path: Path):
    if not encodings_path.exists():
        raise FileNotFoundError(f"Encodings file not found: {encodings_path}")
    with encodings_path.open("rb") as handle:
        data = pickle.load(handle)
    if not isinstance(data, dict) or not data:
        raise RuntimeError("encodings.pkl is empty or invalid.")
    return data


def resolve_runtime_path(input_path: str, preferred_base: Path) -> Path:
    path = Path(input_path)
    if path.is_absolute():
        return path
    cwd_candidate = (Path.cwd() / path).resolve()
    if cwd_candidate.exists():
        return cwd_candidate
    return (preferred_base / path).resolve()


def ensure_encodings_file(encodings_path: Path, dataset_path: Path) -> None:
    if encodings_path.exists():
        return

    print(f"[local-auth] Encodings file not found: {encodings_path}")
    if not dataset_path.exists():
        dataset_path.mkdir(parents=True, exist_ok=True)
        print(f"[local-auth] Dataset folder created: {dataset_path}")
        raise RuntimeError(
            "Dataset folder was missing and has been created. "
            "Add Aadhaar images and rerun local_auth.py."
        )

    encode_script = PROJECT_ROOT / "encode_faces.py"
    if not encode_script.exists():
        raise RuntimeError(f"encode_faces.py not found at {encode_script}")

    print("[local-auth] Generating encodings automatically...")
    command = [
        sys.executable,
        str(encode_script),
        "--dataset",
        str(dataset_path),
        "--output",
        str(encodings_path),
    ]
    completed = subprocess.run(command, cwd=str(PROJECT_ROOT), check=False)
    if completed.returncode != 0:
        raise RuntimeError(
            "Auto-generation of encodings failed. "
            "Run encode_faces.py manually after checking dataset images."
        )
    if not encodings_path.exists():
        raise RuntimeError("encodings.pkl was not created by encode_faces.py.")
    print(f"[local-auth] Encodings generated: {encodings_path}")


def parse_model_manifest(model_blob: bytes):
    split_index = model_blob.find(MANIFEST_SEPARATOR)
    if split_index == -1:
        raise RuntimeError("Model manifest separator missing.")
    manifest_bytes = model_blob[:split_index]
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except Exception as error:
        raise RuntimeError(f"Unable to parse model manifest: {error}") from error
    return manifest


def decrypt_model_payload_if_needed(payload: bytes):
    # New backend format: decrypted model blob is sent directly.
    if MANIFEST_SEPARATOR in payload:
        return payload, "plain"

    # Backward compatibility: older format where file was IV + encrypted ciphertext.
    if len(payload) <= 16:
        raise RuntimeError("Downloaded model payload is too small and invalid.")

    iv = payload[:16]
    ciphertext = payload[16:]
    cipher = AES.new(MODEL_KEY, AES.MODE_CBC, iv=iv)
    decrypted_base64 = unpad(cipher.decrypt(ciphertext), AES.block_size)
    decrypted_blob = base64.b64decode(decrypted_base64)
    if MANIFEST_SEPARATOR not in decrypted_blob:
        raise RuntimeError("Decrypted model does not contain a valid manifest separator.")
    return decrypted_blob, "encrypted"


def load_model_blob(model_path: Path):
    if not model_path.exists():
        raise FileNotFoundError(f"Model file not found: {model_path}")
    payload = model_path.read_bytes()
    print(f"[local-auth] model file bytes: {len(payload)}")
    if len(payload) < MODEL_MIN_BYTES:
        raise RuntimeError(
            f"Model file is too small ({len(payload)} bytes). Expected approximately 5-7 MB."
        )

    model_blob, mode = decrypt_model_payload_if_needed(payload)
    manifest = parse_model_manifest(model_blob)
    print(f"[local-auth] model load mode: {mode}")
    print(f"[local-auth] model loaded successfully: {len(model_blob)} bytes")
    print(f"[local-auth] model manifest: id={manifest.get('model_id')} version={manifest.get('version')}")
    return model_blob, manifest


def run_local_auth(
    aadhaar: str,
    model_path: Path,
    encodings_path: Path,
    dataset_path: Path,
    tolerance: float,
):
    if face_recognition is None:
        raise RuntimeError(
            "face_recognition is not installed. Install face_recognition and dlib for local authentication."
        )

    _, manifest = load_model_blob(model_path)
    thresholds = manifest.get("thresholds", {})
    min_face_area_ratio = float(thresholds.get("min_face_area_ratio", 0.08))
    required_frame_motion = float(thresholds.get("required_frame_motion", 6.5))
    head_turn_delta_x = float(thresholds.get("head_turn_delta_x", 35))
    forward_area_gain_ratio = float(thresholds.get("forward_area_gain_ratio", 0.12))

    ensure_encodings_file(encodings_path, dataset_path)
    encodings_map = load_encodings(encodings_path)
    if aadhaar not in encodings_map or not encodings_map[aadhaar]:
        raise RuntimeError(f"Aadhaar {aadhaar} was not found in encodings.")

    known_embeddings = [np.array(item, dtype=np.float64) for item in encodings_map[aadhaar]]
    print(f"[local-auth] loaded {len(known_embeddings)} enrolled embeddings for Aadhaar {aadhaar}")
    print("[local-auth] starting webcam. Press SPACE to authenticate. Press Q to quit.")

    cap = cv2.VideoCapture(0)
    if not cap.isOpened():
        raise RuntimeError("Unable to open webcam.")

    liveness_state = {
        "prev_center_x": None,
        "prev_area": None,
        "prev_face_gray": None,
        "motion_passed": False,
        "blink_count": 0,
        "eyes_closed": False,
    }
    frame_counter = 0

    try:
        while True:
            ok, frame_bgr = cap.read()
            if not ok:
                raise RuntimeError("Failed to read frame from webcam.")

            frame_counter += 1
            frame_rgb = cv2.cvtColor(frame_bgr, cv2.COLOR_BGR2RGB)
            face_locations = face_recognition.face_locations(frame_rgb, model="hog")
            faces_count = len(face_locations)
            if frame_counter % 30 == 0:
                print(f"[local-auth] face detection status: {faces_count} face(s)")

            liveness_ok = False
            liveness_message = "No face detected"
            live_encoding = None

            if faces_count == 1:
                top, right, bottom, left = face_locations[0]
                face_width = max(1, right - left)
                face_height = max(1, bottom - top)
                face_area = float(face_width * face_height)
                frame_area = float(frame_bgr.shape[0] * frame_bgr.shape[1])
                area_ratio = face_area / frame_area

                center_x = (left + right) / 2.0
                if liveness_state["prev_center_x"] is not None:
                    if abs(center_x - liveness_state["prev_center_x"]) > head_turn_delta_x:
                        liveness_state["motion_passed"] = True

                if liveness_state["prev_area"] is not None:
                    area_gain = (face_area - liveness_state["prev_area"]) / max(liveness_state["prev_area"], 1.0)
                    if area_gain > forward_area_gain_ratio:
                        liveness_state["motion_passed"] = True

                gray_frame = cv2.cvtColor(frame_bgr, cv2.COLOR_BGR2GRAY)
                face_gray = gray_frame[top:bottom, left:right]
                if face_gray.size > 0:
                    face_gray = cv2.resize(face_gray, (64, 64))
                    if liveness_state["prev_face_gray"] is not None:
                        motion_score = float(np.mean(cv2.absdiff(face_gray, liveness_state["prev_face_gray"])))
                        if motion_score > required_frame_motion:
                            liveness_state["motion_passed"] = True
                    liveness_state["prev_face_gray"] = face_gray

                landmarks = face_recognition.face_landmarks(frame_rgb, [face_locations[0]])
                if landmarks and "left_eye" in landmarks[0] and "right_eye" in landmarks[0]:
                    left_ear = eye_aspect_ratio(landmarks[0]["left_eye"])
                    right_ear = eye_aspect_ratio(landmarks[0]["right_eye"])
                    ear = (left_ear + right_ear) / 2.0
                    if ear < 0.2 and not liveness_state["eyes_closed"]:
                        liveness_state["eyes_closed"] = True
                    if ear > 0.23 and liveness_state["eyes_closed"]:
                        liveness_state["blink_count"] += 1
                        liveness_state["eyes_closed"] = False

                if area_ratio < min_face_area_ratio:
                    liveness_message = "Move closer to camera"
                else:
                    liveness_ok = liveness_state["motion_passed"] or liveness_state["blink_count"] > 0
                    if liveness_ok:
                        liveness_message = "Liveness passed"
                    else:
                        liveness_message = "Perform blink or head movement"

                liveness_state["prev_center_x"] = center_x
                liveness_state["prev_area"] = face_area

                encodings = face_recognition.face_encodings(frame_rgb, known_face_locations=[face_locations[0]])
                if encodings:
                    live_encoding = encodings[0]

                cv2.rectangle(frame_bgr, (left, top), (right, bottom), (20, 120, 255), 2)

            elif faces_count > 1:
                liveness_message = "Multiple faces detected"

            cv2.putText(
                frame_bgr,
                f"Liveness: {liveness_message}",
                (10, 28),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.65,
                (0, 255, 0) if liveness_ok else (0, 200, 255),
                2,
                cv2.LINE_AA,
            )
            cv2.putText(
                frame_bgr,
                f"Blinks: {liveness_state['blink_count']}",
                (10, 56),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.6,
                (255, 255, 255),
                2,
                cv2.LINE_AA,
            )
            cv2.putText(
                frame_bgr,
                "SPACE: authenticate | Q: quit",
                (10, frame_bgr.shape[0] - 16),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.6,
                (255, 255, 255),
                2,
                cv2.LINE_AA,
            )

            cv2.imshow("UIDAI Local Face Authentication", frame_bgr)
            key = cv2.waitKey(1) & 0xFF

            if key == ord("q"):
                print("Authentication cancelled by user.")
                return 1

            if key == 32:  # SPACE
                if faces_count != 1 or live_encoding is None:
                    print("Authentication Failed")
                    print("[local-auth] reason: capture requires exactly one face.")
                    return 2
                if not liveness_ok:
                    print("Spoof Detected")
                    print("[local-auth] reason: liveness check did not pass.")
                    return 3

                distances = face_recognition.face_distance(known_embeddings, live_encoding)
                best_distance = float(np.min(distances))
                is_match = best_distance < tolerance
                print(f"[local-auth] distances: {[round(float(v), 4) for v in distances]}")
                print(
                    f"[local-auth] best distance: {best_distance:.4f}, "
                    f"tolerance: {tolerance:.2f}, match: {is_match}"
                )

                if is_match:
                    print("Authentication Successful")
                    return 0
                print("Authentication Failed")
                return 2
    finally:
        cap.release()
        cv2.destroyAllWindows()


def main():
    parser = argparse.ArgumentParser(description="Local UIDAI face authentication runner.")
    parser.add_argument("--aadhaar", required=True, help="12-digit Aadhaar ID to verify")
    parser.add_argument(
        "--model",
        default=str(Path("model") / "model.secure"),
        help="Path to downloaded model file (model.secure)",
    )
    parser.add_argument(
        "--encodings",
        default="encodings.pkl",
        help="Path to encodings.pkl generated from dataset",
    )
    parser.add_argument(
        "--dataset",
        default="dataset",
        help="Path to dataset folder (Aadhaar-wise images)",
    )
    parser.add_argument("--tolerance", type=float, default=0.6, help="Face match tolerance")
    args = parser.parse_args()

    if not args.aadhaar.isdigit() or len(args.aadhaar) != 12:
        print("Authentication Failed: Aadhaar must be a 12-digit number.")
        return 1

    model_path = resolve_runtime_path(args.model, PROJECT_ROOT)
    encodings_path = resolve_runtime_path(args.encodings, PROJECT_ROOT)
    dataset_path = resolve_runtime_path(args.dataset, PROJECT_ROOT)

    try:
        return run_local_auth(
            aadhaar=args.aadhaar,
            model_path=model_path,
            encodings_path=encodings_path,
            dataset_path=dataset_path,
            tolerance=args.tolerance,
        )
    except Exception as error:
        print(f"Authentication Failed: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
