import argparse
import pickle
import sys
from pathlib import Path

try:
    import face_recognition
except ImportError as error:  # pragma: no cover - runtime dependency
    raise SystemExit(
        "face_recognition is required to generate Aadhaar encodings. "
        "Install face_recognition and dlib, then rerun encode_faces.py."
    ) from error

import cv2
import numpy as np


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET_DIR = BASE_DIR / "dataset"
DEFAULT_ENCODINGS_PATH = BASE_DIR / "encodings.pkl"
SUPPORTED_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp"}


def resolve_path(path_value: str, base_dir: Path) -> Path:
    path = Path(path_value)
    if path.is_absolute():
        return path
    return (base_dir / path).resolve()


def ensure_dataset_structure(dataset_dir: Path) -> bool:
    if dataset_dir.exists():
        return False
    dataset_dir.mkdir(parents=True, exist_ok=True)
    print(f"[encode] Dataset folder created: {dataset_dir}")
    print("[encode] Add Aadhaar folders with face images, for example:")
    print(f"[encode] {dataset_dir}\\123456789012\\img1.jpg")
    return True


def iter_aadhaar_directories(dataset_dir: Path):
    for path in sorted(dataset_dir.iterdir()):
        if path.is_dir() and path.name.isdigit() and len(path.name) == 12:
            yield path


def encode_dataset(dataset_dir: Path) -> dict:
    encodings = {}
    aadhaar_dirs = list(iter_aadhaar_directories(dataset_dir))
    if not aadhaar_dirs:
        print(f"[encode] No Aadhaar directories found in {dataset_dir}")
        return encodings

    for aadhaar_dir in aadhaar_dirs:
        aadhaar = aadhaar_dir.name
        aadhaar_encodings = []
        print(f"\n[encode] Processing Aadhaar {aadhaar}")

        for image_path in sorted(aadhaar_dir.iterdir()):
            if not image_path.is_file() or image_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue

            image_bgr = cv2.imread(str(image_path))
            if image_bgr is None:
                print(f"[encode] Skipping {image_path.name}: image could not be read")
                continue

            image_rgb = cv2.cvtColor(image_bgr, cv2.COLOR_BGR2RGB)
            face_locations = face_recognition.face_locations(image_rgb, model="hog")
            print(f"[encode] {image_path.name}: detected_faces={len(face_locations)}")

            if not face_locations:
                print(f"[encode] Skipping {image_path.name}: no face detected")
                continue
            if len(face_locations) > 1:
                print(f"[encode] Skipping {image_path.name}: multiple faces detected")
                continue

            image_encodings = face_recognition.face_encodings(
                image_rgb,
                known_face_locations=face_locations,
            )
            if not image_encodings:
                print(f"[encode] Skipping {image_path.name}: face encoding could not be generated")
                continue

            aadhaar_encodings.append(image_encodings[0].astype(np.float32))
            print(f"[encode] Encoded {image_path.name}")

        if aadhaar_encodings:
            encodings[aadhaar] = aadhaar_encodings
            print(f"[encode] Stored {len(aadhaar_encodings)} embeddings for Aadhaar {aadhaar}")
        else:
            print(f"[encode] No usable face images found for Aadhaar {aadhaar}")

    return encodings


def write_encodings(encodings: dict, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("wb") as handle:
        pickle.dump(encodings, handle)
    print(f"[encode] Saved encodings to {output_path}")
    print(f"[encode] Registered Aadhaar identities: {len(encodings)}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Aadhaar face encodings.")
    parser.add_argument("--dataset", default="dataset", help="Dataset folder path")
    parser.add_argument("--output", default="encodings.pkl", help="Output encodings pickle path")
    args = parser.parse_args()

    dataset_dir = resolve_path(args.dataset, BASE_DIR)
    output_path = resolve_path(args.output, BASE_DIR)

    created_now = ensure_dataset_structure(dataset_dir)
    encodings = encode_dataset(dataset_dir)
    write_encodings(encodings, output_path)

    if created_now or not encodings:
        print("[encode] Encodings file generated but contains no identities yet.")
        print("[encode] Add dataset images and rerun encode_faces.py.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
