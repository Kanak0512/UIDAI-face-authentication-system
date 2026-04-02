Place face-api.js TinyFaceDetector model files in this folder:

- tiny_face_detector_model-weights_manifest.json
- tiny_face_detector_model-shard1

The browser loads them from:

- /models/tiny_face_detector_model-weights_manifest.json
- /models/tiny_face_detector_model-shard1

Without these files, the camera can still request permission, but face detection will not initialize.
