from pathlib import Path

def verify_face(reference_path, submitted_path):
    # Optional DeepFace comparison. First use may download model weights.
    try:
        from deepface import DeepFace
        if not Path(reference_path).is_file() or not Path(submitted_path).is_file():
            return False
        result = DeepFace.verify(
            img1_path=reference_path, img2_path=submitted_path,
            model_name="Facenet", detector_backend="opencv",
            enforce_detection=True
        )
        return bool(result.get("verified", False))
    except Exception as exc:
        print("Face verification error:", exc)
        return False
