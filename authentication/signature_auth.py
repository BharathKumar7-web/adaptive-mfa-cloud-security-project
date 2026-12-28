import cv2
import numpy as np

def verify_signature(reference_path, submitted_path):
    try:
        ref = cv2.imread(reference_path, cv2.IMREAD_GRAYSCALE)
        sample = cv2.imread(submitted_path, cv2.IMREAD_GRAYSCALE)
        if ref is None or sample is None:
            return False
        ref = cv2.resize(ref, (300, 150))
        sample = cv2.resize(sample, (300, 150))
        ref = cv2.threshold(cv2.GaussianBlur(ref, (3, 3), 0), 127, 255, cv2.THRESH_BINARY_INV)[1]
        sample = cv2.threshold(cv2.GaussianBlur(sample, (3, 3), 0), 127, 255, cv2.THRESH_BINARY_INV)[1]
        score = cv2.matchTemplate(ref, sample, cv2.TM_CCOEFF_NORMED)[0][0]
        print("Signature similarity:", float(score))
        return bool(np.isfinite(score) and score >= 0.70)
    except Exception as exc:
        print("Signature verification error:", exc)
        return False
