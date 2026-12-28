def decide_access(password_ok, required_factors, completed_factors, risk_score):
    if not password_ok:
        return False, "Password verification failed"
    if risk_score > 80:
        return False, "Risk score exceeded the configured deny threshold"
    missing = [factor for factor in required_factors if factor not in completed_factors]
    if missing:
        return False, "Required verification is incomplete: " + ", ".join(missing)
    return True, "All required checks passed"
