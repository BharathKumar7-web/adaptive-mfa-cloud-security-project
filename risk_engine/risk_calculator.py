def calculate_risk(unknown_ip, unknown_device, failed_attempts, unusual_location=False):
    score = 0
    if unknown_ip: score += 35
    if unknown_device: score += 35
    if failed_attempts: score += 30
    if unusual_location: score += 25
    score = min(score, 100)
    level = "LOW" if score <= 30 else ("MEDIUM" if score <= 60 else "HIGH")
    return score, level
