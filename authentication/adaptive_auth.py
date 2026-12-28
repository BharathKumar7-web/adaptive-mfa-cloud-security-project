def factors_for_risk(level):
    if level == "LOW":
        return ["CAPTCHA"]
    if level == "MEDIUM":
        return ["CAPTCHA", "OTP"]
    if level == "HIGH":
        return ["CAPTCHA", "OTP", "FACE", "SIGNATURE"]
    return []
