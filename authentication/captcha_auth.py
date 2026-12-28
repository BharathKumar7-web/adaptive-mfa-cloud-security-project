import secrets

def make_captcha():
    a, b = secrets.randbelow(15) + 1, secrets.randbelow(15) + 1
    return f"{a} + {b} = ?", str(a + b)
