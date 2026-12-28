import hashlib, os, secrets, smtplib
from email.message import EmailMessage

def make_otp():
    return f"{secrets.randbelow(900000) + 100000}"

def otp_digest(value):
    return hashlib.sha256(value.encode()).hexdigest()

def deliver_otp(email, otp):
    sender, password = os.getenv("SMTP_EMAIL"), os.getenv("SMTP_PASSWORD")
    if not sender or not password:
        print(f"\n[DEVELOPMENT ONLY] OTP for {email}: {otp}\n")
        return False
    msg = EmailMessage()
    msg["Subject"] = "Adaptive MFA verification code"
    msg["From"], msg["To"] = sender, email
    msg.set_content(f"Your one-time code is {otp}. It expires in five minutes. Do not share it.")
    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
        smtp.login(sender, password)
        smtp.send_message(msg)
    return True
