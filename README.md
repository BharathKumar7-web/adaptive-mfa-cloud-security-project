# Adaptive MFA Cloud Security — Academic Demo

## Features
- User registration and password hashing
- Face and handwritten-signature enrollment
- Risk scoring from IP/device changes and recent failed attempts
- Adaptive factors: LOW = CAPTCHA; MEDIUM = CAPTCHA + OTP; HIGH = CAPTCHA + OTP + face + signature
- Zero Trust access decision and login audit history
- Demo activity page at `/admin`

## 1. Requirements
- Python 3.10 or 3.11 recommended
- VS Code
- MySQL Server + MySQL Workbench (optional for first run; SQLite fallback is configured)
- Webcam for face capture
- Internet connection for first DeepFace model download

## 2. Create environment (Windows PowerShell)
```powershell
python -m venv venv
venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```
If PowerShell blocks activation, use Command Prompt and run `venv\Scripts\activate.bat`.

## 3. Configure environment
Copy `.env.example` to `.env`. For easiest first run, leave DATABASE_URL unset or use:
`DATABASE_URL=sqlite:///adaptive_mfa.db`
For MySQL, create database:
```sql
CREATE DATABASE adaptive_mfa_db;
```
Then set `DATABASE_URL=mysql+pymysql://root:YOUR_PASSWORD@localhost/adaptive_mfa_db`.
Set a long random SECRET_KEY. To enable email OTP, set SMTP_EMAIL and SMTP_PASSWORD to a Gmail address and Gmail App Password. Without SMTP, OTP is printed in the VS Code terminal for local testing only.

## 4. Run
```powershell
python backend/app.py
```
Open http://127.0.0.1:5000

## 5. Test workflow
1. Register an account.
2. Upload a clear face photo and a signature image.
3. Log in with the same browser/device/IP. Expected: LOW risk and CAPTCHA.
4. To test MEDIUM risk, update registered IP in the database so it differs from the current IP:
   `UPDATE security_profiles SET registered_ip='192.0.2.10' WHERE user_id=1;`
   Then log in: CAPTCHA + OTP.
5. To test HIGH risk, also change registered_device to another value. Then complete CAPTCHA, OTP, face and signature.
6. Review login records at `/dashboard` and `/admin`.

## Database tables
- users
- security_profiles
- login_history
- otp_challenges

## Important academic and security limitations
This is a local academic prototype, not a production identity platform. Face matching uses DeepFace and is not liveness detection. Signature matching is a basic image-similarity demonstration, not a validated biometric system. IP/device checks are simplistic and can change on networks or browser updates. The `/admin` route is intentionally a demo and has no admin login. Before any public deployment, add administrator authentication, CSRF protection, rate limiting, HTTPS, secure cookie settings, robust file validation, encrypted biometric storage, retention/deletion controls, monitoring, and proper security testing. Do not use real sensitive biometric data for a public demo.
