import os, base64, uuid
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash
from werkzeug.utils import secure_filename

from backend.config import Config
from database.db import db
from database.models import User, SecurityProfile, LoginHistory, OTPChallenge
from authentication.password_auth import verify_login
from authentication.captcha_auth import make_captcha
from authentication.otp_auth import make_otp, otp_digest, deliver_otp
from authentication.face_auth import verify_face
from authentication.signature_auth import verify_signature
from authentication.adaptive_auth import factors_for_risk
from risk_engine.risk_calculator import calculate_risk
from zero_trust.policy_engine import decide_access

BASE = Path(__file__).resolve().parent.parent
UPLOADS = BASE / "uploads"
UPLOADS.mkdir(exist_ok=True)

app = Flask(__name__, template_folder="../frontend/templates", static_folder="../frontend/static")
app.config.from_object(Config)
app.config["UPLOAD_FOLDER"] = str(UPLOADS)
db.init_app(app)

with app.app_context():
    import database.models
    db.create_all()

def client_ip():
    # Do not trust forwarded headers unless a trusted reverse proxy is configured.
    return request.remote_addr or "unknown"

def device_info():
    return request.headers.get("User-Agent", "unknown")[:250]

def save_data_image(data_url, prefix):
    if not data_url or "," not in data_url:
        raise ValueError("Image data is missing")
    header, encoded = data_url.split(",", 1)
    if not header.startswith("data:image/"):
        raise ValueError("Only image data is accepted")
    raw = base64.b64decode(encoded, validate=True)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("Image is too large")
    name = f"{prefix}_{uuid.uuid4().hex}.png"
    path = UPLOADS / name
    path.write_bytes(raw)
    return str(path)

def logged_in_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def pending_required(factor):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not session.get("pending_user_id") or session.get("factors", [None])[session.get("factor_index", 0)] != factor:
                flash("Complete the previous verification step first.", "error")
                return redirect(url_for("login"))
            return fn(*args, **kwargs)
        return wrapped
    return decorator

def log_event(user_id, score, level, status, details):
    db.session.add(LoginHistory(user_id=user_id, ip_address=client_ip(), device=device_info(),
                                risk_score=score, risk_level=level, status=status, details=details))
    db.session.commit()

def advance_factor(completed):
    done = session.get("completed", [])
    if completed not in done:
        done.append(completed)
    session["completed"] = done
    session["factor_index"] = session.get("factor_index", 0) + 1
    factors = session.get("factors", [])
    if session["factor_index"] >= len(factors):
        user_id = session["pending_user_id"]
        ok, reason = decide_access(True, factors, done, session["risk_score"])
        log_event(user_id, session["risk_score"], session["risk_level"],
                  "ALLOWED" if ok else "DENIED", reason)
        session.clear()
        if ok:
            session["user_id"] = user_id
            return redirect(url_for("dashboard"))
        flash(reason, "error")
        return redirect(url_for("login"))
    return redirect(url_for("next_factor"))

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not all([name, username, email, password]) or len(password) < 8:
            flash("Enter all details. Password must contain at least 8 characters.", "error")
            return render_template("register.html")
        if User.query.filter((User.username == username) | (User.email == email)).first():
            flash("Username or email already exists.", "error")
            return render_template("register.html")
        user = User(full_name=name, username=username, email=email,
                    password_hash=generate_password_hash(password))
        db.session.add(user)
        db.session.commit()
        session["enroll_user_id"] = user.id
        flash("Account created. Register your face and signature.", "success")
        return redirect(url_for("setup_security"))
    return render_template("register.html")

@app.route("/setup-security", methods=["GET", "POST"])
def setup_security():
    user_id = session.get("enroll_user_id")
    if not user_id:
        return redirect(url_for("register"))
    if request.method == "POST":
        face, signature = request.files.get("face"), request.files.get("signature")
        if not face or not signature or not face.filename or not signature.filename:
            flash("Choose both face and signature image files.", "error")
            return render_template("setup_security.html")
        allowed = {".png", ".jpg", ".jpeg"}
        if Path(secure_filename(face.filename)).suffix.lower() not in allowed or Path(secure_filename(signature.filename)).suffix.lower() not in allowed:
            flash("Use PNG, JPG or JPEG images.", "error")
            return render_template("setup_security.html")
        face_name = f"face_{user_id}_{uuid.uuid4().hex}{Path(face.filename).suffix.lower()}"
        sig_name = f"signature_{user_id}_{uuid.uuid4().hex}{Path(signature.filename).suffix.lower()}"
        face.save(UPLOADS / face_name)
        signature.save(UPLOADS / sig_name)
        profile = SecurityProfile(user_id=user_id, face_path=str(UPLOADS / face_name),
                                  signature_path=str(UPLOADS / sig_name),
                                  registered_ip=client_ip(), registered_device=device_info())
        db.session.add(profile)
        db.session.commit()
        session.pop("enroll_user_id", None)
        flash("Security profile saved. You can now log in.", "success")
        return redirect(url_for("login"))
    return render_template("setup_security.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username, password = request.form.get("username", ""), request.form.get("password", "")
        user = verify_login(username, password)
        if not user:
            flash("Invalid username or password.", "error")
            return render_template("login.html")
        profile = SecurityProfile.query.filter_by(user_id=user.id).first()
        if not profile:
            flash("Security profile is missing. Register again or contact the administrator.", "error")
            return render_template("login.html")
        failures = LoginHistory.query.filter(
            LoginHistory.user_id == user.id, LoginHistory.status == "FAILED",
            LoginHistory.login_time >= datetime.utcnow() - timedelta(minutes=15)
        ).count()
        score, level = calculate_risk(client_ip() != profile.registered_ip,
                                      device_info() != profile.registered_device,
                                      failures >= 3)
        factors = factors_for_risk(level)
        session["pending_user_id"] = user.id
        session["risk_score"], session["risk_level"] = score, level
        session["factors"], session["factor_index"], session["completed"] = factors, 0, []
        return redirect(url_for("next_factor"))
    return render_template("login.html")

@app.route("/verify/next")
def next_factor():
    if not session.get("pending_user_id"):
        return redirect(url_for("login"))
    factors = session.get("factors", [])
    index = session.get("factor_index", 0)
    if index >= len(factors):
        return redirect(url_for("login"))
    return redirect(url_for({"CAPTCHA":"captcha", "OTP":"otp", "FACE":"face", "SIGNATURE":"signature"}[factors[index]]))

@app.route("/captcha", methods=["GET", "POST"])
@pending_required("CAPTCHA")
def captcha():
    if request.method == "GET":
        q, answer = make_captcha()
        session["captcha_answer"] = answer
        return render_template("captcha.html", question=q)
    if request.form.get("answer", "").strip() != session.get("captcha_answer"):
        session.pop("captcha_answer", None)
        flash("Incorrect CAPTCHA. Log in again.", "error")
        session.pop("pending_user_id", None)
        return redirect(url_for("login"))
    session.pop("captcha_answer", None)
    return advance_factor("CAPTCHA")

@app.route("/otp", methods=["GET", "POST"])
@pending_required("OTP")
def otp():
    user = db.session.get(User, session["pending_user_id"])
    if request.method == "GET":
        otp_value = make_otp()
        challenge = OTPChallenge(user_id=user.id, otp_hash=otp_digest(otp_value),
                                 expires_at=datetime.utcnow() + timedelta(minutes=5))
        db.session.add(challenge)
        db.session.commit()
        try:
            sent = deliver_otp(user.email, otp_value)
            if not sent:
                flash("Development mode: OTP is printed in the VS Code terminal.", "info")
        except Exception as exc:
            app.logger.exception("OTP delivery failed")
            flash("Email delivery failed. Check SMTP settings and try again.", "error")
        return render_template("otp.html")
    challenge = OTPChallenge.query.filter_by(user_id=user.id, used=False).order_by(OTPChallenge.id.desc()).first()
    if not challenge or challenge.expires_at < datetime.utcnow() or challenge.attempts >= 5:
        flash("OTP expired or maximum attempts reached. Log in again.", "error")
        session.pop("pending_user_id", None)
        return redirect(url_for("login"))
    challenge.attempts += 1
    if otp_digest(request.form.get("otp", "")) != challenge.otp_hash:
        db.session.commit()
        flash("Incorrect OTP.", "error")
        return render_template("otp.html")
    challenge.used = True
    db.session.commit()
    return advance_factor("OTP")

@app.route("/face", methods=["GET", "POST"])
@pending_required("FACE")
def face():
    profile = SecurityProfile.query.filter_by(user_id=session["pending_user_id"]).first()
    if request.method == "POST":
        try:
            path = save_data_image(request.form.get("face_image"), "login_face")
            valid = verify_face(profile.face_path, path)
            Path(path).unlink(missing_ok=True)
            if valid:
                return advance_factor("FACE")
        except Exception as exc:
            app.logger.warning("Face submission failed: %s", exc)
        flash("Face verification failed. Log in again.", "error")
        session.pop("pending_user_id", None)
        return redirect(url_for("login"))
    return render_template("face.html")

@app.route("/signature", methods=["GET", "POST"])
@pending_required("SIGNATURE")
def signature():
    profile = SecurityProfile.query.filter_by(user_id=session["pending_user_id"]).first()
    if request.method == "POST":
        try:
            path = save_data_image(request.form.get("signature_image"), "login_signature")
            valid = verify_signature(profile.signature_path, path)
            Path(path).unlink(missing_ok=True)
            if valid:
                return advance_factor("SIGNATURE")
        except Exception as exc:
            app.logger.warning("Signature submission failed: %s", exc)
        flash("Signature verification failed. Log in again.", "error")
        session.pop("pending_user_id", None)
        return redirect(url_for("login"))
    return render_template("signature.html")

@app.route("/dashboard")
@logged_in_required
def dashboard():
    user = db.session.get(User, session["user_id"])
    history = LoginHistory.query.filter_by(user_id=user.id).order_by(LoginHistory.login_time.desc()).limit(10).all()
    return render_template("dashboard.html", user=user, history=history)

@app.route("/admin")
def admin():
    # Demo-only view; add real administrator authentication before deployment.
    logs = LoginHistory.query.order_by(LoginHistory.login_time.desc()).limit(100).all()
    return render_template("admin.html", logs=logs)

@app.route("/logout")
def logout():
    session.clear()
    flash("You have logged out.", "success")
    return redirect(url_for("home"))

@app.errorhandler(413)
def too_large(_):
    return "Upload too large. Maximum request size is 5 MB.", 413

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
