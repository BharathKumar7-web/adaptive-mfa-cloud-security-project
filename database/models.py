from datetime import datetime
from database.db import db

class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class SecurityProfile(db.Model):
    __tablename__ = "security_profiles"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), unique=True, nullable=False)
    face_path = db.Column(db.String(255))
    signature_path = db.Column(db.String(255))
    registered_ip = db.Column(db.String(64))
    registered_device = db.Column(db.String(255))

class LoginHistory(db.Model):
    __tablename__ = "login_history"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    ip_address = db.Column(db.String(64))
    device = db.Column(db.String(255))
    risk_score = db.Column(db.Integer, default=0)
    risk_level = db.Column(db.String(20))
    status = db.Column(db.String(30))
    details = db.Column(db.String(255))
    login_time = db.Column(db.DateTime, default=datetime.utcnow)

class OTPChallenge(db.Model):
    __tablename__ = "otp_challenges"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    otp_hash = db.Column(db.String(64), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    attempts = db.Column(db.Integer, default=0)
    used = db.Column(db.Boolean, default=False)
