from werkzeug.security import check_password_hash
from database.models import User

def verify_login(username, password):
    user = User.query.filter_by(username=username).first()
    if user and check_password_hash(user.password_hash, password):
        return user
    return None
