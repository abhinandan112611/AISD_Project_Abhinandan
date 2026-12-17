"""User registration and password authentication."""

from sqlalchemy.orm import Session

from app.models.user import User
from app.security.password import hash_password, verify_password


# Hash of a random throw-away value, used to equalise timing for unknown users
_DUMMY_HASH = hash_password("timing-equaliser-not-a-real-password")


# --------------------------------
# USER REGISTRATION
# --------------------------------

def register_user(
    db: Session,
    username: str,
    email: str,
    password: str
):
    """Create a user; raises ValueError if the username or email is taken."""
    # Check whether username already exists
    existing_username = db.query(User).filter(
        User.username == username
    ).first()

    if existing_username:
        raise ValueError("Username already exists")

    # Check whether email already exists
    existing_email = db.query(User).filter(
        User.email == email
    ).first()

    if existing_email:
        raise ValueError("Email already registered")

    # Hash the password
    hashed_password = hash_password(password)

    # Create new user
    new_user = User(
        username=username,
        email=email,
        password_hash=hashed_password
    )

    # Save user in PostgreSQL
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return new_user


# --------------------------------
# USER AUTHENTICATION
# --------------------------------

def authenticate_user(
    db: Session,
    username: str,
    password: str
):
    """Return the active user if the password is right, otherwise None."""
    # Find user by username
    user = db.query(User).filter(
        User.username == username
    ).first()

    # Unknown user: still run one bcrypt check so the response time does
    # not reveal whether the account exists
    if not user:
        verify_password(password, _DUMMY_HASH)
        return None

    # Check whether account is active
    if not user.is_active:
        return None

    # Verify password
    if not verify_password(password, user.password_hash):
        return None

    return user
