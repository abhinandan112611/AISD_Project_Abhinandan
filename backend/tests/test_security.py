
from jose import jwt

from app.config import settings
from app.security.password import hash_password, verify_password
from app.security.jwt import create_access_token


def test_password_hashing():
    password = "TestPassword123!"

    hashed = hash_password(password)

    assert hashed != password
    assert verify_password(password, hashed)
    assert not verify_password("WrongPassword123!", hashed)


def test_jwt_token():
    user_id = 1

    token = create_access_token(user_id)

    decoded = jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[settings.JWT_ALGORITHM]
    )

    assert decoded["sub"] == str(user_id)
    assert "exp" in decoded
