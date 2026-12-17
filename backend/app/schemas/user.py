"""Request/response models for users and authentication."""

from pydantic import BaseModel, Field, ConfigDict, field_validator


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: str = Field(max_length=120)
    password: str = Field(min_length=8, max_length=72)

    model_config = ConfigDict(json_schema_extra={
        "examples": [{
            "username": "jane_analyst",
            "email": "jane@example.com",
            "password": "Str0ng!Passw0rd"
        }]
    })

    @field_validator("email")
    @classmethod
    def validate_email(cls, value):
        value = value.strip().lower()

        if "@" not in value or "." not in value.split("@")[-1]:
            raise ValueError("Enter a valid email address")

        return value

    @field_validator("username")
    @classmethod
    def validate_username(cls, value):
        value = value.strip()

        if not value:
            raise ValueError("Username cannot be empty")

        return value


class UserLogin(BaseModel):
    username: str = Field(min_length=1, max_length=50)
    password: str
    captcha_id: str | None = Field(
        default=None,
        max_length=36,
        description="Challenge id from GET /auth/captcha (only when a CAPTCHA is required)."
    )
    captcha_answer: str | None = Field(
        default=None,
        max_length=20,
        description="Text shown in the CAPTCHA image (case-insensitive)."
    )

    model_config = ConfigDict(json_schema_extra={
        "examples": [
            {"username": "demo_analyst", "password": "your-password"},
            {
                "username": "demo_analyst",
                "password": "your-password",
                "captcha_id": "3f1c2a9e-8b7d-4c1e-9a55-0d2b6f4e7a10",
                "captcha_answer": "K7MPQ"
            }
        ]
    })


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    role: str
    is_active: bool

    model_config = ConfigDict(from_attributes=True)
