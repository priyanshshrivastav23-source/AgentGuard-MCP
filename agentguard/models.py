from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Role(str, Enum):
    VIEWER = "viewer"
    MANAGER = "manager"
    ADMIN = "admin"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class RequestStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


class AuditOutcome(str, Enum):
    SUCCESS = "success"
    DENIED = "denied"
    INVALID = "invalid"
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class GetCustomerInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    customer_id: int = Field(gt=0, description="Positive integer ID of the customer.")


class UpdateCustomerInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    customer_id: int = Field(gt=0, description="Positive integer ID of the customer.")
    name: str | None = Field(default=None, min_length=1, max_length=100)
    email: str | None = Field(default=None, min_length=3, max_length=254)

    @field_validator("name", "email", mode="before")
    @classmethod
    def strip_strings(cls, value: str | None) -> str | None:
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if "@" not in value or " " in value or value.startswith("@") or value.endswith("@"):
            raise ValueError("Invalid email format.")
        return value

    @model_validator(mode="after")
    def require_at_least_one_field(self) -> "UpdateCustomerInput":
        if self.name is None and self.email is None:
            raise ValueError("At least one of name or email must be provided.")
        return self


class RequestDeleteCustomerInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    customer_id: int = Field(gt=0, description="Positive integer ID of the customer.")
    reason: str = Field(min_length=3, max_length=300, description="Why deletion is requested.")

    @field_validator("reason", mode="before")
    @classmethod
    def strip_reason(cls, value: str) -> str:
        if isinstance(value, str):
            return value.strip()
        return value
