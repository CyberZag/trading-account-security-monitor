"""Validated schemas for the project's synthetic security telemetry."""

from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator


class SyntheticEvent(BaseModel):
    """Fields shared by all synthetic event types.

    Timestamps must include a UTC offset of zero, making event-time comparisons
    explicit and avoiding accidental comparisons of local timestamps.
    """

    event_id: UUID
    timestamp: datetime
    account_id: str = Field(min_length=1)
    ip_address: str = Field(min_length=1)
    device_id: str = Field(min_length=1)
    data_source: Literal["synthetic"] = "synthetic"

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_be_utc(cls, value: datetime) -> datetime:
        """Reject naive or non-UTC timestamps."""
        if value.tzinfo is None or value.utcoffset() != timedelta(0):
            raise ValueError("timestamp must be timezone-aware UTC")
        return value


class IdentityEvent(SyntheticEvent):
    """A successful account sign-in enriched with approximate location."""

    city: str = Field(min_length=1)
    country: str = Field(min_length=2)
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)


class AuthenticationEvent(SyntheticEvent):
    """An MFA push outcome or completed account login.

    A successful login is represented separately from the enriched identity
    telemetry so MFA sequences can be analyzed without inventing location data.
    """

    outcome: Literal["mfa_push_denied", "mfa_push_timeout", "login_success"]
    method: Literal["push", "password"]


class TradeEvent(SyntheticEvent):
    """A synthetic order placement or cancellation event."""

    instrument: str = Field(min_length=1)
    side: Literal["buy", "sell"]
    quantity: int = Field(gt=0)
    price: float = Field(gt=0)
    order_type: Literal["market", "limit"]
    event_type: Literal["order_placed", "order_cancelled"] = "order_placed"


class AccountChangeEvent(SyntheticEvent):
    """A security-relevant change to an account setting or recovery method."""

    change_type: Literal[
        "password_reset",
        "mfa_method_added",
        "recovery_email_changed",
        "api_key_created",
        "withdrawal_destination_added",
    ]
    change_detail: str = Field(min_length=1)
