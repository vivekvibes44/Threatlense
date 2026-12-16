from datetime import datetime
from typing import Any

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator

from app.models.alert import AlertSource, AlertStatus
from app.models.enums import AlertSeverity
from app.models.security_event import EventCategory, EventSeverity, EventStatus, EventType


class RawEvent(BaseModel):
    """Structure and types of an incoming event, before cleaning.

    Several source-specific field names are accepted for the same field.
    Unknown fields are ignored here, but they are still kept in the stored
    raw_event.
    """

    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)

    event_type: EventType = Field(validation_alias=AliasChoices("event_type", "type"))
    timestamp: datetime = Field(
        validation_alias=AliasChoices("timestamp", "ts", "time", "@timestamp")
    )
    source_ip: IPvAnyAddress | None = Field(
        default=None, validation_alias=AliasChoices("source_ip", "src_ip", "srcip")
    )
    destination_ip: IPvAnyAddress | None = Field(
        default=None,
        validation_alias=AliasChoices("destination_ip", "dst_ip", "dest_ip", "dstip"),
    )
    source_port: int | None = Field(
        default=None,
        ge=0,
        le=65535,
        validation_alias=AliasChoices("source_port", "src_port", "sport"),
    )
    destination_port: int | None = Field(
        default=None,
        ge=0,
        le=65535,
        validation_alias=AliasChoices("destination_port", "dst_port", "dest_port", "dport"),
    )
    username: str | None = Field(
        default=None, validation_alias=AliasChoices("username", "user", "account")
    )
    asset_id: str | None = Field(
        default=None,
        validation_alias=AliasChoices("asset_id", "asset", "host", "hostname"),
    )
    action: str | None = None
    status: EventStatus = Field(
        default=EventStatus.UNKNOWN, validation_alias=AliasChoices("status", "outcome", "result")
    )
    severity: EventSeverity = EventSeverity.INFO
    details: dict[str, Any] | None = None

    @field_validator("event_type", "status", "severity", mode="before")
    @classmethod
    def _ignore_case_and_spaces(cls, value: Any) -> Any:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def _strip_spaces(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value


class EventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: EventType
    event_category: EventCategory
    timestamp: datetime
    ingested_at: datetime
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    username: str | None
    asset_id: str | None
    action: str | None
    status: EventStatus
    severity: EventSeverity
    normalized_details: dict[str, Any] | None
    simulation_run_id: int | None


class EventAlertRef(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    severity: AlertSeverity
    status: AlertStatus
    source_type: AlertSource


class EventDetail(EventRead):
    raw_event: dict[str, Any]
    alerts: list[EventAlertRef] = Field(default_factory=list)


class EventIngestRequest(BaseModel):
    events: list[dict[str, Any]] = Field(min_length=1, max_length=1000)


class RejectedEventRead(BaseModel):
    index: int
    errors: list[str]


class EventIngestResponse(BaseModel):
    accepted: int
    rejected: list[RejectedEventRead]
    alerts_created: int
    alerts_updated: int
    incidents_created: int
    incidents_updated: int