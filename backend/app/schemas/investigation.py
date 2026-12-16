import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.investigation import EvidenceType, InvestigationStatus, NoteType


class InvestigationOpen(BaseModel):
    incident_id: int
    title: str | None = Field(default=None, max_length=200)


class InvestigationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    title: str
    status: InvestigationStatus
    findings: str | None
    conclusion: str | None
    opened_by_user_id: int | None
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None


class InvestigationUpdate(BaseModel):
    status: InvestigationStatus | None = None
    findings: str | None = Field(default=None, max_length=10_000)
    conclusion: str | None = Field(default=None, max_length=10_000)


class NoteCreate(BaseModel):
    content: str = Field(min_length=1, max_length=5000)
    note_type: NoteType = NoteType.NOTE
    mitre_technique: str | None = Field(default=None, max_length=16)

    @field_validator("mitre_technique")
    @classmethod
    def technique_id_format(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"T\d{4}(\.\d{3})?", value.upper()):
            raise ValueError("Use an ATT&CK technique ID such as T1110 or T1110.003")
        return value.upper() if value else value


class NoteRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    author_username: str
    content: str
    note_type: NoteType
    mitre_technique: str | None
    created_at: datetime


class EvidenceCreate(BaseModel):
    evidence_type: EvidenceType
    description: str = Field(min_length=1, max_length=2000)
    related_record_id: int | None = Field(default=None, ge=1)


class EvidenceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    evidence_type: EvidenceType
    description: str
    related_record_type: str | None
    related_record_id: int | None
    collected_by_username: str
    collected_at: datetime


class InvestigationDetail(InvestigationRead):
    notes: list[NoteRead] = Field(default_factory=list)
    evidence: list[EvidenceRead] = Field(default_factory=list)
    mitre: dict[str, Any] = Field(default_factory=dict)  # observed and hypotheses, kept apart


class TimelineItemRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    timestamp: datetime
    kind: str
    title: str
    detail: str | None
    severity: str | None
    actor: str | None
    reference_type: str | None
    reference_id: int | None