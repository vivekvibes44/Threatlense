from typing import Any

from pydantic import BaseModel


class TacticRead(BaseModel):
    id: str
    name: str
    description: str


class TacticRef(BaseModel):
    id: str
    name: str


class TechniqueRead(BaseModel):
    id: str
    name: str
    parent: str | None
    tactics: list[TacticRef]
    description: str
    url: str


class MappingRead(BaseModel):
    kind: str
    key: str
    techniques: list[str]
    mapping_type: str


class MitreOverview(BaseModel):
    source: dict[str, Any]
    tactics: list[TacticRead]
    techniques: list[TechniqueRead]