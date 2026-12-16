from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.api.dependencies import get_current_user
from app.mitre import service as mitre
from app.schemas.mitre import MappingRead, MitreOverview, TacticRead, TechniqueRead

router = APIRouter(
    prefix="/mitre", tags=["MITRE ATT&CK"], dependencies=[Depends(get_current_user)]
)


@router.get("", response_model=MitreOverview)
def overview() -> dict[str, Any]:
    return {
        "source": mitre.source_info(),
        "tactics": mitre.list_tactics(),
        "techniques": mitre.list_techniques(),
    }


@router.get("/tactics", response_model=list[TacticRead])
def tactics():
    return mitre.list_tactics()


@router.get("/techniques", response_model=list[TechniqueRead])
def techniques(tactic: str | None = None):
    return mitre.list_techniques(tactic)


@router.get("/techniques/{technique_id}", response_model=TechniqueRead)
def technique(technique_id: str):
    found = mitre.get_technique(technique_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Technique not found in the local data")
    return found


@router.get("/mappings", response_model=list[MappingRead])
def mappings(kind: str | None = None):
    """Which techniques each detection rule and attack scenario maps to (observed mappings)."""
    return mitre.list_mappings(kind)