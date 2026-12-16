from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.dependencies import DbSession, Pagination, get_current_user
from app.models.threat_indicator import IndicatorType, Reputation
from app.schemas.common import Page, make_page
from app.schemas.threat_intel import IndicatorRead, LookupResponseRead, ThreatIntelStatus
from app.threat_intel import service as threat_intel

router = APIRouter(
    prefix="/threat-intelligence",
    tags=["threat intelligence"],
    dependencies=[Depends(get_current_user)],
)


@router.get("/status", response_model=ThreatIntelStatus)
def intel_status() -> dict[str, Any]:
    return {
        "providers": threat_intel.configured_provider_names(),
        "notice": (
            "The built-in indicator list is demonstration data: fictional addresses, domains "
            "and hashes, not verified real-world threats. External providers are used only "
            "when API keys are configured."
        ),
    }


@router.get("/indicators", response_model=Page[IndicatorRead])
def list_indicators(
    db: DbSession,
    page: Pagination,
    indicator_type: IndicatorType | None = None,
    reputation: Reputation | None = None,
    q: str | None = Query(default=None, max_length=100),
) -> dict[str, Any]:
    items, total = threat_intel.list_indicators(
        db, indicator_type=indicator_type, reputation=reputation, query=q,
        limit=page.limit, offset=page.offset,
    )
    return make_page(items, total, page.limit, page.offset)


@router.get("/lookup", response_model=LookupResponseRead)
def lookup_indicator(
    db: DbSession,
    value: str = Query(min_length=1, max_length=255),
    include_external: bool = False,
):
    """Look up an IP address, domain or file hash."""
    try:
        return threat_intel.lookup(db, value, include_external=include_external)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None