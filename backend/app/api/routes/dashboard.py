from fastapi import APIRouter, Depends, Query

from app.api.dependencies import DbSession, get_current_user
from app.schemas.dashboard import ActivityItem, DashboardSummary, TimelineBucket, TrendPoint
from app.services import dashboard

router = APIRouter(
    prefix="/dashboard", tags=["dashboard"], dependencies=[Depends(get_current_user)]
)


@router.get("/summary", response_model=DashboardSummary)
def summary(db: DbSession):
    return dashboard.summary(db)


@router.get("/events-timeline", response_model=list[TimelineBucket])
def events_timeline(
    db: DbSession,
    minutes: int = Query(60, ge=5, le=1440),
    bucket_minutes: int = Query(5, ge=1, le=60),
):
    return dashboard.events_timeline(db, minutes=minutes, bucket_minutes=bucket_minutes)


@router.get("/incident-trends", response_model=list[TrendPoint])
def incident_trends(db: DbSession, days: int = Query(14, ge=1, le=90)):
    return dashboard.incident_trends(db, days=days)


@router.get("/recent-activity", response_model=list[ActivityItem])
def recent_activity(db: DbSession, limit: int = Query(15, ge=1, le=50)):
    return dashboard.recent_activity(db, limit=limit)