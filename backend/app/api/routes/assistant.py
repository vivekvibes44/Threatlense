from fastapi import APIRouter, Depends, HTTPException, Request

from app.ai import service as assistant
from app.api.dependencies import CurrentUser, DbSession, get_client_ip, get_current_user
from app.schemas.assistant import AssistantRequest, AssistantResponse, AssistantStatus

router = APIRouter(
    prefix="/assistant", tags=["AI assistant"], dependencies=[Depends(get_current_user)]
)


@router.get("/status", response_model=AssistantStatus)
def assistant_status():
    return assistant.assistant_status()


@router.post("/tasks", response_model=AssistantResponse)
def run_assistant_task(
    payload: AssistantRequest, request: Request, db: DbSession, user: CurrentUser
):
    """Ask the assistant to explain, summarize or compare. It produces text and never acts."""
    try:
        return assistant.run_task(
            db,
            task=payload.task,
            alert_id=payload.alert_id,
            alert_ids=payload.alert_ids,
            incident_id=payload.incident_id,
            technique_id=payload.technique_id,
            focus=payload.focus,
            actor=user,
            ip_address=get_client_ip(request),
        )
    except assistant.AssistantUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
    except assistant.AssistantRateLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from None
    except assistant.AssistantFailedError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from None
    except assistant.RecordNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except assistant.AssistantRequestError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None