from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request

from app.api.dependencies import CurrentUser, DbSession, Pagination, get_client_ip, get_current_user
from app.models.simulation_run import SimulationStatus
from app.schemas.common import Page, make_page
from app.schemas.simulation import ScenarioRead, SimulationRunRead, SimulationStartRequest
from app.simulator.manager import (
    SimulationError,
    SimulationLimitError,
    SimulationManager,
    get_run,
    list_runs,
    simulation_manager,
)
from app.simulator import unsw
from app.simulator.scenarios import SCENARIO_INFO, SCENARIO_KEYS

router = APIRouter(
    prefix="/simulations", tags=["simulations"], dependencies=[Depends(get_current_user)]
)


def get_manager() -> SimulationManager:
    return simulation_manager


Manager = Annotated[SimulationManager, Depends(get_manager)]


@router.get("/scenarios", response_model=list[ScenarioRead])
def list_scenarios() -> list[dict[str, Any]]:
    return [{"key": key, **SCENARIO_INFO[key]} for key in SCENARIO_KEYS] + unsw.info()


@router.get("", response_model=Page[SimulationRunRead])
def list_simulations(
    db: DbSession, page: Pagination, status: SimulationStatus | None = None
) -> dict[str, Any]:
    items, total = list_runs(db, status=status, limit=page.limit, offset=page.offset)
    return make_page(items, total, page.limit, page.offset)


@router.post("", response_model=SimulationRunRead, status_code=201)
def start_simulation(
    payload: SimulationStartRequest,
    request: Request,
    db: DbSession,
    user: CurrentUser,
    manager: Manager,
):
    try:
        return manager.start(
            db,
            mode=payload.mode,
            scenario=payload.scenario,
            requested_config=payload.model_dump(exclude={"mode", "scenario"}, exclude_none=True),
            actor=user,
            ip_address=get_client_ip(request),
        )
    except SimulationLimitError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except SimulationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@router.get("/{run_id}", response_model=SimulationRunRead)
def read_simulation(run_id: int, db: DbSession):
    run = get_run(db, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Simulation not found")
    return run


@router.post("/{run_id}/stop", response_model=SimulationRunRead)
def stop_simulation(
    run_id: int, request: Request, db: DbSession, user: CurrentUser, manager: Manager
):
    run = get_run(db, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Simulation not found")
    try:
        return manager.stop(db, run, actor=user, ip_address=get_client_ip(request))
    except SimulationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None