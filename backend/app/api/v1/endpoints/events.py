from typing import List, Optional, Dict, Any, Union
from datetime import datetime
from fastapi import APIRouter, Depends, Request, status, Query, Body, Header
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.event import (
    SecurityEventCreate,
    SecurityEventBatchCreate,
    SecurityEventRead,
    SecurityEventFilter,
    BulkIngestResponse,
    IngestionMetricsResponse,
    TrustLevelEnum,
)
from app.services.event_service import event_service
from app.services.ingestion_metrics import ingestion_metrics
from app.scenarios.catalog import get_synthetic_scenarios
from app.api.deps import require_roles, get_client_ip
from app.core.security import RoleEnum
from app.core.exceptions import EntityNotFoundException, ValidationException
from app.models.user import User

router = APIRouter(prefix="/events", tags=["Security Telemetry & Ingestion"])


@router.post("/", response_model=SecurityEventRead, status_code=status.HTTP_201_CREATED)
def ingest_single_event(
    request: Request,
    event_payload: Dict[str, Any] = Body(..., description="Raw or normalized security telemetry payload"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN])),
) -> SecurityEventRead:
    """
    Ingest and normalize a single security telemetry event.
    Automatically identifies source format, validates schema, applies trust classification, and deduplicates.
    """
    client_ip = get_client_ip(request)
    event, is_dup = event_service.ingest_single(
        db,
        raw_or_normalized=event_payload,
        actor_id=current_user.id,
        client_ip=client_ip,
    )
    return event


@router.post("/bulk", response_model=BulkIngestResponse, status_code=status.HTTP_200_OK)
async def ingest_bulk_events(
    request: Request,
    content_type: Optional[str] = Header(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN])),
) -> BulkIngestResponse:
    """
    Bulk ingest security telemetry events.
    Supports both JSON arrays (`application/json`) and NDJSON streams (`application/x-ndjson` or `text/plain`).
    Handles partial-batch validation and reports per-event error indices.
    """
    client_ip = get_client_ip(request)
    raw_body = await request.body()
    body_str = raw_body.decode("utf-8")

    if not body_str.strip():
        raise ValidationException("Ingest body cannot be empty")

    events: List[Dict[str, Any]] = []

    # Check if NDJSON format
    if content_type and ("ndjson" in content_type or "text/plain" in content_type) or ("\n" in body_str and not body_str.strip().startswith("[")):
        events = event_service.parse_ndjson(body_str)
    else:
        # Standard JSON array or wrapped object
        import json
        try:
            parsed = json.loads(body_str)
            if isinstance(parsed, list):
                events = parsed
            elif isinstance(parsed, dict) and "events" in parsed and isinstance(parsed["events"], list):
                events = parsed["events"]
            elif isinstance(parsed, dict):
                events = [parsed]
            else:
                raise ValidationException("Payload must be a JSON array or object with an 'events' list")
        except json.JSONDecodeError as e:
            raise ValidationException(f"Malformed JSON: {str(e)}")

    if len(events) > 10000:
        raise ValidationException("Maximum bulk batch size is 10,000 events per request")

    return event_service.ingest_bulk(
        db,
        raw_events=events,
        actor_id=current_user.id,
        client_ip=client_ip,
    )


# Backward-compatible alias for Phase 1 tests
@router.post("/ingest", response_model=List[SecurityEventRead], status_code=status.HTTP_201_CREATED)
def ingest_telemetry_legacy(
    request: Request,
    batch: SecurityEventBatchCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN])),
) -> List[SecurityEventRead]:
    """Legacy endpoint for batch ingestion."""
    client_ip = get_client_ip(request)
    raw_list = [ev.model_dump(mode="json") for ev in batch.events]
    result = event_service.ingest_bulk(
        db,
        raw_events=raw_list,
        actor_id=current_user.id,
        client_ip=client_ip,
    )
    if result.status == "failed":
        raise ValidationException("All events in batch were rejected", details=[e["error"] for e in result.errors])

    # Return created events
    return [event_service.get_event_by_id(db, eid) for eid in result.event_ids if event_service.get_event_by_id(db, eid)]


@router.get("/", response_model=List[SecurityEventRead])
def list_events(
    event_type: Optional[str] = Query(None, description="Filter by event type"),
    source: Optional[str] = Query(None, description="Filter by source system"),
    host: Optional[str] = Query(None, description="Filter by host/machine name"),
    user: Optional[str] = Query(None, description="Filter by username"),
    source_ip: Optional[str] = Query(None, description="Filter by source IP"),
    destination_ip: Optional[str] = Query(None, description="Filter by destination IP"),
    trust_level: Optional[TrustLevelEnum] = Query(None, description="Filter by trust classification"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    start_time: Optional[datetime] = Query(None, description="Earliest event timestamp (UTC)"),
    end_time: Optional[datetime] = Query(None, description="Latest event timestamp (UTC)"),
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> List[SecurityEventRead]:
    """Search, filter, and paginate normalized security telemetry events."""
    filter_params = SecurityEventFilter(
        event_type=event_type,
        source=source,
        host=host,
        user=user,
        source_ip=source_ip,
        destination_ip=destination_ip,
        trust_level=trust_level,
        severity=severity,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        offset=offset,
    )
    return event_service.list_events(db, filter_params=filter_params)


@router.get("/metrics", response_model=IngestionMetricsResponse)
def get_metrics(
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> IngestionMetricsResponse:
    """Retrieve real-time telemetry ingestion rates, source breakdowns, and duplicate metrics."""
    return ingestion_metrics.get_metrics()


@router.get("/scenarios", response_model=List[Dict[str, Any]])
def list_scenarios(
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN])
    ),
) -> List[Dict[str, Any]]:
    """List all 10 synthetic attack scenarios available for telemetry simulation and testing."""
    return get_synthetic_scenarios()


@router.post("/scenarios/{scenario_id}/replay", response_model=BulkIngestResponse)
def replay_scenario(
    scenario_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN])
    ),
) -> BulkIngestResponse:
    """
    Replay a synthetic multi-stage attack scenario through the ingestion and normalization pipeline.
    """
    client_ip = get_client_ip(request)
    scenarios = get_synthetic_scenarios()
    matching = next((s for s in scenarios if s["id"] == scenario_id), None)
    if not matching:
        raise EntityNotFoundException("Scenario", scenario_id)

    # Ingest synthetic events with trust_level=SYSTEM_GENERATED
    return event_service.ingest_bulk(
        db,
        raw_events=matching["events"],
        trust_level=TrustLevelEnum.SYSTEM_GENERATED,
        actor_id=current_user.id,
        client_ip=client_ip,
    )


@router.get("/{event_id}", response_model=SecurityEventRead)
def get_event(
    event_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> SecurityEventRead:
    """Retrieve complete event record by event_id or primary key ID."""
    event = event_service.get_event_by_id(db, event_id=event_id)
    if not event:
        raise EntityNotFoundException("SecurityEvent", event_id)
    return event
