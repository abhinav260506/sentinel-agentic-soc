import json
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.repositories.event_repo import event_repo
from app.models.event import SecurityEvent
from app.schemas.event import (
    SecurityEventCreate,
    SecurityEventFilter,
    BulkIngestResponse,
    TrustLevelEnum,
)
from app.normalizers.pipeline import pipeline, compute_dedup_hash
from app.services.ingestion_metrics import ingestion_metrics
from app.services.audit_service import audit_service
from app.core.exceptions import ValidationException
from app.core.logging import get_logger

logger = get_logger(__name__)


class SecurityEventService:
    @staticmethod
    def parse_ndjson(content: str) -> List[Dict[str, Any]]:
        """
        Parse Newline-Delimited JSON (NDJSON) string into a list of dictionaries.
        Skips empty lines, captures JSON decode errors.
        """
        events = []
        lines = content.strip().splitlines()
        for idx, line in enumerate(lines):
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    events.append(parsed)
                else:
                    raise ValidationException(f"Line {idx + 1}: NDJSON entry must be a JSON object")
            except json.JSONDecodeError as e:
                raise ValidationException(f"Line {idx + 1}: Invalid JSON format: {str(e)}")
        return events

    @staticmethod
    def ingest_single(
        db: Session,
        raw_or_normalized: Dict[str, Any],
        trust_level: Optional[TrustLevelEnum] = None,
        actor_id: Optional[int] = None,
        client_ip: Optional[str] = None,
    ) -> Tuple[SecurityEvent, bool]:
        """
        Ingest and normalize a single security event.
        Returns (SecurityEvent, is_duplicate).
        """
        # 1. Run through normalization pipeline
        norm_event = pipeline.normalize(raw_or_normalized, trust_level=trust_level)
        dedup_hash = compute_dedup_hash(norm_event)

        # 2. Check for duplicate by event_id or dedup_hash
        existing = None
        if norm_event.event_id:
            existing = event_repo.get_by_event_id(db, norm_event.event_id)
        if not existing and dedup_hash:
            existing = event_repo.get_by_dedup_hash(db, dedup_hash)

        if existing:
            ingestion_metrics.record_duplicate(1)
            logger.info(f"Duplicate event ignored: event_id={existing.event_id} dedup_hash={dedup_hash[:8]}")
            return existing, True

        # 3. Create database record
        db_obj = SecurityEvent(
            event_id=norm_event.event_id,
            timestamp=norm_event.timestamp or datetime.now(timezone.utc),
            event_type=norm_event.event_type,
            source=norm_event.source,
            severity=norm_event.severity,
            host=norm_event.host,
            user=norm_event.user,
            source_ip=norm_event.source_ip,
            destination_ip=norm_event.destination_ip,
            dest_ip=norm_event.destination_ip,  # backward compatibility
            source_port=norm_event.source_port,
            destination_port=norm_event.destination_port,
            protocol=norm_event.protocol,
            process_name=norm_event.process_name,
            process_id=norm_event.process_id,
            parent_process=norm_event.parent_process,
            command_line=norm_event.command_line,
            file_hash=norm_event.file_hash,
            file_path=norm_event.file_path,
            domain=norm_event.domain,
            url=norm_event.url,
            action=norm_event.action,
            status=norm_event.status,
            raw_event=raw_or_normalized,
            raw_data=raw_or_normalized,  # backward compatibility
            normalized_data=norm_event.model_dump(mode="json"),
            metadata_json=norm_event.metadata,
            trust_level=norm_event.trust_level.value,
            dedup_hash=dedup_hash,
        )

        db.add(db_obj)
        db.commit()
        db.refresh(db_obj)

        ingestion_metrics.record_ingested(
            source=db_obj.source,
            event_type=db_obj.event_type,
            trust_level=db_obj.trust_level,
            count=1,
        )

        return db_obj, False

    @staticmethod
    def ingest_bulk(
        db: Session,
        raw_events: List[Dict[str, Any]],
        trust_level: Optional[TrustLevelEnum] = None,
        actor_id: Optional[int] = None,
        client_ip: Optional[str] = None,
    ) -> BulkIngestResponse:
        """
        Bulk ingestion supporting partial success: valid events are committed,
        duplicates are deduplicated, and malformed entries return structured errors.
        """
        accepted_events = []
        event_ids = []
        errors = []
        duplicate_count = 0

        for idx, raw in enumerate(raw_events):
            try:
                if not isinstance(raw, dict):
                    raise ValueError(f"Event entry must be a dictionary, got {type(raw).__name__}")

                # Normalize & validate schema
                norm = pipeline.normalize(raw, trust_level=trust_level)
                dedup_hash = compute_dedup_hash(norm)

                # Check duplicate
                existing = None
                if norm.event_id:
                    existing = event_repo.get_by_event_id(db, norm.event_id)
                if not existing and dedup_hash:
                    existing = event_repo.get_by_dedup_hash(db, dedup_hash)

                if existing:
                    duplicate_count += 1
                    ingestion_metrics.record_duplicate(1)
                    continue

                db_obj = SecurityEvent(
                    event_id=norm.event_id,
                    timestamp=norm.timestamp or datetime.now(timezone.utc),
                    event_type=norm.event_type,
                    source=norm.source,
                    severity=norm.severity,
                    host=norm.host,
                    user=norm.user,
                    source_ip=norm.source_ip,
                    destination_ip=norm.destination_ip,
                    dest_ip=norm.destination_ip,
                    source_port=norm.source_port,
                    destination_port=norm.destination_port,
                    protocol=norm.protocol,
                    process_name=norm.process_name,
                    process_id=norm.process_id,
                    parent_process=norm.parent_process,
                    command_line=norm.command_line,
                    file_hash=norm.file_hash,
                    file_path=norm.file_path,
                    domain=norm.domain,
                    url=norm.url,
                    action=norm.action,
                    status=norm.status,
                    raw_event=raw,
                    raw_data=raw,
                    normalized_data=norm.model_dump(mode="json"),
                    metadata_json=norm.metadata,
                    trust_level=norm.trust_level.value,
                    dedup_hash=dedup_hash,
                )
                accepted_events.append(db_obj)
                event_ids.append(norm.event_id)

            except Exception as e:
                ingestion_metrics.record_rejected(1)
                errors.append({"index": idx, "error": str(e), "raw_snippet": str(raw)[:150]})

        if accepted_events:
            db.add_all(accepted_events)
            db.commit()
            for obj in accepted_events:
                ingestion_metrics.record_ingested(
                    source=obj.source,
                    event_type=obj.event_type,
                    trust_level=obj.trust_level,
                    count=1,
                )

        status_str = "success"
        if errors and accepted_events:
            status_str = "partial_success"
        elif errors and not accepted_events and not duplicate_count:
            status_str = "failed"

        audit_service.log_action(
            db,
            action="BULK_TELEMETRY_INGESTION",
            resource_type="security_events",
            resource_id=f"count:{len(accepted_events)}",
            user_id=actor_id,
            ip_address=client_ip,
            details={
                "status": status_str,
                "accepted": len(accepted_events),
                "duplicates": duplicate_count,
                "errors_count": len(errors),
            },
        )

        return BulkIngestResponse(
            status=status_str,
            accepted_count=len(accepted_events),
            rejected_count=len(errors),
            duplicate_count=duplicate_count,
            errors=errors,
            event_ids=event_ids,
        )

    @staticmethod
    def list_events(db: Session, filter_params: SecurityEventFilter) -> List[SecurityEvent]:
        return event_repo.filter_events(db, filter_params=filter_params)

    @staticmethod
    def get_event_by_id(db: Session, event_id: str) -> Optional[SecurityEvent]:
        # Try finding by numeric id if it's an integer
        if event_id.isdigit():
            obj = event_repo.get(db, int(event_id))
            if obj:
                return obj
        # Otherwise find by string event_id
        return event_repo.get_by_event_id(db, event_id)


event_service = SecurityEventService()
