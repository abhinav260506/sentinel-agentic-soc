import time
from threading import Lock
from typing import Dict, Optional
from datetime import datetime, timezone
from app.schemas.event import IngestionMetricsResponse


class IngestionMetricsService:
    def __init__(self):
        self._lock = Lock()
        self.total_ingested: int = 0
        self.total_duplicates: int = 0
        self.total_rejected: int = 0
        self.by_source: Dict[str, int] = {}
        self.by_event_type: Dict[str, int] = {}
        self.by_trust_level: Dict[str, int] = {}
        self.start_time: float = time.time()
        self.last_ingested_at: Optional[str] = None

    def record_ingested(self, source: str, event_type: str, trust_level: str, count: int = 1):
        with self._lock:
            self.total_ingested += count
            self.by_source[source] = self.by_source.get(source, 0) + count
            self.by_event_type[event_type] = self.by_event_type.get(event_type, 0) + count
            self.by_trust_level[trust_level] = self.by_trust_level.get(trust_level, 0) + count
            self.last_ingested_at = datetime.now(timezone.utc).isoformat()

    def record_duplicate(self, count: int = 1):
        with self._lock:
            self.total_duplicates += count

    def record_rejected(self, count: int = 1):
        with self._lock:
            self.total_rejected += count

    def get_metrics(self) -> IngestionMetricsResponse:
        with self._lock:
            elapsed = max(time.time() - self.start_time, 1.0)
            rate = round(self.total_ingested / elapsed, 2)
            return IngestionMetricsResponse(
                total_ingested=self.total_ingested,
                total_duplicates_skipped=self.total_duplicates,
                total_rejected=self.total_rejected,
                by_source=dict(self.by_source),
                by_event_type=dict(self.by_event_type),
                by_trust_level=dict(self.by_trust_level),
                ingestion_rate_per_sec=rate,
                last_ingested_at=self.last_ingested_at,
            )

    def reset(self):
        with self._lock:
            self.total_ingested = 0
            self.total_duplicates = 0
            self.total_rejected = 0
            self.by_source.clear()
            self.by_event_type.clear()
            self.by_trust_level.clear()
            self.start_time = time.time()
            self.last_ingested_at = None


ingestion_metrics = IngestionMetricsService()
