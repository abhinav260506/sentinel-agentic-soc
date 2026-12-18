from abc import ABC, abstractmethod
from typing import Dict, Any, Optional
from app.schemas.event import SecurityEventCreate, TrustLevelEnum


class BaseNormalizer(ABC):
    """
    Abstract base normalizer for converting raw telemetry into normalized SecurityEventCreate.
    """

    @property
    @abstractmethod
    def source_name(self) -> str:
        """Name of the telemetry source this normalizer handles."""
        pass

    @abstractmethod
    def can_normalize(self, raw_data: Dict[str, Any]) -> bool:
        """Heuristic check whether this normalizer can parse the incoming raw payload."""
        pass

    @abstractmethod
    def normalize(self, raw_data: Dict[str, Any], trust_level: TrustLevelEnum) -> SecurityEventCreate:
        """Normalize raw vendor dictionary into standard SecurityEventCreate schema."""
        pass
