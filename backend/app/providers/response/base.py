from abc import ABC, abstractmethod
from typing import Dict, Any, Optional
from pydantic import BaseModel
from datetime import datetime, timezone


class ResponseResult(BaseModel):
    success: bool
    action_name: str
    target: str
    execution_time: datetime = datetime.now(timezone.utc)
    message: str
    details: Dict[str, Any] = {}


class ResponseProvider(ABC):
    """
    Abstract adapter for SOAR containment & remediation actions.
    Enforces security guardrails and approval constraints.
    """
    @abstractmethod
    async def execute_action(
        self, action_name: str, target: str, parameters: Optional[Dict[str, Any]] = None
    ) -> ResponseResult:
        pass
