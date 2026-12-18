from pydantic import BaseModel
from typing import Dict
from datetime import datetime


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str = "1.0.0"
    timestamp: datetime
    service: str = "Agentic Threat Detection Platform"


class ReadinessResponse(BaseModel):
    status: str
    database: str
    components: Dict[str, str]
