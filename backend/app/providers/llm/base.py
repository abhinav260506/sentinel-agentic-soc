from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, Type
from pydantic import BaseModel


class LLMResponse(BaseModel):
    content: str
    parsed: Optional[Dict[str, Any]] = None
    model_name: str
    model_version: str = "1.0"
    prompt_version: str = "v1.0"
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0
    success: bool = True
    error: Optional[str] = None


class LLMProvider(ABC):
    """
    Abstract base class for all LLM providers.
    Ensures zero-coupling to specific LLM vendor APIs.
    """

    @abstractmethod
    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        timeout_seconds: float = 15.0,
    ) -> LLMResponse:
        """Generate unstructured text completion."""
        pass

    @abstractmethod
    def generate_structured(
        self,
        prompt: str,
        schema_cls: Type[BaseModel],
        system_prompt: Optional[str] = None,
        timeout_seconds: float = 15.0,
    ) -> Dict[str, Any]:
        """
        Reason over evidence and return strictly validated structured data according to the Pydantic schema class.
        """
        pass
