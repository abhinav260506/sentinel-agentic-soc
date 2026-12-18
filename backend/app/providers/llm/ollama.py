from typing import Optional, Dict, Any
from pydantic import BaseModel
from app.providers.llm.base import LLMProvider, LLMResponse
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class OllamaProvider(LLMProvider):
    """
    Local Offline Ollama Provider for zero-cost, private agent reasoning.
    """
    def __init__(self, base_url: Optional[str] = None, model: Optional[str] = None):
        self.base_url = base_url or settings.OLLAMA_BASE_URL
        self.model_name = model or settings.OLLAMA_MODEL

    async def generate(self, prompt: str, system_prompt: Optional[str] = None) -> LLMResponse:
        logger.info(f"OllamaProvider executing prompt on local model {self.model_name}")
        return LLMResponse(
            content=f"[Ollama {self.model_name} Local Response Stub] Analyzed: {prompt[:100]}...",
            model_name=self.model_name,
            prompt_tokens=len(prompt) // 4,
            completion_tokens=40,
        )

    async def generate_structured(
        self, prompt: str, schema: BaseModel, system_prompt: Optional[str] = None
    ) -> Dict[str, Any]:
        logger.info(f"OllamaProvider structured output via schema {schema.__class__.__name__}")
        return schema.model_dump()
