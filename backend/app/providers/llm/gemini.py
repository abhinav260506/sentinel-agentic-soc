from typing import Optional, Dict, Any
from pydantic import BaseModel
from app.providers.llm.base import LLMProvider, LLMResponse
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class GeminiProvider(LLMProvider):
    """
    Google Gemini API Provider (Free Tier).
    Used for complex agentic reasoning and incident narrative generation.
    """
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or settings.GEMINI_API_KEY
        self.model_name = "gemini-1.5-flash"

    async def generate(self, prompt: str, system_prompt: Optional[str] = None) -> LLMResponse:
        logger.info(f"GeminiProvider executing prompt via {self.model_name}")
        # Foundation stub for Phase 5
        return LLMResponse(
            content=f"[Gemini 1.5 Flash Reasoning Stub] Analyzed: {prompt[:100]}...",
            model_name=self.model_name,
            prompt_tokens=len(prompt) // 4,
            completion_tokens=50,
        )

    async def generate_structured(
        self, prompt: str, schema: BaseModel, system_prompt: Optional[str] = None
    ) -> Dict[str, Any]:
        logger.info(f"GeminiProvider structured output via schema {schema.__class__.__name__}")
        return schema.model_dump()
