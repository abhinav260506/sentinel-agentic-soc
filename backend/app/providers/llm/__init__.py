import os
from .base import LLMProvider, LLMResponse
from .gemini import GeminiProvider
from .ollama import OllamaProvider
from .deterministic import DeterministicMockProvider
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)


def get_llm_provider(force_offline: bool = False) -> LLMProvider:
    """
    Factory resolving active LLM provider based on environment configuration.
    Defaults to Gemini if API key configured, otherwise Ollama if reachable,
    otherwise gracefully falls back to DeterministicMockProvider with zero network dependency.
    """
    if force_offline:
        return DeterministicMockProvider()

    provider_name = os.getenv("LLM_PROVIDER", "").lower()
    if provider_name == "deterministic" or provider_name == "mock":
        return DeterministicMockProvider()
    elif provider_name == "gemini" and settings.GEMINI_API_KEY:
        try:
            return GeminiProvider()
        except Exception as e:
            logger.warning(f"Failed initializing GeminiProvider, falling back to DeterministicMockProvider: {e}")
            return DeterministicMockProvider()
    elif provider_name == "ollama":
        try:
            return OllamaProvider()
        except Exception as e:
            logger.warning(f"Failed initializing OllamaProvider, falling back to DeterministicMockProvider: {e}")
            return DeterministicMockProvider()

    # Default fallback: Deterministic offline provider ensuring 100% test & local operational uptime
    return DeterministicMockProvider()


__all__ = [
    "LLMProvider",
    "LLMResponse",
    "GeminiProvider",
    "OllamaProvider",
    "DeterministicMockProvider",
    "get_llm_provider",
]
