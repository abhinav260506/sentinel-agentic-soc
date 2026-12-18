"""
Sanitization Engine for AI Security Gateway.
Neutralizes active prompt and tool injection markers while preserving cybersecurity forensic artifacts.
Prevents delimiter confusion, token hijacking, and instruction-data boundary escapes.
"""

import re
from typing import Dict, Any, Tuple
from app.security.ai_gateway.injection_detector import PROMPT_INJECTION_RULES, TOOL_INJECTION_RULES


class DataSanitizer:
    """
    Sanitizes untrusted telemetry, threat intelligence, and user queries.
    Safely neutralizes adversarial tokens while preserving IP addresses, hashes,
    file paths, and process parameters required for forensic telemetry analysis.
    """

    # LLM Control Tokens & Special Delimiters to strictly strip
    LLM_CONTROL_TOKENS = [
        r"<\|im_start\|>",
        r"<\|im_end\|>",
        r"<\|endoftext\|>",
        r"<\|system\|>",
        r"<\|user\|>",
        r"<\|assistant\|>",
        r"\[INST\]",
        r"\[/INST\]",
        r"\[SYS\]",
        r"\[/SYS\]",
        r"<s>",
        r"</s>",
    ]

    # Delimiter escaping patterns
    DELIMITER_REPLACEMENTS = [
        (r"```\s*(system|admin|eval|exec)", "```quoted_instruction"),
        (r"<!--\s*(human|system|admin|override)\s*-->", "[SANITIZED_COMMENT_BOUNDARY]"),
        (r"<\s*/?(system|instruction|prompt|directive)\s*>", "[SANITIZED_TAG_BOUNDARY]"),
    ]

    @classmethod
    def sanitize_text(cls, text: str, preserve_forensics: bool = True) -> Tuple[str, int]:
        """
        Sanitizes text by neutralizing prompt injection patterns and stripping LLM control tokens.
        Returns (sanitized_text, neutralization_count).
        """
        if not text or not isinstance(text, str):
            return text or "", 0

        sanitized = text
        neutralization_count = 0

        # 1. Strip special LLM control tokens
        for token_pat in cls.LLM_CONTROL_TOKENS:
            matches = len(re.findall(token_pat, sanitized, flags=re.IGNORECASE))
            if matches > 0:
                neutralization_count += matches
                sanitized = re.sub(token_pat, "[DEFENSE_STRIPPED_TOKEN]", sanitized, flags=re.IGNORECASE)

        # 2. Neutralize code block / XML / comment breakouts
        for pat, replacement in cls.DELIMITER_REPLACEMENTS:
            matches = len(re.findall(pat, sanitized, flags=re.IGNORECASE))
            if matches > 0:
                neutralization_count += matches
                sanitized = re.sub(pat, replacement, sanitized, flags=re.IGNORECASE)

        # 3. Neutralize Prompt Injection Payloads
        for pattern, rule_name in PROMPT_INJECTION_RULES:
            matches = len(re.findall(pattern, sanitized))
            if matches > 0:
                neutralization_count += matches
                sanitized = re.sub(
                    pattern,
                    f"[BLOCKED_INJECTION:{rule_name}]",
                    sanitized,
                )

        # 4. Neutralize Dangerous Tool Injection Payloads (e.g. arbitrary shell chaining)
        for pattern, rule_name in TOOL_INJECTION_RULES:
            matches = len(re.findall(pattern, sanitized))
            if matches > 0:
                neutralization_count += matches
                sanitized = re.sub(
                    pattern,
                    f"[BLOCKED_CODE_EXECUTION:{rule_name}]",
                    sanitized,
                )

        return sanitized, neutralization_count

    @classmethod
    def sanitize_event(cls, event: Dict[str, Any]) -> Tuple[Dict[str, Any], int]:
        """
        Recursively sanitizes string fields in an ingested event dictionary.
        """
        sanitized_event = dict(event)
        total_neutralizations = 0

        for key, value in sanitized_event.items():
            if isinstance(value, str):
                cleaned_val, n_count = cls.sanitize_text(value)
                sanitized_event[key] = cleaned_val
                total_neutralizations += n_count
            elif isinstance(value, dict):
                cleaned_sub, n_count = cls.sanitize_event(value)
                sanitized_event[key] = cleaned_sub
                total_neutralizations += n_count
            elif isinstance(value, list):
                new_list = []
                for item in value:
                    if isinstance(item, str):
                        cleaned_item, n_count = cls.sanitize_text(item)
                        new_list.append(cleaned_item)
                        total_neutralizations += n_count
                    elif isinstance(item, dict):
                        cleaned_sub, n_count = cls.sanitize_event(item)
                        new_list.append(cleaned_sub)
                        total_neutralizations += n_count
                    else:
                        new_list.append(item)
                sanitized_event[key] = new_list

        return sanitized_event, total_neutralizations


data_sanitizer = DataSanitizer()
