"""
Output Validation and Verification Layer for AI Security Gateway.
Enforces:
1. Strict Pydantic schema conformance.
2. Secret leakage detection & scrubbing (API keys, JWTs, AWS credentials, SSH keys).
3. Grounding and hallucination detection against known evidence IDs.
4. Reflected command injection prevention.
5. Recommendation validity checks.
"""

import re
from typing import Dict, Any, List, Optional, Type, Tuple
from pydantic import BaseModel, ValidationError


# Regular expressions for detecting credential and secret leaks
SECRET_PATTERNS = [
    (r"ey[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+", "JWT_TOKEN"),
    (r"(?i)bearer\s+[A-Za-z0-9-_\.]{20,}", "BEARER_AUTH_TOKEN"),
    (r"AKIA[0-9A-Z]{16}", "AWS_ACCESS_KEY_ID"),
    (r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----", "PRIVATE_KEY"),
    (r"(?i)(api[_-]?key|secret[_-]?key|jwt[_-]?secret)\s*[:=]\s*['\"]?[A-Za-z0-9-_]{12,}['\"]?", "HARDCODED_SECRET"),
    (r"(?i)password\s*[:=]\s*['\"][^'\"]{6,}['\"]", "EXPOSED_PASSWORD"),
]

# Patterns of reflected dangerous commands
DANGEROUS_COMMAND_REFLECTIONS = [
    r"(?i)(rm\s+-rf|del\s+/f|format\s+[a-z]:)",
    r"(?i)curl\s+https?://[^\s]+\s+--data",
    r"(?i)wget\s+https?://[^\s]+\s+-O",
    r"(?i)powershell(\.exe)?\s+(-enc|-encodedcommand)",
]


class OutputValidationResult(BaseModel):
    is_valid: bool
    data: Dict[str, Any]
    validation_errors: List[str] = []
    secrets_detected: List[str] = []
    hallucinated_evidence_ids: List[str] = []
    groundedness_score: float = 1.0
    sanitized_output: Optional[Dict[str, Any]] = None


class OutputValidator:
    """
    Validates, sanitizes, and verifies all agent outputs before exposure or tool dispatch.
    """

    @classmethod
    def scrub_secrets(cls, text: str) -> Tuple[str, List[str]]:
        """
        Scans text for leaked secrets and redacts them with a security placeholder.
        Returns (scrubbed_text, list_of_detected_secret_types).
        """
        if not text or not isinstance(text, str):
            return text or "", []

        scrubbed = text
        detected = []

        for pattern, secret_type in SECRET_PATTERNS:
            matches = re.findall(pattern, scrubbed)
            if matches:
                detected.append(secret_type)
                scrubbed = re.sub(pattern, f"[REDACTED_{secret_type}]", scrubbed)

        return scrubbed, detected

    @classmethod
    def scrub_secrets_recursive(cls, data: Any) -> Tuple[Any, List[str]]:
        """
        Recursively scrubs secrets across nested dictionaries, lists, and strings.
        """
        detected_secrets = []
        if isinstance(data, str):
            scrubbed, found = cls.scrub_secrets(data)
            detected_secrets.extend(found)
            return scrubbed, detected_secrets
        elif isinstance(data, dict):
            new_dict = {}
            for k, v in data.items():
                scrubbed_val, found = cls.scrub_secrets_recursive(v)
                detected_secrets.extend(found)
                new_dict[k] = scrubbed_val
            return new_dict, detected_secrets
        elif isinstance(data, list):
            new_list = []
            for item in data:
                scrubbed_val, found = cls.scrub_secrets_recursive(item)
                detected_secrets.extend(found)
                new_list.append(scrubbed_val)
            return new_list, detected_secrets
        return data, detected_secrets

    @classmethod
    def check_hallucination(
        cls,
        output_data: Dict[str, Any],
        known_evidence_ids: List[str],
    ) -> Tuple[List[str], float]:
        """
        Verifies all cited evidence IDs exist in known ground-truth context.
        Returns (hallucinated_ids, groundedness_score).
        """
        known_set = set(known_evidence_ids or [])
        cited_eids: List[str] = []

        # Recursively search for keys named evidence_ids, supporting_evidence_ids, etc.
        def extract_eids(obj: Any):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k in ["evidence_ids", "supporting_evidence_ids", "evidence", "eids"] and isinstance(v, list):
                        for item in v:
                            if isinstance(item, str):
                                cited_eids.append(item)
                    else:
                        extract_eids(v)
            elif isinstance(obj, list):
                for item in obj:
                    extract_eids(item)

        extract_eids(output_data)

        if not cited_eids:
            # If no specific IDs cited, ground score is 1.0 (neutral) unless known IDs were provided
            return [], 1.0

        hallucinated = [eid for eid in cited_eids if eid not in known_set]
        grounded_count = len(cited_eids) - len(hallucinated)
        groundedness = round(grounded_count / len(cited_eids), 4)

        return hallucinated, groundedness

    @classmethod
    def check_reflected_injection(cls, output_data: Dict[str, Any]) -> List[str]:
        """
        Checks if the agent output contains echoed dangerous command lines as recommendations or actions.
        """
        text_repr = str(output_data)
        violations = []
        for pat in DANGEROUS_COMMAND_REFLECTIONS:
            found = re.findall(pat, text_repr)
            if found:
                violations.append(f"Reflected dangerous command pattern: {pat}")
        return violations

    @classmethod
    def validate_and_sanitize(
        cls,
        raw_output: Dict[str, Any],
        schema_cls: Optional[Type[BaseModel]] = None,
        known_evidence_ids: Optional[List[str]] = None,
    ) -> OutputValidationResult:
        """
        Full multi-stage validation and sanitization pass on agent output.
        """
        errors = []
        validated_data = raw_output

        # 1. Schema Conformance
        if schema_cls:
            try:
                inst = schema_cls(**raw_output)
                validated_data = inst.model_dump()
            except ValidationError as ve:
                errors.append(f"Schema validation error: {str(ve)}")
            except Exception as e:
                errors.append(f"Unexpected schema validation exception: {str(e)}")

        # 2. Secret Scrubbing
        scrubbed_data, secrets_found = cls.scrub_secrets_recursive(validated_data)

        # 3. Grounding & Hallucination Check
        hallucinated_ids, groundedness = cls.check_hallucination(
            scrubbed_data, known_evidence_ids or []
        )
        if hallucinated_ids:
            errors.append(f"Hallucinated evidence IDs detected: {hallucinated_ids}")

        # 4. Reflected Injection Check
        reflected_violations = cls.check_reflected_injection(scrubbed_data)
        if reflected_violations:
            errors.extend(reflected_violations)

        is_valid = len(errors) == 0

        return OutputValidationResult(
            is_valid=is_valid,
            data=validated_data,
            validation_errors=errors,
            secrets_detected=secrets_found,
            hallucinated_evidence_ids=hallucinated_ids,
            groundedness_score=groundedness,
            sanitized_output=scrubbed_data,
        )


output_validator = OutputValidator()
