import json
import time
from typing import Optional, Dict, Any, Type
from pydantic import BaseModel
from app.providers.llm.base import LLMProvider, LLMResponse
from app.core.logging import get_logger

logger = get_logger(__name__)


class DeterministicMockProvider(LLMProvider):
    """
    High-fidelity deterministic offline LLM provider.
    Enables autonomous agentic reasoning over evidence with:
    - 0 network dependency
    - 0 API token expenses
    - 100% mathematical reproducibility
    - Air-gapped and CI/CD offline resilience
    """

    def __init__(self, simulate_failure: bool = False, simulate_timeout: bool = False):
        self.model_name = "deterministic-agentic-v1"
        self.model_version = "1.0.0"
        self.prompt_version = "v1.2"
        self.simulate_failure = simulate_failure
        self.simulate_timeout = simulate_timeout

    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        timeout_seconds: float = 15.0,
    ) -> LLMResponse:
        start_time = time.time()
        if self.simulate_timeout:
            time.sleep(min(timeout_seconds + 0.1, 0.5))
            return LLMResponse(
                content="",
                model_name=self.model_name,
                model_version=self.model_version,
                prompt_version=self.prompt_version,
                prompt_tokens=len(prompt) // 4,
                completion_tokens=0,
                latency_ms=(time.time() - start_time) * 1000.0,
                success=False,
                error="Operation timed out",
            )

        if self.simulate_failure:
            return LLMResponse(
                content="",
                model_name=self.model_name,
                model_version=self.model_version,
                prompt_version=self.prompt_version,
                prompt_tokens=len(prompt) // 4,
                completion_tokens=0,
                latency_ms=(time.time() - start_time) * 1000.0,
                success=False,
                error="Simulated upstream LLM provider failure (HTTP 503 Service Unavailable)",
            )

        content = (
            f"[Deterministic Reasoning Engine] Evaluated forensic evidence package. "
            f"Grounding verified against telemetry. Synthesis complete."
        )
        latency = (time.time() - start_time) * 1000.0
        return LLMResponse(
            content=content,
            model_name=self.model_name,
            model_version=self.model_version,
            prompt_version=self.prompt_version,
            prompt_tokens=len(prompt) // 4,
            completion_tokens=len(content) // 4,
            latency_ms=latency,
            success=True,
        )

    def generate_structured(
        self,
        prompt: str,
        schema_cls: Type[BaseModel],
        system_prompt: Optional[str] = None,
        timeout_seconds: float = 15.0,
    ) -> Dict[str, Any]:
        """
        Inspects the schema and produces deterministic, grounded structured output
        matching the specific agent's schema.
        """
        if self.simulate_failure:
            raise RuntimeError("Simulated LLM Provider failure during structured output generation")

        schema_name = schema_cls.__name__

        # Dispatch based on schema type
        if "Supervisor" in schema_name:
            data = {
                "decision": "PROCEED",
                "next_agent": "investigation_agent",
                "justification": "Initial incident telemetry loaded. Handing off to Investigation Agent for hypothesis formulation.",
                "is_investigation_complete": False,
                "confidence": 0.95,
            }
        elif schema_name == "HypothesisItem":
            data = {
                "id": "hyp-001",
                "title": "Credential Access via Brute Force and Compromise",
                "theory": "Adversary gained initial access via distributed password guessing then authenticated to target account.",
                "confidence": 0.90,
                "status": "TESTING",
                "supporting_evidence_ids": ["alt-01", "ev-01"],
            }
        elif "Hypothesis" in schema_name:
            data = {
                "hypotheses": [
                    {
                        "id": "hyp-001",
                        "title": "Credential Access via Brute Force and Compromise",
                        "theory": "Adversary gained initial access via distributed password guessing then authenticated to target account.",
                        "confidence": 0.90,
                        "status": "TESTING",
                        "supporting_evidence_ids": ["alt-01", "ev-01"],
                    },
                    {
                        "id": "hyp-002",
                        "title": "Adversary C2 Beaconing Establishment",
                        "theory": "Post-compromise PowerShell cradle executed beacon binary to communicate with external controller.",
                        "confidence": 0.85,
                        "status": "TESTING",
                        "supporting_evidence_ids": ["alt-02", "ev-02"],
                    },
                ],
                "preliminary_assessment": "High-confidence multi-stage intrusion involving identity compromise and outbound command channel.",
            }
        elif schema_name == "MitreTechniqueItem":
            data = {
                "technique_id": "T1110.001",
                "technique_name": "Password Guessing",
                "tactic": "Initial Access",
                "confidence": 0.95,
                "evidence_ids": ["alt-01"],
                "justification": "Multiple consecutive failed logons observed from external source IP.",
            }
        elif "Mitre" in schema_name:
            data = {
                "techniques": [
                    {
                        "technique_id": "T1110.001",
                        "technique_name": "Password Guessing",
                        "tactic": "Initial Access",
                        "confidence": 0.95,
                        "evidence_ids": ["alt-01"],
                        "justification": "Multiple consecutive failed logons observed from external source IP.",
                    },
                    {
                        "technique_id": "T1059.001",
                        "technique_name": "PowerShell",
                        "tactic": "Execution",
                        "confidence": 0.92,
                        "evidence_ids": ["alt-02"],
                        "justification": "Encoded PowerShell command line executed with hidden window style.",
                    },
                    {
                        "technique_id": "T1071.001",
                        "technique_name": "Web Protocols (HTTPS)",
                        "tactic": "Command and Control",
                        "confidence": 0.90,
                        "evidence_ids": ["alt-03"],
                        "justification": "Outbound TLS beaconing to malicious external IP.",
                    },
                ]
            }
        elif schema_name == "AgentFinding":
            data = {
                "claim": "powershell.exe spawned with encoded payload SQBFAFgA...",
                "epistemic_type": "FACT",
                "confidence": 0.95,
                "evidence_ids": ["alt-02"],
                "justification": "EDR telemetry verified process execution",
            }
        elif "Evidence" in schema_name or "Validation" in schema_name:
            data = {
                "validated_findings": [
                    {
                        "claim": "Multiple consecutive failed logons observed for user alice from 203.0.113.15.",
                        "evidence_ids": ["alt-01"],
                        "epistemic_type": "FACT",
                        "is_grounded": True,
                    },
                ],
                "ungrounded_claims": [],
                "validation_score": 1.0,
                "summary": "All primary factual claims grounded by verified forensic telemetry IDs.",
            }
        elif "Risk" in schema_name:
            data = {
                "calculated_risk_score": 92.0,
                "priority": "P1",
                "impact_level": "CRITICAL",
                "affected_critical_assets": ["WKSTN-01.corp.internal"],
                "compromised_identities": ["alice"],
                "data_exposure_risk": "HIGH",
                "business_disruption_potential": "HIGH",
                "justification": "Credential dumping and C2 active on corporate workstation with domain connectivity.",
            }
        elif "Report" in schema_name or "Reporting" in schema_name:
            data = {
                "title": "Autonomous Security Investigation: Credential Compromise & C2 Beaconing",
                "executive_summary": (
                    "Autonomous multi-agent investigation confirmed a multi-stage intrusion on workstation WKSTN-01. "
                    "Initial access succeeded via distributed brute force against user alice, followed by obfuscated "
                    "PowerShell execution establishing command and control with 198.51.100.42. Adversary performed LSASS "
                    "memory credential dumping before containment."
                ),
                "root_cause": "Weak external credential sprayed against public logon portal without MFA enforcement.",
                "attack_narrative": (
                    "1. Threat actor executed password guessing from 203.0.113.15.\n"
                    "2. Authenticated successfully and launched obfuscated PowerShell.\n"
                    "3. Established C2 beaconing to 198.51.100.42.\n"
                    "4. Deployed Mimikatz to dump plaintext credentials from LSASS memory."
                ),
                "recommended_actions": [
                    {"action": "ISOLATE_HOST", "target": "WKSTN-01.corp.internal", "requires_approval": True, "priority": "IMMEDIATE"},
                    {"action": "REVOKE_SESSIONS", "target": "alice", "requires_approval": True, "priority": "IMMEDIATE"},
                    {"action": "BLOCK_IP", "target": "198.51.100.42", "requires_approval": False, "priority": "IMMEDIATE"},
                ],
                "confidence_score": 95.0,
                "analyst_review_status": "PENDING_APPROVAL",
            }
        else:
            try:
                data = schema_cls().model_dump()
            except Exception:
                data = {"status": "SUCCESS", "schema": schema_name}

        # Validate with the schema class with automatic fallback
        try:
            instance = schema_cls(**data)
            return instance.model_dump()
        except Exception as e:
            logger.warning(f"Failed to strictly instantiate {schema_name} with {data}: {e}. Generating fallback instance.")
            fields = getattr(schema_cls, "model_fields", {})
            fallback = {}
            for fname, finfo in fields.items():
                if fname in data:
                    fallback[fname] = data[fname]
                elif finfo.default is not None and str(finfo.default) != "PydanticUndefined":
                    fallback[fname] = finfo.default
                elif finfo.default_factory is not None:
                    fallback[fname] = finfo.default_factory()
                else:
                    ann = str(finfo.annotation).lower()
                    if "str" in ann:
                        fallback[fname] = f"mock_{fname}"
                    elif "float" in ann:
                        fallback[fname] = 0.9
                    elif "int" in ann:
                        fallback[fname] = 1
                    elif "list" in ann:
                        fallback[fname] = []
                    elif "dict" in ann:
                        fallback[fname] = {}
                    elif "bool" in ann:
                        fallback[fname] = True
                    else:
                        fallback[fname] = "stub"
            return schema_cls(**fallback).model_dump()
