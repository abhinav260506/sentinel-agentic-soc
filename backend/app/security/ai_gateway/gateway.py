"""
Unified AI Security Gateway Orchestrator.
Implements the 10-Stage Pipeline:
Incoming Data → Validation → Trust Classification → Prompt Injection Detection →
Sanitization → Context Construction → LLM → Output Validation → Policy Engine → Tool Execution
"""

from typing import Dict, Any, List, Optional, Type, Tuple
from datetime import datetime, timezone
from pydantic import BaseModel

from app.security.ai_gateway.trust_classifier import trust_classifier, TrustLevel
from app.security.ai_gateway.injection_detector import injection_detector
from app.security.ai_gateway.sanitizer import data_sanitizer
from app.security.ai_gateway.context_builder import context_builder
from app.security.ai_gateway.output_validator import output_validator, OutputValidationResult
from app.security.ai_gateway.tool_sandbox import tool_sandbox, ToolSecurityViolation
from app.services.policy_engine import policy_engine
from app.schemas.response import PolicyEvaluationRequest, PolicyEvaluationResponse
from app.providers.llm import get_llm_provider
from app.core.security import RoleEnum
from app.core.logging import get_logger

logger = get_logger(__name__)


class GatewayProcessingReport(BaseModel):
    timestamp: str
    status: str
    trust_level: str
    prompt_injection_detected: bool
    injection_matches: List[Dict[str, Any]] = []
    sanitization_replacements: int = 0
    groundedness_score: float = 1.0
    secrets_redacted_count: int = 0
    policy_verdict: Optional[str] = None
    policy_reasons: List[str] = []
    tool_execution_status: Optional[str] = None
    tool_security_violation: Optional[str] = None
    output_data: Optional[Dict[str, Any]] = None


class AISecurityGateway:
    """
    Central Security Gateway protecting autonomous agents and LLMs from adversarial exploitation.
    """

    def __init__(self):
        self._stats = {
            "total_inspections": 0,
            "injections_blocked": 0,
            "sanitizations_performed": 0,
            "secrets_redacted": 0,
            "hallucinations_flagged": 0,
            "tool_violations_blocked": 0,
            "policy_blocks": 0,
        }
        self._inspection_history: List[GatewayProcessingReport] = []

    def get_stats(self) -> Dict[str, Any]:
        return dict(self._stats)

    def get_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        return [r.model_dump() for r in self._inspection_history[-limit:]]

    def process_telemetry_through_gateway(
        self,
        raw_event: Dict[str, Any],
        source: str = "telemetry",
    ) -> Tuple[Dict[str, Any], GatewayProcessingReport]:
        """
        Executes stages 1-5 of the AI Security Gateway for ingested telemetry:
        1. Incoming Data Check
        2. Validation
        3. Trust Classification
        4. Prompt Injection Detection
        5. Sanitization
        """
        self._stats["total_inspections"] += 1
        now_str = datetime.now(timezone.utc).isoformat()

        # Stage 2: Validation
        if not isinstance(raw_event, dict):
            raise ValueError("Telemetry payload must be a JSON object dictionary.")

        # Stage 3: Trust Classification
        trust = trust_classifier.classify_source(source, raw_event)

        # Stage 4: Prompt Injection Detection across all telemetry fields
        has_injection, field_matches = injection_detector.scan_event_fields(raw_event)
        all_matches = []
        for f, m_list in field_matches.items():
            for m in m_list:
                m_copy = dict(m)
                m_copy["field"] = f
                all_matches.append(m_copy)

        if has_injection:
            self._stats["injections_blocked"] += 1

        # Stage 5: Sanitization
        sanitized_event, neutralizations = data_sanitizer.sanitize_event(raw_event)
        if neutralizations > 0:
            self._stats["sanitizations_performed"] += neutralizations

        report = GatewayProcessingReport(
            timestamp=now_str,
            status="INJECTION_NEUTRALIZED" if has_injection else "PASSED",
            trust_level=trust.value,
            prompt_injection_detected=has_injection,
            injection_matches=all_matches,
            sanitization_replacements=neutralizations,
            groundedness_score=1.0,
            secrets_redacted_count=0,
            output_data=sanitized_event,
        )
        self._inspection_history.append(report)
        return sanitized_event, report

    def execute_agent_reasoning(
        self,
        agent_role_instruction: str,
        evidence_items: List[Dict[str, Any]],
        schema_cls: Type[BaseModel],
        user_input: Optional[str] = None,
        context_metadata: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Dict[str, Any], GatewayProcessingReport]:
        """
        Executes stages 6-8 of the AI Security Gateway:
        6. Context Construction (Immutable Preambles & Passive Envelopes)
        7. LLM Reasoning Call
        8. Output Validation & Secret Scrubbing & Grounding Verification
        """
        self._stats["total_inspections"] += 1
        now_str = datetime.now(timezone.utc).isoformat()

        # Extract known evidence IDs for grounding check
        known_eids = []
        for item in evidence_items:
            eid = str(item.get("id") or item.get("evidence_id") or item.get("event_id") or "")
            if eid:
                known_eids.append(eid)

        # Stage 6: Secure Context Construction
        secure_prompt = context_builder.build_agent_prompt(
            agent_role_instruction=agent_role_instruction,
            evidence_items=evidence_items,
            context_metadata=context_metadata,
            user_input=user_input,
        )

        # Stage 7: LLM Call
        provider = get_llm_provider()
        raw_output = provider.generate_structured(prompt=secure_prompt, schema_cls=schema_cls)

        # Stage 8: Output Validation
        val_result = output_validator.validate_and_sanitize(
            raw_output=raw_output,
            schema_cls=schema_cls,
            known_evidence_ids=known_eids,
        )

        secrets_count = len(val_result.secrets_detected)
        if secrets_count > 0:
            self._stats["secrets_redacted"] += secrets_count

        if val_result.hallucinated_evidence_ids:
            self._stats["hallucinations_flagged"] += len(val_result.hallucinated_evidence_ids)

        report = GatewayProcessingReport(
            timestamp=now_str,
            status="VALIDATED" if val_result.is_valid else "VALIDATION_WARNING",
            trust_level=TrustLevel.INTERNAL_VERIFIED.value,
            prompt_injection_detected=False,
            injection_matches=[],
            sanitization_replacements=0,
            groundedness_score=val_result.groundedness_score,
            secrets_redacted_count=secrets_count,
            output_data=val_result.sanitized_output or val_result.data,
        )
        self._inspection_history.append(report)
        return val_result.sanitized_output or val_result.data, report

    def evaluate_and_execute_response_action(
        self,
        action_type: str,
        target: str,
        incident_id: str,
        caller_role: RoleEnum = RoleEnum.SOC_ANALYST,
        caller_agent: str = "risk_agent",
        approval_token: Optional[str] = None,
    ) -> Tuple[PolicyEvaluationResponse, Optional[Any]]:
        """
        Executes stages 9 & 10 of the AI Security Gateway:
        9. Policy Engine Evaluation (Safety Shields & Autonomy Levels)
        10. Safe Tool Execution in Sandbox (Shell/SQL prohibition & RBAC)
        """
        self._stats["total_inspections"] += 1

        # Stage 9: Policy Engine
        policy_req = PolicyEvaluationRequest(
            incident_id=incident_id,
            action_type=action_type,
            target=target,
            autonomy_level=policy_engine.get_current_autonomy_level(),
        )
        policy_res = policy_engine.evaluate_policy(policy_req)

        if not policy_res.is_permitted:
            self._stats["policy_blocks"] += 1
            return policy_res, None

        if policy_res.requires_human_approval and not approval_token:
            # Action is permitted by policy but requires human approval token before execution
            return policy_res, None

        # Stage 10: Tool Execution Sandbox
        tool_name = f"execute_{action_type.lower()}"
        tool_params = {"target": target, "incident_id": incident_id}

        try:
            execution_res = tool_sandbox.execute_tool(
                tool_name=tool_name,
                parameters=tool_params,
                caller_role=caller_role,
                caller_agent=caller_agent,
            )
            return policy_res, execution_res
        except ToolSecurityViolation as tsv:
            self._stats["tool_violations_blocked"] += 1
            logger.error(f"AI Security Gateway blocked tool execution: {tsv}")
            raise


ai_security_gateway = AISecurityGateway()
