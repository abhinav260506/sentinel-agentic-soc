import time
from datetime import datetime, timezone
from app.agents.state import InvestigationState


def risk_agent(state: InvestigationState) -> InvestigationState:
    """
    Risk Agent:
    - Synthesizes validated facts, blast radius, and active adversary capabilities
    - Calculates dynamic business risk score (0-100) and priority tier (P1-P4)
    - Quantifies exposure, lateral movement potential, and operational disruption
    """
    start_time = time.time()
    trace = list(state.get("trace", []))
    step_index = len(trace) + 1

    incident_data = state.get("incident_data", {})
    assets = incident_data.get("affected_assets", [])
    users = incident_data.get("affected_users", [])
    intel = state.get("threat_intel", {})
    mitre = state.get("mitre_mapping", [])

    # Multi-factor deterministic risk calculation via RiskEngine
    from app.services.risk_engine import risk_engine
    from app.schemas.response import RiskEvaluationRequest

    # Determine predominant tactic stage
    attack_stage = "Execution"
    if any(m.get("tactic") == "Exfiltration" for m in mitre):
        attack_stage = "Exfiltration"
    elif any(m.get("tactic") == "Command and Control" for m in mitre):
        attack_stage = "Command and Control"
    elif any(m.get("tactic") == "Lateral Movement" for m in mitre):
        attack_stage = "Lateral Movement"
    elif any(m.get("tactic") == "Credential Access" for m in mitre):
        attack_stage = "Credential Access"

    # Compute average threat intel confidence
    ti_confs = [r.get("confidence", 80) / 100.0 for r in intel.values() if isinstance(r, dict)]
    avg_ti_conf = sum(ti_confs) / len(ti_confs) if ti_confs else 0.80

    risk_req = RiskEvaluationRequest(
        incident_id=incident_data.get("incident_id"),
        detection_confidence=0.92,
        behavioral_score=0.85,
        threat_intel_confidence=avg_ti_conf,
        attack_stage=attack_stage,
        correlated_alerts_count=max(1, len(assets) + len(users)),
        assets=assets,
        users=users,
    )
    risk_res = risk_engine.calculate_risk(risk_req)
    risk_score = risk_res.risk_score

    if risk_score >= 80.0:
        priority = "P1"
    elif risk_score >= 60.0:
        priority = "P2"
    elif risk_score >= 40.0:
        priority = "P3"
    else:
        priority = "P4"

    risk_assessment = {
        "calculated_risk_score": risk_score,
        "priority": priority,
        "impact_level": risk_res.business_impact,
        "severity": risk_res.severity,
        "confidence": risk_res.confidence,
        "affected_critical_assets": assets,
        "compromised_identities": users,
        "data_exposure_risk": "HIGH" if risk_score >= 70.0 else "MEDIUM",
        "business_disruption_potential": "HIGH" if len(assets) > 1 else "MEDIUM",
        "justification": (
            f"Deterministic evaluation: {risk_score}/100 ({risk_res.severity}). "
            f"Stage: {attack_stage}, Impact: {risk_res.business_impact} across {len(assets)} host(s) and {len(users)} user(s)."
        ),
        "contributing_factors": [f.model_dump() for f in risk_res.contributing_factors],
    }

    state["risk_assessment"] = risk_assessment
    state["current_step"] = "risk_completed"

    budget = dict(state.get("budget_usage", {}))
    budget["tokens_used"] = budget.get("tokens_used", 0) + 85
    state["budget_usage"] = budget

    trace.append({
        "step_index": step_index,
        "agent": "risk_agent",
        "state": "RISK_EVALUATED",
        "tool_used": None,
        "input_summary": f"Evaluated impact on {len(assets)} assets and {len(users)} users",
        "output_summary": f"Calculated Dynamic Risk: {risk_score}/100 -> Priority {priority} ({risk_res.business_impact})",
        "model": "deterministic-agentic-v1",
        "model_version": "1.0.0",
        "prompt_version": "v1.2",
        "execution_ms": (time.time() - start_time) * 1000.0,
        "success": True,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    state["trace"] = trace
    return state
