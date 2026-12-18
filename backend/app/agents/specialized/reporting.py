import time
from datetime import datetime, timezone
from app.agents.state import InvestigationState
from app.providers.llm import get_llm_provider
from app.schemas.investigation import InvestigationReport


def reporting_agent(state: InvestigationState) -> InvestigationState:
    """
    Reporting Agent:
    - Synthesizes comprehensive investigation report
    - Compiles executive summary, root cause, attack narrative, and recommended actions
    - Prepares dossier for Human-in-the-Loop review
    """
    start_time = time.time()
    trace = list(state.get("trace", []))
    step_index = len(trace) + 1

    provider = get_llm_provider()
    incident_data = state.get("incident_data", {})
    title = incident_data.get("title", "Security Incident")
    assets = incident_data.get("affected_assets", [])
    users = incident_data.get("affected_users", [])
    risk = state.get("risk_assessment", {})
    mitre = state.get("mitre_mapping", [])

    prompt = (
        f"Synthesize comprehensive forensic report for incident: {title}\n"
        f"Assets: {assets}, Users: {users}\n"
        f"Risk Score: {risk.get('calculated_risk_score')}, Priority: {risk.get('priority')}\n"
        f"Techniques: {[m.get('technique_id') for m in mitre]}"
    )

    report_dict = provider.generate_structured(prompt=prompt, schema_cls=InvestigationReport)
    
    # Ensure recommended actions match assets and users with Phase 7 Zero-Trust Policy
    recommended_actions = []
    for h in assets:
        recommended_actions.append({
            "action": "ISOLATE_ENDPOINT",
            "target": h,
            "requires_approval": True,
            "reversibility": "EASILY_REVERSIBLE",
            "impact": f"Sever endpoint {h} from network traffic to halt lateral movement (EDR containment)",
            "priority": "IMMEDIATE",
        })
    for u in users:
        recommended_actions.append({
            "action": "DISABLE_USER",
            "target": u,
            "requires_approval": True,
            "reversibility": "EASILY_REVERSIBLE",
            "impact": f"Disable account {u} and terminate active OAuth2 and Kerberos tokens in IAM directory",
            "priority": "IMMEDIATE",
        })
    for ind in incident_data.get("indicators", []):
        if ind.get("type") in ["ip", "domain"]:
            is_ip = ind.get("type") == "ip"
            recommended_actions.append({
                "action": "BLOCK_IP" if is_ip else "BLOCK_DOMAIN",
                "target": ind.get("value"),
                "requires_approval": True,
                "reversibility": "EASILY_REVERSIBLE",
                "impact": f"Block network communications to adversary C2 indicator {ind.get('value')} at perimeter firewall",
                "priority": "HIGH",
            })

    report_dict["recommended_actions"] = recommended_actions
    report_dict["confidence_score"] = risk.get("calculated_risk_score", 92.0)
    report_dict["analyst_review_status"] = "PENDING_APPROVAL"
    report_dict["similar_past_incidents"] = state.get("similar_past_incidents", [])
    report_dict["institutional_memory_briefing"] = state.get("institutional_memory_briefing", "")

    state["final_report"] = report_dict
    state["current_step"] = "reporting_completed"
    state["is_complete"] = True

    budget = dict(state.get("budget_usage", {}))
    budget["tokens_used"] = budget.get("tokens_used", 0) + 200
    state["budget_usage"] = budget

    trace.append({
        "step_index": step_index,
        "agent": "reporting_agent",
        "state": "REPORT_SYNTHESIZED",
        "tool_used": None,
        "input_summary": f"Synthesized dossier across {len(state.get('findings', []))} findings and {len(mitre)} TTPs",
        "output_summary": f"Generated final report: '{report_dict.get('title')}' with {len(recommended_actions)} recommended containment action(s).",
        "model": getattr(provider, "model_name", "deterministic-agentic-v1"),
        "model_version": getattr(provider, "model_version", "1.0.0"),
        "prompt_version": getattr(provider, "prompt_version", "v1.2"),
        "execution_ms": (time.time() - start_time) * 1000.0,
        "success": True,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    state["trace"] = trace
    return state
