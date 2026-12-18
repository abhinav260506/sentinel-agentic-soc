from langgraph.graph import StateGraph, END
from app.agents.state import InvestigationState
from app.agents.specialized import (
    supervisor_agent,
    investigation_agent,
    correlation_agent,
    threat_intel_agent,
    mitre_agent,
    evidence_validation_agent,
    risk_agent,
    reporting_agent,
)


def route_supervisor(state: InvestigationState) -> str:
    """Evaluates state to determine next branch from supervisor."""
    if state.get("is_complete"):
        return END
    next_agent = state.get("next_agent", "reporting_agent")
    if next_agent in ["human_review", "END", "end"]:
        return END
    return next_agent


def create_investigation_graph():
    """
    Compiles the autonomous multi-agent state graph via LangGraph.
    Supervisor acts as central orchestrator delegating to specialized nodes.
    """
    builder = StateGraph(InvestigationState)

    builder.add_node("supervisor", supervisor_agent)
    builder.add_node("investigation_agent", investigation_agent)
    builder.add_node("correlation_agent", correlation_agent)
    builder.add_node("threat_intel_agent", threat_intel_agent)
    builder.add_node("mitre_agent", mitre_agent)
    builder.add_node("evidence_validation_agent", evidence_validation_agent)
    builder.add_node("risk_agent", risk_agent)
    builder.add_node("reporting_agent", reporting_agent)

    builder.set_entry_point("supervisor")

    builder.add_conditional_edges(
        "supervisor",
        route_supervisor,
        {
            "investigation_agent": "investigation_agent",
            "correlation_agent": "correlation_agent",
            "threat_intel_agent": "threat_intel_agent",
            "mitre_agent": "mitre_agent",
            "evidence_validation_agent": "evidence_validation_agent",
            "risk_agent": "risk_agent",
            "reporting_agent": "reporting_agent",
            END: END,
        },
    )

    # All specialized agents yield back to supervisor for evaluation & routing
    builder.add_edge("investigation_agent", "supervisor")
    builder.add_edge("correlation_agent", "supervisor")
    builder.add_edge("threat_intel_agent", "supervisor")
    builder.add_edge("mitre_agent", "supervisor")
    builder.add_edge("evidence_validation_agent", "supervisor")
    builder.add_edge("risk_agent", "supervisor")
    builder.add_edge("reporting_agent", "supervisor")

    return builder.compile()


investigation_graph = create_investigation_graph()
build_investigation_graph = create_investigation_graph
