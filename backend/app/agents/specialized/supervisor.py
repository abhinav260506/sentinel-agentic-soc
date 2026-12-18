import time
from datetime import datetime, timezone
from typing import Dict, Any
from app.agents.state import InvestigationState
from app.core.logging import get_logger

logger = get_logger(__name__)

MAX_ITERATIONS = 10
MAX_TOKENS = 16000
MAX_EXECUTION_TIME_SECONDS = 60.0


def supervisor_agent(state: InvestigationState) -> InvestigationState:
    """
    Supervisor / Orchestrator Agent:
    - Enforces investigation budgets (tokens, tool calls, iterations, elapsed time)
    - Prevents infinite loops
    - Evaluates progression and determines next specialized agent
    - Records audit trace entry
    """
    start_time = time.time()
    budget = dict(state.get("budget_usage", {}))
    iterations = budget.get("iterations", 0) + 1
    budget["iterations"] = iterations

    trace = list(state.get("trace", []))
    step_index = len(trace) + 1

    # Check budget constraints
    start_epoch = budget.get("start_epoch", time.time())
    elapsed = time.time() - start_epoch
    budget["elapsed_seconds"] = round(elapsed, 2)

    if iterations > MAX_ITERATIONS or elapsed > MAX_EXECUTION_TIME_SECONDS or budget.get("tokens_used", 0) > MAX_TOKENS:
        logger.warning(f"Supervisor terminating investigation: budget/loop guard reached (iterations={iterations}, elapsed={elapsed}s)")
        state["is_complete"] = True
        state["next_agent"] = "reporting_agent"
        state["current_step"] = "supervisor_budget_guard"

        trace.append({
            "step_index": step_index,
            "agent": "supervisor_agent",
            "state": "BUDGET_GUARD_TRIGGERED",
            "tool_used": None,
            "input_summary": f"Iteration {iterations} evaluation",
            "output_summary": "Budget threshold reached. Forcing convergence to reporting agent.",
            "model": "deterministic-agentic-v1",
            "model_version": "1.0.0",
            "prompt_version": "v1.2",
            "execution_ms": (time.time() - start_time) * 1000.0,
            "success": True,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        state["trace"] = trace
        state["budget_usage"] = budget
        return state

    # Deterministic workflow progression
    current = state.get("current_step", "start")
    if current == "start":
        next_agent = "investigation_agent"
        reasoning = "Incident initialized. Handing off to Investigation Agent for hypothesis formulation."
    elif current == "investigation_completed":
        next_agent = "correlation_agent"
        reasoning = "Hypotheses generated. Handing off to Correlation Agent for blast radius analysis."
    elif current == "correlation_completed":
        next_agent = "threat_intel_agent"
        reasoning = "Entities correlated. Handing off to Threat Intel Agent for IOC enrichment."
    elif current == "threat_intel_completed":
        next_agent = "mitre_agent"
        reasoning = "Threat intel enriched. Handing off to MITRE ATT&CK Agent for kill-chain mapping."
    elif current == "mitre_completed":
        next_agent = "evidence_validation_agent"
        reasoning = "MITRE mapped. Handing off to Evidence Validation Agent for grounding checks."
    elif current == "evidence_validation_completed":
        next_agent = "risk_agent"
        reasoning = "Grounding verified. Handing off to Risk Agent for impact evaluation."
    elif current == "risk_completed":
        next_agent = "reporting_agent"
        reasoning = "Risk calculated. Handing off to Reporting Agent for final dossier synthesis."
    elif current == "reporting_completed":
        next_agent = "human_review"
        state["is_complete"] = True
        reasoning = "All agent deliverables complete. Handing off to human analyst for review."
    else:
        next_agent = "reporting_agent"
        reasoning = "Default convergence path to reporting."

    state["next_agent"] = next_agent
    state["current_step"] = f"supervisor_{next_agent}"

    trace.append({
        "step_index": step_index,
        "agent": "supervisor_agent",
        "state": f"ROUTE_TO_{next_agent.upper()}",
        "tool_used": None,
        "input_summary": f"Current stage: {current}",
        "output_summary": reasoning,
        "model": "deterministic-agentic-v1",
        "model_version": "1.0.0",
        "prompt_version": "v1.2",
        "execution_ms": (time.time() - start_time) * 1000.0,
        "success": True,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })

    state["trace"] = trace
    state["budget_usage"] = budget
    return state
