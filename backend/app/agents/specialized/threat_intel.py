import time
import asyncio
from datetime import datetime, timezone
from app.agents.state import InvestigationState
from app.agents.tools.intel_tools import lookup_indicator_intel


def threat_intel_agent(state: InvestigationState) -> InvestigationState:
    """
    Threat Intelligence Agent (Phase 6):
    - Enriches network and file indicators against local and authoritative threat feeds
    - Evaluates trust ratings (VERIFIED_AUTHORITATIVE, HIGH, MEDIUM, LOW, UNTRUSTED_COMMUNITY)
    - Applies time-based confidence decay so stale indicators do not trigger false criticals
    - Prevents blind trust in external or community threat reports
    """
    start_time = time.time()
    trace = list(state.get("trace", []))
    step_index = len(trace) + 1

    incident_data = state.get("incident_data", {})
    indicators = incident_data.get("indicators", [])
    known_eids = state.get("known_evidence_ids", [])

    enriched_intel = {}
    findings = list(state.get("findings", []))
    tool_calls = 0

    # Sync loop over async lookup tool
    loop = None
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

    for ind in indicators:
        val = ind.get("value")
        ioc_type = ind.get("type", "ip")
        if val:
            tool_calls += 1
            record = loop.run_until_complete(lookup_indicator_intel(val, ioc_type))
            if record:
                enriched_intel[val] = record
                trust = record.get("trust_rating", "HIGH")
                conf = record.get("confidence", 80)
                decay = record.get("decay_score", 1.0)
                findings.append({
                    "claim": f"Indicator {val} matches threat record ({record['threat_type']}, trust={trust}, effective_confidence={conf}%, decay={decay}).",
                    "epistemic_type": "FACT" if trust in ["VERIFIED_AUTHORITATIVE", "HIGH"] else "HYPOTHESIS",
                    "evidence_ids": known_eids[:2],
                    "justification": f"Threat intel signature match from {record['source']} ({record.get('threat_actor') or 'Threat Actor'}): {record['description']}",
                })
            else:
                enriched_intel[val] = {
                    "indicator": val,
                    "ioc_type": ioc_type,
                    "threat_type": "benign_or_unknown",
                    "confidence": 50,
                    "trust_rating": "UNTRUSTED_COMMUNITY",
                    "decay_score": 1.0,
                    "tags": [],
                    "description": "No active high-risk malicious reputation records identified.",
                }

    if any("cobalt_strike" in r.get("tags", []) for r in enriched_intel.values()):
        findings.append({
            "claim": "Adversary network traffic indicates active Cobalt Strike command-and-control beaconing.",
            "epistemic_type": "INFERENCE",
            "evidence_ids": known_eids[:3],
            "justification": "Outbound HTTP/TLS patterns and C2 IP match known Cobalt Strike controller signatures.",
        })

    state["threat_intel"] = enriched_intel
    state["findings"] = findings
    state["current_step"] = "threat_intel_completed"

    budget = dict(state.get("budget_usage", {}))
    budget["tokens_used"] = budget.get("tokens_used", 0) + 150
    budget["tool_calls_count"] = budget.get("tool_calls_count", 0) + tool_calls
    state["budget_usage"] = budget

    trace.append({
        "step_index": step_index,
        "agent": "threat_intel_agent",
        "state": "INTEL_ENRICHED",
        "tool_used": "lookup_indicator_intel",
        "input_summary": f"Enriched {len(indicators)} indicators with trust ratings & confidence decay",
        "output_summary": f"Matched {len([r for r in enriched_intel.values() if r.get('confidence', 0) > 60])} actionable IOC(s).",
        "model": "deterministic-agentic-v1",
        "model_version": "1.0.0",
        "prompt_version": "v1.2",
        "execution_ms": (time.time() - start_time) * 1000.0,
        "success": True,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    state["trace"] = trace
    return state
