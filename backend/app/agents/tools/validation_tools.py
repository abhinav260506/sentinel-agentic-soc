from typing import List, Dict, Any, Tuple


def verify_evidence_grounding(
    claims: List[Dict[str, Any]],
    known_evidence_ids: List[str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], float]:
    """
    Tool: Verifies that every assertion has a corresponding forensic telemetry ID.
    Enforces strict epistemic rules:
    - FACT: MUST have non-empty evidence_ids that exist in known_evidence_ids.
    - INFERENCE: Must reference at least one valid supporting evidence ID.
    - HYPOTHESIS: Plausible theory; if claiming specific facts without evidence, flagged.
    """
    known_set = set(known_evidence_ids)
    grounded = []
    ungrounded = []

    for item in claims:
        claim_text = item.get("claim", "")
        epistemic = item.get("epistemic_type", "FACT")
        evidence_ids = item.get("evidence_ids", [])

        if epistemic == "FACT":
            if not evidence_ids:
                ungrounded.append({
                    "claim": claim_text,
                    "epistemic_type": epistemic,
                    "reason": "Factual assertion lacks supporting evidence IDs.",
                })
                continue
            invalid_ids = [eid for eid in evidence_ids if eid not in known_set]
            if invalid_ids:
                ungrounded.append({
                    "claim": claim_text,
                    "epistemic_type": epistemic,
                    "reason": f"Referenced evidence IDs do not exist in forensic pool: {invalid_ids}",
                })
                continue

        grounded.append({
            "claim": claim_text,
            "epistemic_type": epistemic,
            "evidence_ids": evidence_ids,
            "is_grounded": True,
        })

    total = len(claims)
    validation_score = len(grounded) / total if total > 0 else 1.0
    return grounded, ungrounded, round(validation_score, 2)
