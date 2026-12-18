from typing import Dict, Any, Optional
from app.knowledge.catalogs.mitre_catalog import (
    VERIFIED_MITRE_CATALOG,
    is_valid_mitre_technique,
    get_mitre_technique,
)


def lookup_mitre_technique(technique_id: str) -> Optional[Dict[str, Any]]:
    """
    Authoritative MITRE ATT&CK lookup tool backed by the Phase 6 Enterprise Catalog.
    Strictly guarantees zero hallucination: returns None if the technique is unverified.
    """
    clean_id = technique_id.strip().upper()
    if not is_valid_mitre_technique(clean_id):
        return None

    data = get_mitre_technique(clean_id)
    if not data:
        return None

    return {
        "technique_id": clean_id,
        "name": data["technique_name"],
        "tactic": data["tactic"],
        "description": data["description"],
        "detection_guidance": data.get("detection_guidance", ""),
        "mitigation": data.get("mitigation", ""),
        "platforms": data.get("platforms", []),
        "source": data.get("source", "MITRE ATT&CK Enterprise v14"),
    }
