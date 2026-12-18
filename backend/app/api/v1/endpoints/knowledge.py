from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, Query, HTTPException, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.api.deps import require_roles
from app.core.security import RoleEnum
from app.models.user import User
from app.repositories.knowledge_repo import knowledge_doc_repo
from app.services.knowledge_service import knowledge_service
from app.services.threat_intel_service import threat_intel_service
from app.schemas.knowledge import (
    KnowledgeDocumentCreate,
    KnowledgeDocumentRead,
    KnowledgeSearchQuery,
    KnowledgeSearchResponse,
    ThreatIntelRecordRead,
    BulkEnrichmentRequest,
    BulkEnrichmentResponse,
    MitreTechniqueLookupRead,
    EvidenceLinkedEnrichmentRequest,
    EvidenceLinkedEnrichmentResponse,
)

router = APIRouter(prefix="/knowledge", tags=["Cybersecurity Knowledge, RAG & Threat Intelligence"])


@router.get("/catalogs", response_model=Dict[str, Any])
def get_catalog_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR, RoleEnum.SECURITY_ENGINEER])
    ),
) -> Dict[str, Any]:
    """
    Get summary of authoritative cybersecurity knowledge catalogs.
    Auto-seeds all standard catalogs (MITRE, Playbooks, Policies, Rules) on first call.
    """
    knowledge_service.seed_all_catalogs(db)
    threat_intel_service.seed_initial_feeds(db)

    mitre_count = knowledge_doc_repo.count_by_collection(db, "mitre_attack")
    playbook_count = knowledge_doc_repo.count_by_collection(db, "soc_playbook")
    policy_count = knowledge_doc_repo.count_by_collection(db, "security_policy")
    rule_count = knowledge_doc_repo.count_by_collection(db, "detection_rule")
    intel_count = len(threat_intel_service.list_records(db, limit=500))

    return {
        "status": "ready",
        "catalogs": {
            "mitre_attack": mitre_count,
            "soc_playbooks": playbook_count,
            "security_policies": policy_count,
            "detection_rules": rule_count,
            "threat_intel_records": intel_count,
        },
        "version": "1.0.0",
        "embedding_dimensions": 128,
        "anti_hallucination_active": True,
        "rag_poisoning_protection": "STRICT_XML_ENCAPSULATION",
    }


@router.post("/search", response_model=KnowledgeSearchResponse)
def hybrid_search_knowledge(
    query: KnowledgeSearchQuery,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR, RoleEnum.SECURITY_ENGINEER])
    ),
) -> KnowledgeSearchResponse:
    """
    Execute hybrid vector + lexical search across cybersecurity knowledge base.
    Returns ranked knowledge items and safe, XML-encapsulated RAG prompt context.
    """
    return knowledge_service.hybrid_search(db, query)


@router.post("/documents", response_model=KnowledgeDocumentRead, status_code=status.HTTP_201_CREATED)
def ingest_knowledge_document(
    doc_in: KnowledgeDocumentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.SECURITY_ENGINEER])
    ),
) -> KnowledgeDocumentRead:
    """
    Ingest a new knowledge document.
    Scans for indirect prompt injection, generates dense vector embeddings, and stores chunks.
    """
    return knowledge_service.ingest_document(db, doc_in)


@router.get("/documents", response_model=List[KnowledgeDocumentRead])
def list_knowledge_documents(
    collection: Optional[str] = Query(None, description="Filter by collection name"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR, RoleEnum.SECURITY_ENGINEER])
    ),
) -> List[KnowledgeDocumentRead]:
    """List active knowledge documents across collections."""
    knowledge_service.seed_all_catalogs(db)
    if collection:
        docs = knowledge_doc_repo.get_by_collection(db, collection, skip=skip, limit=limit)
    else:
        docs = knowledge_doc_repo.list_active(db, skip=skip, limit=limit)
    return [KnowledgeDocumentRead.model_validate(d) for d in docs]


@router.get("/mitre/{technique_id}", response_model=MitreTechniqueLookupRead)
def get_mitre_technique(
    technique_id: str,
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR, RoleEnum.SECURITY_ENGINEER])
    ),
) -> MitreTechniqueLookupRead:
    """
    Look up verified MITRE ATT&CK technique details.
    Guarantees anti-hallucination: returns 404 if technique does not exist in authoritative catalog.
    """
    result = knowledge_service.get_mitre_technique_details(technique_id)
    if not result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Technique ID '{technique_id}' is not in authoritative MITRE ATT&CK Enterprise Catalog.",
        )
    return result


@router.post("/mitre/validate", response_model=Dict[str, Any])
def validate_mitre_techniques(
    payload: Dict[str, List[str]],
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR, RoleEnum.SECURITY_ENGINEER])
    ),
) -> Dict[str, Any]:
    """
    Validate a list of technique IDs against the MITRE catalog.
    Detects and isolates hallucinated technique IDs.
    """
    technique_ids = payload.get("technique_ids", [])
    return knowledge_service.validate_mitre_techniques(technique_ids)


@router.get("/threat-intel/lookup", response_model=ThreatIntelRecordRead)
def lookup_threat_intel(
    indicator: str = Query(..., description="IP, domain, URL, or hash"),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR, RoleEnum.SECURITY_ENGINEER])
    ),
) -> ThreatIntelRecordRead:
    """
    Enrich an individual IOC indicator with trust ratings and freshness decay.
    """
    record = threat_intel_service.lookup_indicator(db, indicator)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Indicator '{indicator}' not found in active threat intelligence feeds.",
        )
    return record


@router.post("/threat-intel/enrich", response_model=BulkEnrichmentResponse)
def bulk_enrich_threat_intel(
    body: BulkEnrichmentRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR, RoleEnum.SECURITY_ENGINEER])
    ),
) -> BulkEnrichmentResponse:
    """Bulk enrich a list of indicators."""
    indicators = [item.get("value", "") for item in body.indicators if item.get("value")]
    results = threat_intel_service.bulk_enrich(db, indicators)
    return BulkEnrichmentResponse(
        total_queried=len(indicators),
        matched_count=len(results),
        results=results,
    )


@router.get("/threat-intel", response_model=List[ThreatIntelRecordRead])
def list_threat_intel_records(
    ioc_type: Optional[str] = Query(None, description="Filter: ip, domain, url, hash"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR, RoleEnum.SECURITY_ENGINEER])
    ),
) -> List[ThreatIntelRecordRead]:
    """List threat intelligence records with decay scores and trust ratings."""
    return threat_intel_service.list_records(db, ioc_type=ioc_type, skip=skip, limit=limit)


@router.post("/incidents/{incident_id}/enrich", response_model=EvidenceLinkedEnrichmentResponse)
def enrich_incident_knowledge(
    incident_id: str,
    body: Optional[EvidenceLinkedEnrichmentRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.SECURITY_ENGINEER])
    ),
) -> EvidenceLinkedEnrichmentResponse:
    """
    Correlate incident evidence with MITRE techniques, threat intelligence,
    applicable playbooks, and security policies via RAG.
    """
    evidence_ids = body.evidence_ids if body else []
    try:
        return knowledge_service.enrich_incident_with_knowledge(
            db, incident_id=incident_id, evidence_ids=evidence_ids
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
