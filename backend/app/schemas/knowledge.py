from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, ConfigDict


class KnowledgeDocumentBase(BaseModel):
    document_id: str
    title: str
    collection: str  # mitre_attack, soc_playbook, detection_rule, security_policy, threat_report, historical_incident
    source: str
    author: Optional[str] = None
    version: str = "1.0"
    trust_level: str = "VERIFIED_AUTHORITATIVE"
    raw_content: str
    metadata_json: Dict[str, Any] = Field(default_factory=dict)
    is_active: bool = True


class KnowledgeDocumentCreate(KnowledgeDocumentBase):
    pass


class KnowledgeDocumentRead(KnowledgeDocumentBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime


class KnowledgeChunkRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    chunk_id: str
    document_id: str
    collection: str
    section: str
    chunk_index: int
    content: str
    token_count: int
    source: str
    version: str
    confidence: float
    trust_level: str
    metadata_json: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class KnowledgeSearchQuery(BaseModel):
    query: str
    collections: Optional[List[str]] = Field(default=None, description="Filter collections: mitre_attack, soc_playbook, etc.")
    top_k: int = Field(5, ge=1, le=50)
    min_confidence: float = Field(0.4, ge=0.0, le=1.0)
    include_untrusted: bool = Field(False, description="Whether to include untrusted external community docs")


class KnowledgeSearchResultItem(BaseModel):
    chunk_id: str
    document_id: str
    collection: str
    section: str
    content: str
    similarity_score: float
    rerank_score: float
    source: str
    version: str
    confidence: float
    trust_level: str
    timestamp: str
    metadata: Dict[str, Any] = Field(default_factory=dict)


class KnowledgeSearchResponse(BaseModel):
    query: str
    total_matched: int
    execution_time_ms: float
    results: List[KnowledgeSearchResultItem]
    rag_context: str = Field("", description="Pre-formatted, security-delimited RAG context ready for LLM consumption")


class ThreatIntelRecordRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: Optional[int] = None
    indicator: str
    ioc_type: str
    threat_type: str
    threat_actor: Optional[str] = None
    campaign: Optional[str] = None
    confidence: float
    trust_rating: str  # VERIFIED_AUTHORITATIVE, HIGH, MEDIUM, LOW, UNTRUSTED_COMMUNITY
    source: str
    tags: List[str] = Field(default_factory=list)
    description: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    is_malicious: bool = True
    decay_score: float = Field(1.0, description="Calculated freshness retention score (0.0 to 1.0)")


class BulkEnrichmentRequest(BaseModel):
    indicators: List[Dict[str, str]] = Field(..., description="List of dicts with 'value' and optional 'type'")


class BulkEnrichmentResponse(BaseModel):
    total_queried: int
    matched_count: int
    results: List[ThreatIntelRecordRead]


class MitreTechniqueLookupRead(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    description: str
    detection_guidance: str
    mitigation: str
    platforms: List[str] = Field(default_factory=list)
    data_sources: List[str] = Field(default_factory=list)
    source: str = "MITRE ATT&CK Enterprise v14"
    is_verified: bool = True


class EvidenceLinkedEnrichmentRequest(BaseModel):
    incident_id: str
    evidence_ids: List[str] = Field(default_factory=list)


class EvidenceLinkedEnrichmentResponse(BaseModel):
    incident_id: str
    mitre_techniques: List[MitreTechniqueLookupRead]
    threat_intel: List[ThreatIntelRecordRead]
    applicable_playbooks: List[Dict[str, Any]]
    applicable_policies: List[Dict[str, Any]]
    rag_context: str
