from datetime import datetime, timezone
import time
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session

from app.models.knowledge import KnowledgeDocument, KnowledgeChunk
from app.repositories.knowledge_repo import knowledge_doc_repo, knowledge_chunk_repo
from app.repositories.incident_repo import incident_repo
from app.repositories.alert_repo import alert_repo
from app.repositories.event_repo import event_repo
from app.rag.chunker import SemanticDocumentChunker
from app.rag.search import HybridRAGSearchEngine
from app.rag.defenses import RAGSecuritySentinel
from app.knowledge.catalogs.mitre_catalog import (
    VERIFIED_MITRE_CATALOG,
    is_valid_mitre_technique,
    get_mitre_technique,
    search_mitre_catalog,
)
from app.knowledge.catalogs.playbooks_catalog import SOC_PLAYBOOKS_CATALOG
from app.knowledge.catalogs.policies_catalog import SECURITY_POLICIES_CATALOG
from app.knowledge.catalogs.rules_catalog import SIGMA_DETECTION_RULES_CATALOG
from app.services.threat_intel_service import threat_intel_service
from app.schemas.knowledge import (
    KnowledgeDocumentCreate,
    KnowledgeDocumentRead,
    KnowledgeSearchQuery,
    KnowledgeSearchResponse,
    KnowledgeSearchResultItem,
    MitreTechniqueLookupRead,
    EvidenceLinkedEnrichmentResponse,
)


class KnowledgeService:
    """
    Unified Knowledge and RAG Management Service:
    - Auto-seeds authoritative cybersecurity catalogs (MITRE, Playbooks, Policies, Rules).
    - Preserves strict provenance on chunks (source, document_id, section, timestamp, version, confidence).
    - Hybrid vector + lexical search with composite re-ranking.
    - Anti-hallucination verification for MITRE ATT&CK techniques.
    - RAG poisoning and prompt injection defenses with delimited security contexts.
    """

    def seed_all_catalogs(self, db: Session) -> int:
        """
        Seeds authoritative catalogs into the database and generates
        vector embeddings for chunks if not already loaded.
        """
        required_collections = ("mitre_attack", "soc_playbook", "security_policy", "detection_rule")
        if all(knowledge_doc_repo.count_by_collection(db, col) > 0 for col in required_collections):
            return 0

        seeded_documents = 0

        # 1. Seed MITRE ATT&CK Catalog
        for tech_id, item in VERIFIED_MITRE_CATALOG.items():
            content = f"""# MITRE ATT&CK Technique: {item['technique_id']} - {item['technique_name']}
## Tactic
{item['tactic']}

## Description
{item['description']}

## Detection Guidance
{item['detection_guidance']}

## Mitigation Strategy
{item['mitigation']}

## Target Platforms
{', '.join(item['platforms'])}

## Relevant Data Sources
{', '.join(item['data_sources'])}
"""
            doc_dict = {
                "document_id": f"DOC-MITRE-{tech_id.replace('.', '-')}",
                "title": f"MITRE ATT&CK {item['technique_id']}: {item['technique_name']}",
                "collection": "mitre_attack",
                "source": item.get("source", "MITRE ATT&CK Enterprise v14"),
                "author": "MITRE Corporation",
                "version": "14.0",
                "trust_level": "VERIFIED_AUTHORITATIVE",
                "raw_content": content,
                "metadata_json": {
                    "technique_id": tech_id,
                    "tactic": item["tactic"],
                    "platforms": item["platforms"],
                },
                "is_active": True,
            }
            self._ingest_and_chunk(db, doc_dict)
            seeded_documents += 1

        # 2. Seed SOC Playbooks Catalog
        for pb in SOC_PLAYBOOKS_CATALOG:
            doc_dict = {
                "document_id": pb["document_id"],
                "title": pb["title"],
                "collection": pb["collection"],
                "source": pb["source"],
                "author": pb.get("author", "SecOps Engineering"),
                "version": pb.get("version", "1.0"),
                "trust_level": pb.get("trust_level", "VERIFIED_AUTHORITATIVE"),
                "raw_content": pb["raw_content"],
                "metadata_json": pb.get("metadata", {}),
                "is_active": True,
            }
            self._ingest_and_chunk(db, doc_dict)
            seeded_documents += 1

        # 3. Seed Security Policies Catalog
        for pol in SECURITY_POLICIES_CATALOG:
            doc_dict = {
                "document_id": pol["document_id"],
                "title": pol["title"],
                "collection": pol["collection"],
                "source": pol["source"],
                "author": pol.get("author", "CISO Office"),
                "version": pol.get("version", "1.0"),
                "trust_level": pol.get("trust_level", "VERIFIED_AUTHORITATIVE"),
                "raw_content": pol["raw_content"],
                "metadata_json": pol.get("metadata", {}),
                "is_active": True,
            }
            self._ingest_and_chunk(db, doc_dict)
            seeded_documents += 1

        # 4. Seed SIGMA Detection Rules Catalog
        for rule in SIGMA_DETECTION_RULES_CATALOG:
            doc_dict = {
                "document_id": rule["document_id"],
                "title": rule["title"],
                "collection": rule["collection"],
                "source": rule["source"],
                "author": rule.get("author", "Threat Detection Engineering"),
                "version": rule.get("version", "1.0"),
                "trust_level": rule.get("trust_level", "VERIFIED_AUTHORITATIVE"),
                "raw_content": rule["raw_content"],
                "metadata_json": rule.get("metadata", {}),
                "is_active": True,
            }
            self._ingest_and_chunk(db, doc_dict)
            seeded_documents += 1

        return seeded_documents

    def _ingest_and_chunk(self, db: Session, doc_data: Dict[str, Any]) -> KnowledgeDocument:
        """
        Creates document and chunks with dense embeddings.
        """
        existing = knowledge_doc_repo.get_by_document_id(db, doc_data["document_id"])
        if existing:
            return existing

        db_doc = knowledge_doc_repo.create(db, obj_in=doc_data)

        # Chunk document into semantic sections
        chunks_data = SemanticDocumentChunker.chunk_document(doc_data)
        if chunks_data:
            knowledge_chunk_repo.bulk_create(db, chunks_data)

        return db_doc

    def ingest_document(
        self, db: Session, doc_create: KnowledgeDocumentCreate
    ) -> KnowledgeDocumentRead:
        """
        Ingests and chunks a new knowledge document with security sanitization.
        """
        # Scan for indirect prompt injection or jailbreak payloads
        is_suspicious, triggered_patterns = RAGSecuritySentinel.detect_injection_attempt(
            doc_create.raw_content
        )
        if is_suspicious:
            doc_create.trust_level = "UNTRUSTED_COMMUNITY"
            doc_create.metadata_json["injection_flagged"] = True
            doc_create.metadata_json["triggered_patterns"] = triggered_patterns

        doc_dict = doc_create.model_dump()
        db_doc = self._ingest_and_chunk(db, doc_dict)
        return KnowledgeDocumentRead.model_validate(db_doc)

    def hybrid_search(
        self, db: Session, query: KnowledgeSearchQuery
    ) -> KnowledgeSearchResponse:
        """
        Executes hybrid dense vector + lexical search and generates
        a grounded RAG context block with security delimiters.
        """
        self.seed_all_catalogs(db)
        start_time = time.perf_counter()

        raw_results = HybridRAGSearchEngine.hybrid_search(
            db=db,
            query=query.query,
            collections=query.collections,
            top_k=query.top_k,
            min_confidence=query.min_confidence,
            include_untrusted=query.include_untrusted,
        )

        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

        items: List[KnowledgeSearchResultItem] = []
        for r in raw_results:
            items.append(
                KnowledgeSearchResultItem(
                    chunk_id=r["chunk_id"],
                    document_id=r["document_id"],
                    collection=r["collection"],
                    section=r["section"],
                    content=r["content"],
                    similarity_score=r["similarity_score"],
                    rerank_score=r["rerank_score"],
                    source=r["source"],
                    version=r["version"],
                    confidence=r["confidence"],
                    trust_level=r["trust_level"],
                    timestamp=r["timestamp"],
                    metadata=r.get("metadata", {}),
                )
            )

        # Generate RAG grounded context with anti-poisoning delimiters
        rag_context = RAGSecuritySentinel.build_grounded_rag_context(raw_results)

        return KnowledgeSearchResponse(
            query=query.query,
            total_matched=len(items),
            execution_time_ms=elapsed_ms,
            results=items,
            rag_context=rag_context,
        )

    def get_mitre_technique_details(
        self, technique_id: str
    ) -> Optional[MitreTechniqueLookupRead]:
        """
        Direct authoritative lookup for MITRE ATT&CK technique.
        Returns None if not verified (anti-hallucination guarantee).
        """
        item = get_mitre_technique(technique_id)
        if not item:
            return None
        return MitreTechniqueLookupRead(**item)

    def validate_mitre_techniques(
        self, technique_ids: List[str]
    ) -> Dict[str, Any]:
        """
        Strict validation separating verified techniques from hallucinations.
        """
        verified = []
        rejected = []
        for tid in technique_ids:
            clean_id = tid.strip().upper()
            if is_valid_mitre_technique(clean_id):
                verified.append(get_mitre_technique(clean_id))
            else:
                rejected.append(
                    {
                        "technique_id": clean_id,
                        "error": f"Technique ID '{clean_id}' is not in authoritative MITRE ATT&CK Enterprise Catalog.",
                        "anti_hallucination_triggered": True,
                    }
                )

        return {
            "is_all_valid": len(rejected) == 0,
            "verified_techniques": verified,
            "rejected_hallucinations": rejected,
        }

    def enrich_incident_with_knowledge(
        self, db: Session, incident_id: str, evidence_ids: Optional[List[str]] = None
    ) -> EvidenceLinkedEnrichmentResponse:
        """
        Deep evidence-linked enrichment:
        1. Gathers IOCs from incident & alerts and enriches via ThreatIntelService.
        2. Validates MITRE techniques against catalog.
        3. Retrieves applicable playbooks and policies via RAG hybrid search.
        4. Compiles grounded RAG context for agent consumption.
        """
        self.seed_all_catalogs(db)
        threat_intel_service.seed_initial_feeds(db)

        incident = incident_repo.get_by_incident_id(db, incident_id)
        if not incident:
            raise ValueError(f"Incident with ID '{incident_id}' not found.")

        # 1. Collect indicators from incident and alerts
        indicators_to_check = set()
        mitre_tech_ids = set()

        # Collect from incident techniques & indicators
        if hasattr(incident, "techniques") and incident.techniques:
            for t in incident.techniques:
                if isinstance(t, str):
                    mitre_tech_ids.add(t)

        if hasattr(incident, "indicators") and incident.indicators:
            for ind in incident.indicators:
                if isinstance(ind, dict) and "value" in ind:
                    indicators_to_check.add(str(ind["value"]))
                elif isinstance(ind, str):
                    indicators_to_check.add(ind)

        # Check incident title and summary for indicators
        if incident.title:
            for word in incident.title.replace("/", " ").replace(":", " ").split():
                if "." in word and len(word) > 6:
                    indicators_to_check.add(word)

        # Collect from related alerts
        alerts = alert_repo.get_by_incident_id(db, incident_id)
        for alert in alerts:
            if alert.mitre_technique:
                mitre_tech_ids.add(alert.mitre_technique)
            if alert.entities:
                for k, v in alert.entities.items():
                    if k in ["ip", "source_ip", "dest_ip", "domain", "url", "file_hash", "hash"] and v:
                        indicators_to_check.add(str(v))

        # Check evidence events
        if evidence_ids:
            for evid in evidence_ids:
                event = event_repo.get_by_event_id(db, evid)
                if event:
                    for val in [event.source_ip, event.destination_ip, event.file_hash, event.domain, event.url]:
                        if val:
                            indicators_to_check.add(str(val))

        # 2. Enrich IOCs via Threat Intel
        threat_intel_matches = threat_intel_service.bulk_enrich(db, list(indicators_to_check))

        # 3. Validate and resolve MITRE techniques
        valid_mitre_list: List[MitreTechniqueLookupRead] = []
        for tid in mitre_tech_ids:
            if is_valid_mitre_technique(tid):
                m_item = get_mitre_technique(tid)
                if m_item:
                    valid_mitre_list.append(MitreTechniqueLookupRead(**m_item))

        # 4. Retrieve playbooks & policies using incident summary
        search_query = f"{incident.title} {' '.join(mitre_tech_ids)}"

        playbook_search = self.hybrid_search(
            db,
            KnowledgeSearchQuery(
                query=search_query,
                collections=["soc_playbook", "security_policy"],
                top_k=4,
                min_confidence=0.3,
            ),
        )

        applicable_playbooks = [
            r.model_dump() for r in playbook_search.results if r.collection == "soc_playbook"
        ]
        applicable_policies = [
            r.model_dump() for r in playbook_search.results if r.collection == "security_policy"
        ]

        return EvidenceLinkedEnrichmentResponse(
            incident_id=incident_id,
            mitre_techniques=valid_mitre_list,
            threat_intel=threat_intel_matches,
            applicable_playbooks=applicable_playbooks,
            applicable_policies=applicable_policies,
            rag_context=playbook_search.rag_context,
        )


knowledge_service = KnowledgeService()
