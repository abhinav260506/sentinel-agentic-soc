import json
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from sqlalchemy.orm import Session

from app.models.knowledge import KnowledgeDocument, KnowledgeChunk
from app.rag.embeddings import embedding_engine
from app.rag.search import HybridRAGSearchEngine

logger = logging.getLogger(__name__)


class EpisodicIncidentMemory:
    """
    Institutional SOC Episodic Memory Store.
    Indexes resolved incident dossiers, root-cause analyses, and analyst resolution playbooks.
    Provides sub-millisecond semantic case-similarity retrieval during autonomous investigation.
    """

    COLLECTION_NAME = "historical_incident"

    @classmethod
    def index_resolved_incident(
        cls,
        db: Session,
        incident_id: str,
        title: str,
        summary: str,
        root_cause: str,
        mitre_techniques: List[str],
        successful_mitigation: str,
        analyst_notes: Optional[str] = None,
        affected_assets: Optional[List[str]] = None,
        severity: str = "HIGH",
        resolution_date: Optional[str] = None,
    ) -> KnowledgeDocument:
        """
        Index a completed incident dossier into episodic memory with vector embeddings.
        """
        doc_id = f"MEM-{incident_id}"
        existing_doc = (
            db.query(KnowledgeDocument)
            .filter(KnowledgeDocument.document_id == doc_id)
            .first()
        )

        content_corpus = (
            f"Incident ID: {incident_id}\n"
            f"Title: {title}\n"
            f"Severity: {severity}\n"
            f"Summary: {summary}\n"
            f"Root Cause: {root_cause}\n"
            f"Techniques: {', '.join(mitre_techniques)}\n"
            f"Successful Mitigation: {successful_mitigation}\n"
            f"Analyst Notes: {analyst_notes or 'No additional notes'}\n"
            f"Affected Assets: {', '.join(affected_assets or [])}"
        )

        metadata = {
            "incident_id": incident_id,
            "title": title,
            "severity": severity,
            "root_cause": root_cause,
            "mitre_techniques": mitre_techniques,
            "successful_mitigation": successful_mitigation,
            "analyst_notes": analyst_notes,
            "affected_assets": affected_assets or [],
            "resolution_date": resolution_date or datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        }

        if existing_doc:
            existing_doc.title = f"Historical Dossier: {title}"
            existing_doc.raw_content = content_corpus
            existing_doc.metadata_json = metadata
            doc = existing_doc
        else:
            doc = KnowledgeDocument(
                document_id=doc_id,
                title=f"Historical Dossier: {title}",
                collection=cls.COLLECTION_NAME,
                source="institutional_soc_memory",
                author="soc_lead",
                version="1.0",
                trust_level="VERIFIED_AUTHORITATIVE",
                raw_content=content_corpus,
                metadata_json=metadata,
                is_active=True,
            )
            db.add(doc)

        db.flush()

        # Compute embedding and persist chunk
        chunk_id = f"CHK-{doc_id}-01"
        embedding_vector = embedding_engine.generate_embedding(content_corpus)

        existing_chunk = (
            db.query(KnowledgeChunk)
            .filter(KnowledgeChunk.chunk_id == chunk_id)
            .first()
        )

        if existing_chunk:
            existing_chunk.content = content_corpus
            existing_chunk.embedding = embedding_vector
            existing_chunk.metadata_json = metadata
        else:
            chunk = KnowledgeChunk(
                chunk_id=chunk_id,
                document_id=doc_id,
                collection=cls.COLLECTION_NAME,
                section="Root Cause & Resolution Dossier",
                chunk_index=0,
                content=content_corpus,
                embedding=embedding_vector,
                token_count=len(content_corpus.split()),
                source="institutional_soc_memory",
                version="1.0",
                confidence=1.0,
                trust_level="VERIFIED_AUTHORITATIVE",
                metadata_json=metadata,
            )
            db.add(chunk)

        db.commit()
        db.refresh(doc)
        logger.info(f"Episodic memory indexed incident {incident_id} (doc_id={doc_id})")
        return doc

    @classmethod
    def query_similar_incidents(
        cls,
        db: Session,
        query: Any,
        top_k: int = 3,
        min_similarity: float = 0.50,
    ) -> List[Dict[str, Any]]:
        """
        Query episodic memory for past incidents semantically or tactically matching the current investigation.
        Accepts either a string or an incident dictionary / object.
        """
        if isinstance(query, dict):
            title = query.get("title", "")
            summary = query.get("summary", "") or query.get("investigation_summary", "")
            techs = query.get("techniques", []) or query.get("mitre_tactics", [])
            assets = query.get("affected_assets", [])
            query_str = f"{title} {summary} {' '.join(techs)} {' '.join(assets)}".strip()
            target_techs = set(techs)
        elif isinstance(query, str):
            query_str = query.strip()
            target_techs = set()
        else:
            query_str = str(query)
            target_techs = set()

        if not query_str:
            return []

        # Retrieve chunks in the historical_incident collection
        chunks = (
            db.query(KnowledgeChunk)
            .filter(
                KnowledgeChunk.collection == cls.COLLECTION_NAME,
                KnowledgeChunk.trust_level == "VERIFIED_AUTHORITATIVE",
            )
            .all()
        )

        if not chunks:
            return []

        query_embedding = embedding_engine.generate_embedding(query_str)
        results = []

        for chunk in chunks:
            if not chunk.embedding:
                continue

            # 1. Cosine vector similarity
            dense_sim = embedding_engine.cosine_similarity(query_embedding, chunk.embedding)

            # 2. Technique overlap bonus
            meta = chunk.metadata_json or {}
            case_techs = set(meta.get("mitre_techniques", []))
            tech_overlap = len(target_techs.intersection(case_techs)) if target_techs else 0
            tech_bonus = min(0.15, tech_overlap * 0.08)

            composite_similarity = min(0.99, dense_sim * 0.85 + tech_bonus)

            if composite_similarity >= min_similarity:
                results.append({
                    "incident_id": meta.get("incident_id", chunk.document_id.replace("MEM-", "")),
                    "title": meta.get("title", "Historical Incident"),
                    "similarity": round(composite_similarity, 3),
                    "similarity_pct": int(round(composite_similarity * 100)),
                    "root_cause": meta.get("root_cause", "Not documented"),
                    "mitre_techniques": meta.get("mitre_techniques", []),
                    "successful_mitigation": meta.get("successful_mitigation", "Standard containment playbook"),
                    "analyst_notes": meta.get("analyst_notes", ""),
                    "affected_assets": meta.get("affected_assets", []),
                    "severity": meta.get("severity", "HIGH"),
                    "resolution_date": meta.get("resolution_date", "Prior Quarter"),
                })

        # Sort descending by similarity
        results.sort(key=lambda x: x["similarity"], reverse=True)
        return results[:top_k]

    @classmethod
    def format_precedent_briefing(cls, similar_cases: List[Dict[str, Any]]) -> str:
        """
        Formats retrieved historical incident precedents into a human-readable and agent-interpretable briefing.
        """
        if not similar_cases:
            return "No statistically significant historical incident precedents identified in episodic memory."

        top_match = similar_cases[0]
        briefing_lines = [
            f"INSTITUTIONAL SOC MEMORY PRECEDENT:",
            f"This intrusion matches {top_match['incident_id']} ({top_match['similarity_pct']}% similarity) involving {top_match['root_cause']}.",
            f"Proven Resolution: {top_match['successful_mitigation']}.",
        ]

        if len(similar_cases) > 1:
            other_cases = [f"{c['incident_id']} ({c['similarity_pct']}%)" for c in similar_cases[1:]]
            briefing_lines.append(f"Secondary Precedents: {', '.join(other_cases)}.")

        return " ".join(briefing_lines)


episodic_memory = EpisodicIncidentMemory()
