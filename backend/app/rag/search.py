import re
from typing import List, Dict, Any, Optional
from app.rag.embeddings import embedding_engine
from app.rag.defenses import RAGSecuritySentinel


class HybridRAGSearchEngine:
    """
    Hybrid Search and Reranker for Cybersecurity Knowledge Bases.
    Combines:
    1. Dense Vector Cosine Similarity (semantic conceptual match)
    2. Exact Lexical / Token Matching (crucial for technique IDs like T1110.001, registry keys, process names)
    3. Authority & Trust Level Weighting (prioritizes authoritative official playbooks/standards)
    """

    TRUST_WEIGHTS = {
        "VERIFIED_AUTHORITATIVE": 1.0,
        "INTERNAL": 0.85,
        "COMMUNITY": 0.6,
        "UNTRUSTED_COMMUNITY": 0.3,
    }

    @staticmethod
    def _compute_lexical_overlap(query_tokens: List[str], text: str) -> float:
        """Compute lexical recall with bonus for exact multi-token phrases."""
        if not query_tokens or not text:
            return 0.0
        text_lower = text.lower()
        matched = 0
        for tok in query_tokens:
            if tok in text_lower:
                matched += 1

        base_ratio = matched / len(query_tokens)

        # Bonus for exact technique ID or keyword match
        exact_bonus = 0.0
        query_str = " ".join(query_tokens)
        if len(query_str) > 4 and query_str in text_lower:
            exact_bonus = 0.25

        return min(1.0, base_ratio + exact_bonus)

    @classmethod
    def search_and_rerank(
        cls,
        query: str,
        chunks: List[Any],  # Can be KnowledgeChunk models or dicts
        top_k: int = 5,
        min_confidence: float = 0.4,
        include_untrusted: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Executes hybrid retrieval over available chunks and produces reranked results.
        """
        if not query.strip() or not chunks:
            return []

        query_embedding = embedding_engine.generate_embedding(query)
        query_tokens = [t.lower() for t in re.findall(r"[\w\.\-]+", query) if len(t) > 1]

        scored_candidates = []

        for chunk in chunks:
            # Handle both SQLAlchemy model instances and dicts
            chunk_dict = chunk if isinstance(chunk, dict) else {
                "chunk_id": chunk.chunk_id,
                "document_id": chunk.document_id,
                "collection": chunk.collection,
                "section": chunk.section,
                "content": chunk.content,
                "embedding": chunk.embedding,
                "source": chunk.source,
                "version": chunk.version,
                "confidence": chunk.confidence,
                "trust_level": chunk.trust_level,
                "created_at": str(chunk.created_at),
                "metadata_json": chunk.metadata_json or {},
            }

            trust = chunk_dict.get("trust_level", "VERIFIED_AUTHORITATIVE")
            if not include_untrusted and trust in ["UNTRUSTED", "UNTRUSTED_COMMUNITY"]:
                continue

            conf = float(chunk_dict.get("confidence", 1.0))
            if conf < min_confidence:
                continue

            # 1. Vector Cosine Similarity
            dense_sim = 0.5
            if chunk_dict.get("embedding"):
                dense_sim = embedding_engine.cosine_similarity(query_embedding, chunk_dict["embedding"])

            # 2. Lexical Keyword Similarity
            lexical_sim = cls._compute_lexical_overlap(query_tokens, chunk_dict.get("content", ""))

            # 3. Trust Multiplier
            trust_mult = cls.TRUST_WEIGHTS.get(trust, 0.5)

            # 4. Composite Rerank Score
            rerank_score = round(
                (0.55 * dense_sim) + (0.35 * lexical_sim) + (0.10 * trust_mult),
                4,
            )

            scored_candidates.append({
                "chunk_id": chunk_dict["chunk_id"],
                "document_id": chunk_dict["document_id"],
                "collection": chunk_dict["collection"],
                "section": chunk_dict["section"],
                "content": chunk_dict["content"],
                "similarity_score": round(dense_sim, 4),
                "rerank_score": rerank_score,
                "source": chunk_dict["source"],
                "version": chunk_dict["version"],
                "confidence": conf,
                "trust_level": trust,
                "timestamp": str(chunk_dict.get("created_at")),
                "metadata": chunk_dict.get("metadata_json", {}),
            })

        # Sort by rerank score descending
        scored_candidates.sort(key=lambda x: x["rerank_score"], reverse=True)
        return scored_candidates[:top_k]

    @classmethod
    def hybrid_search(
        cls,
        db: Any,
        query: str,
        collections: Optional[List[str]] = None,
        top_k: int = 5,
        min_confidence: float = 0.4,
        include_untrusted: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Retrieves chunks from DB and executes hybrid vector + lexical retrieval.
        """
        from app.repositories.knowledge_repo import knowledge_chunk_repo

        all_chunks = []
        if collections:
            for col in collections:
                all_chunks.extend(knowledge_chunk_repo.get_chunks_by_collection(db, collection=col))
        else:
            all_chunks = knowledge_chunk_repo.get_chunks_by_collection(db, collection=None)

        return cls.search_and_rerank(
            query=query,
            chunks=all_chunks,
            top_k=top_k,
            min_confidence=min_confidence,
            include_untrusted=include_untrusted,
        )


hybrid_search_engine = HybridRAGSearchEngine()

