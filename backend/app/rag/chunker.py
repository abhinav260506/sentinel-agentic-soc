import re
from typing import List, Dict, Any
from app.rag.embeddings import embedding_engine


class SemanticDocumentChunker:
    """
    Semantic Markdown and Text Chunker for Cybersecurity Knowledge Bases.
    Preserves hierarchical section headers, sliding window token overlaps,
    and attaches strict provenance metadata to each chunk.
    """

    def __init__(self, target_chunk_chars: int = 750, overlap_chars: int = 150):
        self.target_chunk_chars = target_chunk_chars
        self.overlap_chars = overlap_chars

    @classmethod
    def chunk_document(
        cls,
        doc_data: Any = None,
        document_id: str = None,
        title: str = None,
        raw_content: str = None,
        collection: str = None,
        source: str = None,
        version: str = "1.0",
        trust_level: str = "VERIFIED_AUTHORITATIVE",
        confidence: float = 1.0,
        extra_metadata: Dict[str, Any] = None,
        target_chunk_chars: int = 750,
        overlap_chars: int = 150,
    ) -> List[Dict[str, Any]]:
        """
        Splits raw content by logical section headers, creates chunk windows,
        and computes dense vector embeddings. Accepts either a dict (doc_data) or explicit args.
        """
        if isinstance(doc_data, dict):
            document_id = doc_data.get("document_id", document_id or "DOC-UNKNOWN")
            title = doc_data.get("title", title or document_id)
            raw_content = doc_data.get("raw_content", raw_content or "")
            collection = doc_data.get("collection", collection or "general")
            source = doc_data.get("source", source or "unknown")
            version = doc_data.get("version", version)
            trust_level = doc_data.get("trust_level", trust_level)
            confidence = doc_data.get("confidence", confidence)
            extra_metadata = doc_data.get("metadata_json", doc_data.get("metadata", extra_metadata or {}))
        elif isinstance(doc_data, str) and document_id is None:
            document_id = doc_data

        raw_content = raw_content or ""
        if not raw_content.strip():
            return []


        # Split by markdown headers while capturing header text
        header_pattern = re.compile(r"(^#{1,4}\s+.+$)", re.MULTILINE)
        parts = header_pattern.split(raw_content)

        sections = []
        current_header = title

        if len(parts) == 1:
            sections.append((current_header, parts[0].strip()))
        else:
            i = 0
            while i < len(parts):
                part = parts[i].strip()
                if not part:
                    i += 1
                    continue
                if header_pattern.match(part):
                    current_header = part.lstrip("#").strip()
                    content = parts[i + 1].strip() if i + 1 < len(parts) else ""
                    sections.append((current_header, content))
                    i += 2
                else:
                    sections.append((current_header, part))
                    i += 1

        chunks = []
        chunk_idx = 0

        for sec_name, sec_text in sections:
            if not sec_text:
                continue

            # If section text fits in a single chunk
            if len(sec_text) <= target_chunk_chars:
                chunk_content = f"[{sec_name}]\n{sec_text}"
                embedding = embedding_engine.generate_embedding(chunk_content)
                chunks.append({
                    "chunk_id": f"{document_id}-CHK-{chunk_idx + 1:02d}",
                    "document_id": document_id,
                    "collection": collection,
                    "section": sec_name,
                    "chunk_index": chunk_idx,
                    "content": chunk_content,
                    "token_count": len(chunk_content.split()),
                    "source": source,
                    "version": version,
                    "confidence": confidence,
                    "trust_level": trust_level,
                    "embedding": embedding,
                    "metadata_json": {
                        **(extra_metadata or {}),
                        "doc_title": title,
                        "section_header": sec_name,
                    },
                })
                chunk_idx += 1
            else:
                # Sliding window chunking
                start = 0
                while start < len(sec_text):
                    end = min(start + target_chunk_chars, len(sec_text))
                    window_text = sec_text[start:end]
                    # Snap to nearest space or newline if not at end
                    if end < len(sec_text):
                        last_space = window_text.rfind(" ")
                        if last_space > target_chunk_chars // 2:
                            end = start + last_space
                            window_text = sec_text[start:end]

                    chunk_content = f"[{sec_name} (Part {chunk_idx + 1})]\n{window_text.strip()}"
                    embedding = embedding_engine.generate_embedding(chunk_content)

                    chunks.append({
                        "chunk_id": f"{document_id}-CHK-{chunk_idx + 1:02d}",
                        "document_id": document_id,
                        "collection": collection,
                        "section": sec_name,
                        "chunk_index": chunk_idx,
                        "content": chunk_content,
                        "token_count": len(chunk_content.split()),
                        "source": source,
                        "version": version,
                        "confidence": confidence,
                        "trust_level": trust_level,
                        "embedding": embedding,
                        "metadata_json": {
                            **(extra_metadata or {}),
                            "doc_title": title,
                            "section_header": sec_name,
                        },
                    })
                    chunk_idx += 1
                    start = end - overlap_chars
                    if start >= len(sec_text) - overlap_chars:
                        break


        return chunks


document_chunker = SemanticDocumentChunker()
