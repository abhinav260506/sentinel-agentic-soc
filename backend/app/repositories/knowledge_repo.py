from typing import List, Optional, Dict, Any
from sqlalchemy.orm import Session
from app.models.knowledge import KnowledgeDocument, KnowledgeChunk
from app.repositories.base import BaseRepository


class KnowledgeDocumentRepository(BaseRepository[KnowledgeDocument]):
    def __init__(self):
        super().__init__(KnowledgeDocument)

    def get_by_document_id(self, db: Session, document_id: str) -> Optional[KnowledgeDocument]:
        return db.query(KnowledgeDocument).filter(KnowledgeDocument.document_id == document_id).first()

    def get_by_collection(
        self, db: Session, collection: str, skip: int = 0, limit: int = 100
    ) -> List[KnowledgeDocument]:
        return (
            db.query(KnowledgeDocument)
            .filter(KnowledgeDocument.collection == collection, KnowledgeDocument.is_active == True)
            .offset(skip)
            .limit(limit)
            .all()
        )

    def count_by_collection(self, db: Session, collection: str) -> int:
        return (
            db.query(KnowledgeDocument)
            .filter(KnowledgeDocument.collection == collection, KnowledgeDocument.is_active == True)
            .count()
        )

    def list_active(self, db: Session, skip: int = 0, limit: int = 100) -> List[KnowledgeDocument]:
        return (
            db.query(KnowledgeDocument)
            .filter(KnowledgeDocument.is_active == True)
            .order_by(KnowledgeDocument.created_at.desc())
            .offset(skip)
            .limit(limit)
            .all()
        )


class KnowledgeChunkRepository(BaseRepository[KnowledgeChunk]):
    def __init__(self):
        super().__init__(KnowledgeChunk)

    def get_by_chunk_id(self, db: Session, chunk_id: str) -> Optional[KnowledgeChunk]:
        return db.query(KnowledgeChunk).filter(KnowledgeChunk.chunk_id == chunk_id).first()

    def get_by_document_id(self, db: Session, document_id: str) -> List[KnowledgeChunk]:
        return (
            db.query(KnowledgeChunk)
            .filter(KnowledgeChunk.document_id == document_id)
            .order_by(KnowledgeChunk.chunk_index.asc())
            .all()
        )

    def get_chunks_by_collection(
        self, db: Session, collection: Optional[str] = None, limit: int = 2000
    ) -> List[KnowledgeChunk]:
        query = db.query(KnowledgeChunk)
        if collection:
            query = query.filter(KnowledgeChunk.collection == collection)
        return query.limit(limit).all()

    def bulk_create(self, db: Session, chunks_data: List[Dict[str, Any]]) -> List[KnowledgeChunk]:
        created_chunks = []
        for data in chunks_data:
            chunk = KnowledgeChunk(**data)
            db.add(chunk)
            created_chunks.append(chunk)
        db.commit()
        for chunk in created_chunks:
            db.refresh(chunk)
        return created_chunks

    def delete_by_document_id(self, db: Session, document_id: str) -> int:
        deleted_count = (
            db.query(KnowledgeChunk)
            .filter(KnowledgeChunk.document_id == document_id)
            .delete(synchronize_session=False)
        )
        db.commit()
        return deleted_count


knowledge_doc_repo = KnowledgeDocumentRepository()
knowledge_chunk_repo = KnowledgeChunkRepository()
