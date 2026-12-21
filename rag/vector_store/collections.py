"""Collection helpers to index all security playbooks and procedures."""

from __future__ import annotations

from pathlib import Path

from rag.embeddings.generator import EmbeddingGenerator
from rag.ingestion.chunker import chunk_documents
from rag.ingestion.loader import load_documents
from rag.vector_store.chroma_client import LocalChromaClient, VectorCollection


def build_soc_knowledge_collection(
    collection_name: str = "soc_knowledge",
    docs_dir: Path | None = None,
    db_path: Path | None = None,
) -> VectorCollection:
    """Load documents, chunk, embed, and upsert into the local vector store."""
    client = LocalChromaClient(db_path=db_path)
    collection = client.get_or_create_collection(collection_name)

    docs = load_documents(docs_dir=docs_dir)
    chunks = chunk_documents(docs)
    if chunks:
        embedder = EmbeddingGenerator()
        embeddings = embedder.embed_texts([c["text"] for c in chunks])
        collection.upsert(
            ids=[c["id"] for c in chunks],
            documents=[c["text"] for c in chunks],
            embeddings=embeddings,
            metadatas=[{"doc_id": c["doc_id"], "title": c["title"], "category": c["category"]} for c in chunks],
        )
    return collection
