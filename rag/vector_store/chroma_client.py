"""Local persistent vector store client (ChromaDB-compatible interface backed by SQLite)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from rag.embeddings.model import cosine_similarity

DEFAULT_VECTOR_DB = Path(__file__).resolve().parents[2] / "data" / "vector_store" / "rag_vectors.db"


class VectorCollection:
    """SQLite-backed vector collection supporting upsert and semantic top-k query."""

    def __init__(self, name: str, db_path: Path) -> None:
        self.name = name
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_table()

    def _init_table(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vector_chunks (
                    collection TEXT NOT NULL,
                    chunk_id TEXT NOT NULL,
                    text TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    embedding_json TEXT NOT NULL,
                    PRIMARY KEY (collection, chunk_id)
                )
                """
            )
            conn.commit()

    def upsert(self, ids: list[str], documents: list[str], embeddings: list[list[float]], metadatas: list[dict[str, Any]]) -> int:
        with sqlite3.connect(self.db_path) as conn:
            for cid, doc, emb, meta in zip(ids, documents, embeddings, metadatas):
                conn.execute(
                    """
                    INSERT OR REPLACE INTO vector_chunks (collection, chunk_id, text, metadata_json, embedding_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (self.name, cid, doc, json.dumps(meta), json.dumps(emb)),
                )
            conn.commit()
        return len(ids)

    def count(self) -> int:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute("SELECT COUNT(*) FROM vector_chunks WHERE collection=?", (self.name,)).fetchone()
            return int(row[0]) if row else 0

    def query(self, query_embedding: list[float], top_k: int = 5) -> list[dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT chunk_id, text, metadata_json, embedding_json FROM vector_chunks WHERE collection=?",
                (self.name,),
            ).fetchall()
        scored = []
        for cid, text, meta_raw, emb_raw in rows:
            emb = json.loads(emb_raw)
            sim = cosine_similarity(query_embedding, emb)
            scored.append({
                "id": cid,
                "text": text,
                "metadata": json.loads(meta_raw),
                "score": round(sim, 4),
            })
        scored.sort(key=lambda x: x["score"], reverse=True)
        return scored[:top_k]


class LocalChromaClient:
    """Client managing named vector collections."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or DEFAULT_VECTOR_DB

    def get_or_create_collection(self, name: str = "soc_knowledge") -> VectorCollection:
        return VectorCollection(name=name, db_path=self.db_path)
