# core/rag_store.py
"""
RAG (Retrieval-Augmented Generation) Knowledge Store.

Wraps ChromaDB to provide vector-similarity search over a curated
security knowledge base.  Documents in ``data/knowledge/`` are
automatically ingested on first use.

Usage in llm_client.py:
    from core.rag_store import rag_store
    chunks = rag_store.retrieve("SQL injection remediation", top_k=3)

Zero extra LLM API calls — this module only enriches prompts.
"""

import os
import hashlib
from pathlib import Path
from typing import List, Dict, Any, Optional

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_KNOWLEDGE_DIR = _PROJECT_ROOT / "data" / "knowledge"
_DEFAULT_PERSIST_DIR = _PROJECT_ROOT / "data" / "chroma_db"

# Chunking parameters
_CHUNK_SIZE = 500       # approximate tokens (chars / 4)
_CHUNK_OVERLAP = 80     # overlap in characters between chunks
_CHAR_CHUNK_SIZE = _CHUNK_SIZE * 4   # rough token→char conversion


class RagStore:
    """In-process ChromaDB vector store for security knowledge retrieval."""

    def __init__(
        self,
        persist_dir: Optional[str] = None,
        knowledge_dir: Optional[str] = None,
    ):
        self._persist_dir = Path(persist_dir) if persist_dir else _DEFAULT_PERSIST_DIR
        self._knowledge_dir = Path(knowledge_dir) if knowledge_dir else _DEFAULT_KNOWLEDGE_DIR
        self._collection = None
        self._client = None
        self._ready = False
        self._auto_ingested = False

    # -------------------------------------------------------------- startup

    def _ensure_client(self) -> None:
        """Lazy-init ChromaDB client and collection."""
        if self._client is not None:
            return

        import chromadb

        self._persist_dir.mkdir(parents=True, exist_ok=True)

        # ChromaDB >= 0.4 uses PersistentClient
        try:
            self._client = chromadb.PersistentClient(
                path=str(self._persist_dir),
            )
        except (AttributeError, TypeError):
            # Very old ChromaDB — fall back to legacy Settings API
            from chromadb.config import Settings
            self._client = chromadb.Client(Settings(
                persist_directory=str(self._persist_dir),
                anonymized_telemetry=False,
            ))

        self._collection = self._client.get_or_create_collection(
            name="security_knowledge",
            metadata={"description": "OWASP, CWE, and vulnerability knowledge base"},
        )

        self._ready = self._collection.count() > 0

    # ------------------------------------------------------------ chunking

    @staticmethod
    def _chunk_text(text: str, source: str) -> List[Dict[str, str]]:
        """Split *text* into overlapping chunks with source metadata."""
        chunks: List[Dict[str, str]] = []
        start = 0
        idx = 0

        while start < len(text):
            end = start + _CHAR_CHUNK_SIZE

            # Try to break at a paragraph or sentence boundary
            if end < len(text):
                # Look for paragraph break first
                para_break = text.rfind("\n\n", start + _CHAR_CHUNK_SIZE // 2, end + 200)
                if para_break != -1:
                    end = para_break
                else:
                    # Fall back to sentence boundary
                    for sep in (". ", ".\n", "\n"):
                        sent_break = text.rfind(sep, start + _CHAR_CHUNK_SIZE // 2, end + 100)
                        if sent_break != -1:
                            end = sent_break + len(sep)
                            break

            chunk_text = text[start:end].strip()
            if chunk_text:
                chunks.append({
                    "text": chunk_text,
                    "source": source,
                    "chunk_index": str(idx),
                })
                idx += 1

            start = max(start + 1, end - _CHUNK_OVERLAP)

        return chunks

    @staticmethod
    def _hash_id(text: str, source: str, index: int) -> str:
        """Deterministic document ID from content."""
        raw = f"{source}:{index}:{text[:200]}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

    # ----------------------------------------------------------- ingestion

    def ingest_directory(self, directory: Optional[str] = None) -> int:
        """Read all .md and .txt files from *directory* and upsert into ChromaDB.

        Returns the number of chunks ingested.
        """
        self._ensure_client()

        target_dir = Path(directory) if directory else self._knowledge_dir
        if not target_dir.exists():
            print(f"[RAG] Knowledge directory not found: {target_dir}")
            return 0

        all_chunks: List[Dict[str, str]] = []

        for filepath in sorted(target_dir.iterdir()):
            if filepath.suffix.lower() not in (".md", ".txt"):
                continue

            try:
                content = filepath.read_text(encoding="utf-8")
            except Exception as e:
                print(f"[RAG] Failed to read {filepath.name}: {e}")
                continue

            chunks = self._chunk_text(content, source=filepath.name)
            all_chunks.extend(chunks)
            print(f"[RAG] Chunked {filepath.name} → {len(chunks)} chunks")

        if not all_chunks:
            print("[RAG] No documents found to ingest.")
            return 0

        # Batch upsert (ChromaDB supports batches up to ~5000)
        ids = [
            self._hash_id(c["text"], c["source"], int(c["chunk_index"]))
            for c in all_chunks
        ]
        documents = [c["text"] for c in all_chunks]
        metadatas = [{"source": c["source"], "chunk_index": c["chunk_index"]} for c in all_chunks]

        self._collection.upsert(ids=ids, documents=documents, metadatas=metadatas)

        # Persist if the client supports it
        if hasattr(self._client, "persist"):
            self._client.persist()

        self._ready = True
        print(f"[RAG] Ingested {len(all_chunks)} chunks from {target_dir}")
        return len(all_chunks)

    # ----------------------------------------------------------- retrieval

    def _auto_ingest_if_needed(self) -> None:
        """Auto-ingest knowledge docs on first retrieval if the collection is empty."""
        if self._auto_ingested:
            return
        self._auto_ingested = True

        if self._collection.count() == 0 and self._knowledge_dir.exists():
            print("[RAG] Collection is empty — auto-ingesting knowledge base...")
            self.ingest_directory()

    def retrieve(self, query: str, top_k: int = 3) -> List[str]:
        """Return the *top_k* most relevant text chunks for *query*.

        Returns an empty list if the store is not ready or the query is empty.
        """
        if not query or not query.strip():
            return []

        self._ensure_client()
        self._auto_ingest_if_needed()

        if self._collection.count() == 0:
            return []

        try:
            results = self._collection.query(
                query_texts=[query.strip()],
                n_results=min(top_k, self._collection.count()),
            )

            docs = results.get("documents", [[]])[0]
            return [d for d in docs if d]

        except Exception as e:
            print(f"[RAG] Retrieval error: {e}")
            return []

    # ------------------------------------------------------------- status

    def is_ready(self) -> bool:
        """True if the collection has at least one document."""
        try:
            self._ensure_client()
            self._auto_ingest_if_needed()
            return self._collection.count() > 0
        except Exception:
            return False

    def stats(self) -> Dict[str, Any]:
        """Return store statistics."""
        try:
            self._ensure_client()
            return {
                "ready": self.is_ready(),
                "document_count": self._collection.count() if self._collection else 0,
                "persist_dir": str(self._persist_dir),
                "knowledge_dir": str(self._knowledge_dir),
            }
        except Exception as e:
            return {"ready": False, "error": str(e)}

    def clear(self) -> None:
        """Delete all documents from the collection."""
        self._ensure_client()
        # Delete the collection and recreate it
        self._client.delete_collection("security_knowledge")
        self._collection = self._client.get_or_create_collection(
            name="security_knowledge",
            metadata={"description": "OWASP, CWE, and vulnerability knowledge base"},
        )
        self._ready = False
        self._auto_ingested = False
        print("[RAG] Collection cleared.")


# Module-level singleton — shared across the app
rag_store = RagStore()
