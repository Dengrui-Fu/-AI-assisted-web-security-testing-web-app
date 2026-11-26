# tests/test_rag_store.py
"""
Unit tests for the RAG knowledge store.

Run with:  python -m pytest tests/test_rag_store.py -v
"""

import os
import shutil
import tempfile
from pathlib import Path

import pytest


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def temp_dirs():
    """Create temporary directories for knowledge docs and ChromaDB."""
    knowledge_dir = tempfile.mkdtemp(prefix="rag_knowledge_")
    persist_dir = tempfile.mkdtemp(prefix="rag_chroma_")
    yield knowledge_dir, persist_dir
    shutil.rmtree(knowledge_dir, ignore_errors=True)
    shutil.rmtree(persist_dir, ignore_errors=True)


@pytest.fixture
def sample_knowledge(temp_dirs):
    """Write sample security documents to the temp knowledge directory."""
    knowledge_dir, persist_dir = temp_dirs

    docs = {
        "sqli.md": (
            "# SQL Injection\n\n"
            "SQL injection (CWE-89) occurs when user input is placed directly "
            "into SQL queries without parameterization. Attackers can extract, "
            "modify, or delete data.\n\n"
            "## Remediation\n"
            "Use parameterized queries. Example:\n"
            "```python\n"
            "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
            "```\n"
        ),
        "xss.md": (
            "# Cross-Site Scripting (XSS)\n\n"
            "XSS (CWE-79) allows attackers to inject client-side scripts into "
            "web pages viewed by other users. Types include reflected, stored, "
            "and DOM-based XSS.\n\n"
            "## Remediation\n"
            "Apply output encoding. Use Content-Security-Policy headers.\n"
        ),
        "headers.md": (
            "# Security Headers\n\n"
            "HTTP security headers protect against common attacks.\n"
            "- Content-Security-Policy: prevents XSS\n"
            "- Strict-Transport-Security: enforces HTTPS\n"
            "- X-Frame-Options: prevents clickjacking\n"
            "- X-Content-Type-Options: prevents MIME sniffing\n"
        ),
    }

    for name, content in docs.items():
        (Path(knowledge_dir) / name).write_text(content, encoding="utf-8")

    return knowledge_dir, persist_dir


@pytest.fixture
def store(sample_knowledge):
    """Create a RagStore with sample docs."""
    from core.rag_store import RagStore
    knowledge_dir, persist_dir = sample_knowledge
    return RagStore(persist_dir=persist_dir, knowledge_dir=knowledge_dir)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestRagStoreIngest:
    """Tests for document ingestion."""

    def test_ingest_returns_chunk_count(self, store):
        count = store.ingest_directory()
        assert count > 0, "Should ingest at least one chunk"

    def test_is_ready_after_ingest(self, store):
        assert not store.is_ready() or store._auto_ingested
        store.ingest_directory()
        assert store.is_ready()

    def test_ingest_empty_directory(self, temp_dirs):
        from core.rag_store import RagStore
        knowledge_dir, persist_dir = temp_dirs
        s = RagStore(persist_dir=persist_dir, knowledge_dir=knowledge_dir)
        count = s.ingest_directory()
        assert count == 0

    def test_ingest_nonexistent_directory(self, temp_dirs):
        from core.rag_store import RagStore
        _, persist_dir = temp_dirs
        s = RagStore(persist_dir=persist_dir, knowledge_dir="/nonexistent/path")
        count = s.ingest_directory()
        assert count == 0

    def test_stats_after_ingest(self, store):
        store.ingest_directory()
        stats = store.stats()
        assert stats["ready"] is True
        assert stats["document_count"] > 0


class TestRagStoreRetrieval:
    """Tests for knowledge retrieval."""

    def test_retrieve_sql_injection(self, store):
        store.ingest_directory()
        results = store.retrieve("SQL injection parameterized queries")
        assert len(results) > 0, "Should return at least one chunk"
        # At least one result should mention SQL
        assert any("SQL" in r or "sql" in r.lower() for r in results)

    def test_retrieve_xss(self, store):
        store.ingest_directory()
        results = store.retrieve("cross-site scripting XSS")
        assert len(results) > 0

    def test_retrieve_security_headers(self, store):
        store.ingest_directory()
        results = store.retrieve("Content-Security-Policy header")
        assert len(results) > 0

    def test_retrieve_respects_top_k(self, store):
        store.ingest_directory()
        results = store.retrieve("security vulnerability", top_k=2)
        assert len(results) <= 2

    def test_retrieve_empty_query(self, store):
        store.ingest_directory()
        results = store.retrieve("")
        assert results == []

    def test_retrieve_whitespace_query(self, store):
        store.ingest_directory()
        results = store.retrieve("   ")
        assert results == []

    def test_retrieve_before_ingest(self, temp_dirs):
        from core.rag_store import RagStore
        knowledge_dir, persist_dir = temp_dirs
        s = RagStore(persist_dir=persist_dir, knowledge_dir="/nonexistent")
        s._auto_ingested = True  # prevent auto-ingest
        results = s.retrieve("SQL injection")
        assert results == []


class TestRagStoreAutoIngest:
    """Tests for auto-ingestion on first retrieval."""

    def test_auto_ingest_on_first_retrieve(self, sample_knowledge):
        from core.rag_store import RagStore
        knowledge_dir, persist_dir = sample_knowledge
        s = RagStore(persist_dir=persist_dir, knowledge_dir=knowledge_dir)
        # First retrieve should trigger auto-ingest
        results = s.retrieve("SQL injection")
        assert len(results) > 0
        assert s.is_ready()


class TestRagStoreClear:
    """Tests for clearing the store."""

    def test_clear_empties_collection(self, store):
        store.ingest_directory()
        assert store.is_ready()
        store.clear()
        assert store._collection.count() == 0


class TestChunking:
    """Tests for the text chunking logic."""

    def test_short_text_single_chunk(self):
        from core.rag_store import RagStore
        chunks = RagStore._chunk_text("Hello world", "test.md")
        assert len(chunks) == 1
        assert chunks[0]["text"] == "Hello world"
        assert chunks[0]["source"] == "test.md"

    def test_long_text_multiple_chunks(self):
        from core.rag_store import RagStore
        # Create text that's definitely longer than one chunk
        long_text = "Security is important. " * 500
        chunks = RagStore._chunk_text(long_text, "big.md")
        assert len(chunks) > 1

    def test_chunks_have_metadata(self):
        from core.rag_store import RagStore
        chunks = RagStore._chunk_text("Test content here", "source.md")
        assert chunks[0]["source"] == "source.md"
        assert chunks[0]["chunk_index"] == "0"
