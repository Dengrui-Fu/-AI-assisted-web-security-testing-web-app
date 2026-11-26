# core/cache.py
"""
Lightweight LLM response cache.

Avoids redundant API calls by caching responses keyed on a hash of
the input content. Supports TTL-based expiration.

Usage in llm_client.py:
    from core.cache import llm_cache
    cached = llm_cache.get(key)
    if cached is not None:
        return cached
    result = _call_provider(...)
    llm_cache.set(key, result)
"""

import hashlib
import json
import time
from typing import Any, Dict, Optional


class LlmCache:
    """In-memory cache with optional TTL (seconds). Defaults to 1 hour."""

    def __init__(self, default_ttl: int = 3600):
        self._store: Dict[str, Dict[str, Any]] = {}
        self.default_ttl = default_ttl
        self.hits = 0
        self.misses = 0

    # ------------------------------------------------------------------ keys

    @staticmethod
    def _hash(data: str) -> str:
        return hashlib.sha256(data.encode("utf-8")).hexdigest()[:16]

    @staticmethod
    def make_page_key(url: str) -> str:
        """Cache key for llm_interpret_page — keyed on URL."""
        return f"page:{LlmCache._hash(url)}"

    @staticmethod
    def make_chat_key(alert_id: str, question: str) -> str:
        """Cache key for llm_chat alert explanations."""
        raw = f"{alert_id}:{question}"
        return f"chat:{LlmCache._hash(raw)}"

    # ------------------------------------------------------------ get / set

    def get(self, key: str) -> Optional[Any]:
        """Return cached value if present and not expired, else None."""
        entry = self._store.get(key)
        if entry is None:
            self.misses += 1
            return None

        if time.time() > entry["expires"]:
            del self._store[key]
            self.misses += 1
            return None

        self.hits += 1
        return entry["value"]

    def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        """Store a value with optional custom TTL."""
        self._store[key] = {
            "value": value,
            "expires": time.time() + (ttl if ttl is not None else self.default_ttl),
        }

    # --------------------------------------------------------------- utils

    def clear(self) -> None:
        """Flush all cached entries."""
        self._store.clear()
        self.hits = 0
        self.misses = 0

    @property
    def size(self) -> int:
        return len(self._store)

    def stats(self) -> Dict[str, int]:
        return {"hits": self.hits, "misses": self.misses, "size": self.size}


# Module-level singleton — shared across the app
llm_cache = LlmCache()
