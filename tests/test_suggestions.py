# tests/test_suggestions.py
"""
Unit tests for the interactive suggestions engine.
Run with:  python tests/test_suggestions.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.suggestions import _summarise_alerts, _summarise_interpretations, _make_cache_key


def test_summarise_alerts():
    print("=" * 60)
    print("TEST 1: Alert summarisation")
    print("=" * 60)

    alerts = [
        {"alert": "SQL Injection", "risk": "High", "cweid": "89",
         "url": "http://example.com/login", "param": "username"},
        {"alert": "SQL Injection", "risk": "High", "cweid": "89",
         "url": "http://example.com/search", "param": "q"},
        {"alert": "Cross Site Scripting", "risk": "Medium", "cweid": "79",
         "url": "http://example.com/comment", "param": "body"},
    ]

    summary = _summarise_alerts(alerts)
    assert "Total alerts: 3" in summary
    assert "SQL Injection" in summary
    assert "×2" in summary  # SQL injection appears twice
    assert "Cross Site Scripting" in summary
    print(f"  ✅ Summary contains all alert types")
    print(f"  ✅ Grouping works: SQL Injection ×2")
    print()


def test_summarise_empty():
    print("=" * 60)
    print("TEST 2: Empty alerts")
    print("=" * 60)

    summary = _summarise_alerts([])
    assert "No alerts found" in summary
    print(f"  ✅ Empty alerts handled gracefully")
    print()


def test_summarise_interpretations():
    print("=" * 60)
    print("TEST 3: Interpretation summarisation")
    print("=" * 60)

    interps = [
        {
            "page_url": "http://example.com/login",
            "inferred": {
                "page_goal": "User login form",
                "candidate_parameters": [
                    {"name": "username"}, {"name": "password"}
                ],
                "forms": [{"action": "/login", "method": "POST"}],
                "candidate_urls": ["/admin", "/dashboard"],
            }
        }
    ]

    summary = _summarise_interpretations(interps)
    assert "login" in summary.lower()
    assert "username" in summary
    assert "Forms: 1" in summary
    print(f"  ✅ Interpretation summary includes page goal, params, forms")
    print()


def test_empty_interpretations():
    print("=" * 60)
    print("TEST 4: Empty interpretations")
    print("=" * 60)

    summary = _summarise_interpretations([])
    assert summary == ""
    print(f"  ✅ Empty interpretations return empty string")
    print()


def test_cache_key_deterministic():
    print("=" * 60)
    print("TEST 5: Cache key determinism")
    print("=" * 60)

    alerts = [
        {"id": "1", "alert": "SQL Injection"},
        {"id": "2", "alert": "XSS"},
    ]
    key1 = _make_cache_key(alerts)
    key2 = _make_cache_key(alerts)
    assert key1 == key2, "Same alerts should produce same key"

    # Different order should still produce same key (sorted internally)
    alerts_reversed = list(reversed(alerts))
    key3 = _make_cache_key(alerts_reversed)
    assert key1 == key3, "Order should not matter"
    print(f"  ✅ Cache key is deterministic and order-independent")
    print(f"  ✅ Key: {key1}")
    print()


def test_cache_key_changes():
    print("=" * 60)
    print("TEST 6: Different alerts → different cache key")
    print("=" * 60)

    alerts1 = [{"id": "1", "alert": "SQL Injection"}]
    alerts2 = [{"id": "1", "alert": "XSS"}]
    key1 = _make_cache_key(alerts1)
    key2 = _make_cache_key(alerts2)
    assert key1 != key2, "Different alerts should produce different keys"
    print(f"  ✅ Different alert sets produce different cache keys")
    print()


def test_suggest_empty_alerts():
    print("=" * 60)
    print("TEST 7: suggest_next_steps with empty alerts")
    print("=" * 60)

    from core.suggestions import suggest_next_steps
    from core.config import LlmConfig

    cfg = LlmConfig(provider="Ollama", base_url="http://localhost:11434", model="test")
    result = suggest_next_steps(cfg, [])
    assert result == [], f"Empty alerts should return empty list, got: {result}"
    print(f"  ✅ Empty alerts → empty suggestions (no API call)")
    print()


if __name__ == "__main__":
    print()
    print("🧪 Testing Interactive Suggestions Engine")
    print("=" * 60)
    print()

    test_summarise_alerts()
    test_summarise_empty()
    test_summarise_interpretations()
    test_empty_interpretations()
    test_cache_key_deterministic()
    test_cache_key_changes()
    test_suggest_empty_alerts()

    print("=" * 60)
    print("🎉 All tests passed!")
    print("=" * 60)
