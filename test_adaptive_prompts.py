# test_adaptive_prompts.py
"""
Quick test to verify the adaptive prompt selection and caching work.
Run from project root: python test_adaptive_prompts.py
"""

from core.config import LlmConfig
from core.llm_client import _build_messages
from core.cache import llm_cache


def test_prompt_selection():
    cfg = LlmConfig(provider="Ollama", base_url="http://localhost:11434", model="test")

    print("=" * 60)
    print("TEST 1: Triage mode (context, no history)")
    print("  Scenario: User clicks 'Explain with LLM' on an alert")
    print("=" * 60)
    msgs = _build_messages(cfg, "Explain this vulnerability", context={"alert": "SQLi", "risk": "High"})
    system_prompt = msgs[0]["content"]
    assert "When given a scan finding, respond with" in system_prompt, "Should use triage prompt"
    print(f"  ✅ System prompt: triage_system_prompt")
    print(f"  ✅ Starts with: '{system_prompt[:50]}...'")
    print()

    print("=" * 60)
    print("TEST 2: Chat mode (has history)")
    print("  Scenario: User follows up on a previous explanation")
    print("=" * 60)
    history = [
        {"role": "user", "content": "Explain SQLi"},
        {"role": "assistant", "content": "SQL injection is..."},
    ]
    msgs = _build_messages(cfg, "How do I fix it?", context={"alert": "SQLi"}, history=history)
    system_prompt = msgs[0]["content"]
    assert "collaborative conversation" in system_prompt, "Should use chat prompt"
    print(f"  ✅ System prompt: chat_system_prompt")
    print(f"  ✅ Starts with: '{system_prompt[:50]}...'")
    # Should include history messages
    roles = [m["role"] for m in msgs]
    assert roles.count("user") == 2, f"Expected 2 user msgs (1 history + 1 new), got roles: {roles}"
    print(f"  ✅ History included: {len(msgs)} total messages")
    print()

    print("=" * 60)
    print("TEST 3: General mode (no context, no history)")
    print("  Scenario: User asks 'How does this tool work?'")
    print("=" * 60)
    msgs = _build_messages(cfg, "How does this tool work?")
    system_prompt = msgs[0]["content"]
    assert "TOOL FEATURES" in system_prompt, "Should use general prompt"
    print(f"  ✅ System prompt: general_system_prompt")
    print(f"  ✅ Starts with: '{system_prompt[:50]}...'")
    print()

    print("=" * 60)
    print("TEST 4: General mode — off-topic question")
    print("  Scenario: User asks 'What's the weather?'")
    print("=" * 60)
    msgs = _build_messages(cfg, "What's the weather today?")
    system_prompt = msgs[0]["content"]
    assert "TOOL FEATURES" in system_prompt, "Should use general prompt"
    print(f"  ✅ System prompt: general_system_prompt (graceful fallback)")
    print()

    print("=" * 60)
    print("TEST 5: Error-only history (should use GENERAL, not chat)")
    print("  Scenario: Ollama failed twice, user switches to Gemini")
    print("=" * 60)
    error_history = [
        {"role": "user", "content": "hello"},
        {"role": "assistant", "content": "(LLM error) 500 Server Error: Internal Server Error"},
        {"role": "user", "content": "hello"},
        {"role": "assistant", "content": "(LLM error) 500 Server Error: Internal Server Error"},
    ]
    msgs = _build_messages(cfg, "hello", history=error_history)
    system_prompt = msgs[0]["content"]
    assert "TOOL FEATURES" in system_prompt, \
        f"Error-only history should use general prompt, got: '{system_prompt[:50]}'"
    # Error messages should be filtered out from sent messages
    assistant_msgs = [m for m in msgs if m["role"] == "assistant"]
    assert len(assistant_msgs) == 0, f"Error responses should be filtered out, got {len(assistant_msgs)}"
    print(f"  ✅ System prompt: general_system_prompt (errors filtered)")
    print(f"  ✅ Error messages excluded from conversation: {len(msgs)} total messages")
    print()

    print("=" * 60)
    print("TEST 6: Mixed history (errors + success → chat mode)")
    print("  Scenario: First call failed, second succeeded, now following up")
    print("=" * 60)
    mixed_history = [
        {"role": "user", "content": "hello"},
        {"role": "assistant", "content": "(LLM error) 500 Server Error"},
        {"role": "user", "content": "hello"},
        {"role": "assistant", "content": "Hello! I'm ready to help with security triage."},
    ]
    msgs = _build_messages(cfg, "How do I scan?", history=mixed_history)
    system_prompt = msgs[0]["content"]
    assert "collaborative conversation" in system_prompt, \
        f"Mixed history with success should use chat prompt, got: '{system_prompt[:50]}'"
    # Only non-error messages should be included
    assistant_msgs = [m for m in msgs if m["role"] == "assistant"]
    assert len(assistant_msgs) == 1, f"Only successful responses should be included, got {len(assistant_msgs)}"
    assert "(LLM error)" not in assistant_msgs[0]["content"]
    print(f"  ✅ System prompt: chat_system_prompt (real conversation exists)")
    print(f"  ✅ Error messages filtered, success kept: {len(msgs)} total messages")
    print()


def test_cache():
    print("=" * 60)
    print("TEST 7: Cache operations")
    print("=" * 60)
    llm_cache.clear()

    # Test page cache key
    key = llm_cache.make_page_key("http://example.com/login.php")
    llm_cache.set(key, {"page_goal": "login", "candidate_parameters": []})
    cached = llm_cache.get(key)
    assert cached is not None, "Should hit cache"
    assert cached["page_goal"] == "login", "Should return correct data"
    print(f"  ✅ Page cache: set and retrieved successfully")

    # Test chat cache key
    chat_key = llm_cache.make_chat_key("42", "Explain this SQLi")
    llm_cache.set(chat_key, "SQL injection is a vulnerability...")
    assert llm_cache.get(chat_key) == "SQL injection is a vulnerability..."
    print(f"  ✅ Chat cache: set and retrieved successfully")

    # Test cache miss
    assert llm_cache.get("nonexistent") is None
    print(f"  ✅ Cache miss: returns None correctly")

    # Test stats
    stats = llm_cache.stats()
    print(f"  ✅ Cache stats: {stats}")
    assert stats["hits"] == 2
    assert stats["misses"] == 1
    assert stats["size"] == 2
    print(f"  ✅ Stats verified: 2 hits, 1 miss, 2 entries")
    print()


def test_backward_compat():
    print("=" * 60)
    print("TEST 8: Backward compatibility")
    print("=" * 60)
    cfg = LlmConfig(provider="Ollama", base_url="http://localhost:11434", model="test")

    # system_prompt property should still work
    assert cfg.system_prompt == cfg.triage_system_prompt, "system_prompt should alias triage_system_prompt"
    print(f"  ✅ cfg.system_prompt == cfg.triage_system_prompt")

    # All prompts should be non-empty
    assert len(cfg.triage_system_prompt) > 50
    assert len(cfg.chat_system_prompt) > 50
    assert len(cfg.general_system_prompt) > 50
    assert len(cfg.page_interpreter_prompt) > 50
    print(f"  ✅ All 4 prompts are non-empty")
    print()


if __name__ == "__main__":
    print()
    print("🧪 Testing Adaptive Prompts + Caching")
    print("=" * 60)
    print()

    test_prompt_selection()
    test_cache()
    test_backward_compat()

    print("=" * 60)
    print("🎉 All tests passed!")
    print("=" * 60)
