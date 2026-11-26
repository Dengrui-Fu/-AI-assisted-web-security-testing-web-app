# core/suggestions.py
"""
Interactive LLM-Driven Suggestions Engine (Task B).

After a scan completes, this module analyses the aggregated alerts and
AI-crawl interpretations and asks the LLM to suggest 3-5 high-value
security tests the user should try next.

Usage in app.py:
    from core.suggestions import suggest_next_steps
    suggestions = suggest_next_steps(llm_cfg, alerts, ai_interpretations)
"""

import json
import hashlib
from typing import List, Dict, Any, Optional

from core.config import LlmConfig
from core.cache import llm_cache

try:
    from core.rag_store import rag_store
except ImportError:
    rag_store = None


# ---------------------------------------------------------------------------
# Prompt
# ---------------------------------------------------------------------------

SUGGESTIONS_SYSTEM_PROMPT = (
    "You are a senior penetration tester reviewing DAST scan results from OWASP ZAP. "
    "Based on the scan findings summary and (optionally) AI-crawl page interpretations, "
    "suggest 3-5 specific, actionable security tests the user should try next.\n\n"
    "For each suggestion, respond with a JSON array of objects with these fields:\n"
    '  "vuln_type": "e.g. SQL Injection, Stored XSS, IDOR",\n'
    '  "severity": "High | Medium | Low",\n'
    '  "url": "the specific URL to test",\n'
    '  "parameter": "the parameter to target (or null)",\n'
    '  "description": "1-2 sentence explanation of why this is worth testing",\n'
    '  "payloads": ["payload1", "payload2", "payload3"],\n'
    '  "reasoning": "what evidence from the scan data led to this suggestion"\n\n'
    "Rules:\n"
    "- Be SPECIFIC: use actual URLs and parameters from the scan data, not generic advice.\n"
    "- Prioritise findings that ZAP flagged but may need manual verification.\n"
    "- Include payloads that are practical and safe for testing (no destructive commands).\n"
    "- If you see patterns across multiple alerts (e.g. same param on different URLs), "
    "call that out.\n"
    "- Return ONLY a JSON array. No markdown, no commentary outside the JSON."
)


# ---------------------------------------------------------------------------
# Alert aggregation — compact summary to fit in context window
# ---------------------------------------------------------------------------

def _summarise_alerts(alerts: List[Dict[str, Any]], max_alerts: int = 30) -> str:
    """Build a compact text summary of alerts for the LLM."""
    if not alerts:
        return "No alerts found."

    # Group by alert type
    groups: Dict[str, list] = {}
    for a in alerts:
        name = a.get("alert", a.get("name", "Unknown"))
        groups.setdefault(name, []).append(a)

    lines = [f"Total alerts: {len(alerts)}\n"]

    count = 0
    for name, items in sorted(groups.items(), key=lambda x: -len(x[1])):
        if count >= max_alerts:
            lines.append(f"... and {len(alerts) - count} more alerts")
            break

        sample = items[0]
        urls = list({i.get("url", "N/A") for i in items})[:3]
        params = list({i.get("param", "") for i in items if i.get("param")})[:3]

        lines.append(
            f"- [{sample.get('risk', 'N/A')}] {name} "
            f"(×{len(items)}, CWE-{sample.get('cweid', sample.get('cwe', 'N/A'))})"
        )
        lines.append(f"  URLs: {', '.join(urls)}")
        if params:
            lines.append(f"  Params: {', '.join(params)}")

        count += len(items)

    return "\n".join(lines)


def _summarise_interpretations(
    interpretations: List[Dict[str, Any]], max_pages: int = 10
) -> str:
    """Build a compact summary of AI-crawl page interpretations."""
    if not interpretations:
        return ""

    lines = [f"\nAI-crawl analysed {len(interpretations)} pages:\n"]

    for item in interpretations[:max_pages]:
        inferred = item.get("inferred", {})
        lines.append(f"- {item.get('page_url', 'Unknown')}")

        goal = inferred.get("page_goal", "")
        if goal:
            lines.append(f"  Goal: {goal}")

        params = inferred.get("candidate_parameters", [])
        if params:
            param_names = [p.get("name", "?") for p in params[:5]]
            lines.append(f"  Candidate params: {', '.join(param_names)}")

        forms = inferred.get("forms", [])
        if forms:
            lines.append(f"  Forms: {len(forms)} detected")

        cand_urls = inferred.get("candidate_urls", [])
        if cand_urls:
            lines.append(f"  Inferred URLs: {', '.join(cand_urls[:3])}")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Cache key
# ---------------------------------------------------------------------------

def _make_cache_key(alerts: List[Dict[str, Any]]) -> str:
    """Deterministic cache key from alert summary."""
    # Hash the sorted alert IDs + types for a stable key
    parts = sorted(
        f"{a.get('id', a.get('pluginId', ''))}:{a.get('alert', a.get('name', ''))}"
        for a in alerts
    )
    digest = hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]
    return f"suggestions:{digest}"


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def suggest_next_steps(
    cfg: LlmConfig,
    alerts: List[Dict[str, Any]],
    ai_interpretations: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Ask the LLM to suggest 3-5 actionable security tests.

    Returns a list of suggestion dicts. On error, returns an empty list.
    """
    if not alerts:
        return []

    # Check cache first
    cache_key = _make_cache_key(alerts)
    cached = llm_cache.get(cache_key)
    if cached is not None:
        return cached

    # Build the user message with compact summaries
    alert_summary = _summarise_alerts(alerts)
    interp_summary = _summarise_interpretations(ai_interpretations or [])

    # Optional RAG enrichment
    rag_context = ""
    if rag_store and rag_store.is_ready():
        # Use top alert types as RAG query
        top_types = list({a.get("alert", a.get("name", "")) for a in alerts})[:5]
        rag_query = " ".join(top_types)
        rag_chunks = rag_store.retrieve(rag_query, top_k=2)
        if rag_chunks:
            rag_context = (
                "\n--- Relevant Security Knowledge ---\n"
                + "\n\n".join(rag_chunks)
                + "\n--- End Knowledge ---\n\n"
            )

    user_message = (
        "Based on the following scan results, suggest 3-5 specific security tests:\n\n"
        f"=== SCAN FINDINGS ===\n{alert_summary}\n\n"
        f"{interp_summary}\n\n"
        f"{rag_context}"
        "Return a JSON array of suggestion objects."
    )

    messages = [
        {"role": "system", "content": SUGGESTIONS_SYSTEM_PROMPT},
        {"role": "user", "content": user_message},
    ]

    try:
        from core.llm_client import _call_provider, _extract_json_block

        raw = _call_provider(cfg, messages)

        # Try to parse JSON array
        cleaned = raw.strip()
        # Handle if wrapped in markdown code block
        if cleaned.startswith("```"):
            import re
            cleaned = re.sub(r"^```(?:json)?", "", cleaned).strip()
            cleaned = re.sub(r"```$", "", cleaned).strip()

        # Find array brackets
        first_bracket = cleaned.find("[")
        last_bracket = cleaned.rfind("]")
        if first_bracket != -1 and last_bracket > first_bracket:
            cleaned = cleaned[first_bracket:last_bracket + 1]

        suggestions = json.loads(cleaned)

        if not isinstance(suggestions, list):
            suggestions = [suggestions] if isinstance(suggestions, dict) else []

        # Validate and normalise each suggestion
        valid = []
        for s in suggestions:
            if not isinstance(s, dict):
                continue
            valid.append({
                "vuln_type": s.get("vuln_type", "Unknown"),
                "severity": s.get("severity", "Medium"),
                "url": s.get("url", "N/A"),
                "parameter": s.get("parameter"),
                "description": s.get("description", ""),
                "payloads": s.get("payloads", []),
                "reasoning": s.get("reasoning", ""),
            })

        llm_cache.set(cache_key, valid)
        return valid

    except Exception as e:
        print(f"[Suggestions] Error generating suggestions: {e}")
        return []
