# core/llm_client.py
"""
LLM Client - Functions to interact with LLM providers:
- Ollama
- OpenAI
- Claude
- Gemini
"""

import json
import re
import requests
from typing import Optional, Dict, Any, List
from core.config import LlmConfig
from core.cache import llm_cache
try:
    from core.rag_store import rag_store
except ImportError:
    rag_store = None  # ChromaDB not installed — RAG disabled gracefully


def _build_messages(
    cfg: LlmConfig,
    user_text: str,
    context: Optional[Dict[str, Any]] = None,
    history: Optional[List[Dict[str, str]]] = None,
) -> List[Dict[str, str]]:
    messages: List[Dict[str, str]] = []

    # Filter history to only meaningful exchanges (exclude LLM errors)
    meaningful_history = None
    if history:
        meaningful_history = [
            msg for msg in history
            if msg.get("role") in ("user", "assistant")
            and not str(msg.get("content", "")).startswith("(LLM error)")
            and not str(msg.get("content", "")).startswith("LLM is not connected")
        ]
        # Only count as real history if there's at least one successful assistant reply
        has_real_history = any(
            msg.get("role") == "assistant" for msg in meaningful_history
        )
    else:
        has_real_history = False

    # Adaptive prompt selection:
    #   has real history       → chat    (conversational follow-up)
    #   context + no history   → triage  (structured alert explanation)
    #   no context + no history → general (tool guidance, open questions)
    if has_real_history:
        prompt = cfg.chat_system_prompt
    elif context:
        prompt = cfg.triage_system_prompt
    else:
        prompt = cfg.general_system_prompt

    messages.append({"role": "system", "content": prompt})

    # Include only meaningful history in the messages
    if meaningful_history:
        for msg in meaningful_history:
            messages.append({"role": msg["role"], "content": msg["content"]})

    # RAG: retrieve relevant security knowledge
    rag_context = ""
    if rag_store and rag_store.is_ready():
        rag_query = user_text[:500]
        if context:
            rag_query = f"{context.get('alert', context.get('name', ''))} {rag_query}"
        rag_chunks = rag_store.retrieve(rag_query, top_k=3)
        if rag_chunks:
            rag_context = (
                "\n\n--- Relevant Security Knowledge ---\n"
                + "\n\n".join(rag_chunks)
                + "\n--- End Knowledge ---\n\n"
            )

    if context:
        ctx_json = json.dumps(context, indent=2)[:6000]
        user_content = (
            f"Here is the scan finding (JSON):\n```json\n{ctx_json}\n```\n\n"
            f"{rag_context}"
            f"{user_text}"
        )
    else:
        user_content = f"{rag_context}{user_text}" if rag_context else user_text

    messages.append({"role": "user", "content": user_content})
    return messages


def _call_provider(cfg: LlmConfig, messages: List[Dict[str, str]]) -> str:
    provider = cfg.provider.lower()

    if provider == "ollama":
        return _chat_ollama(cfg, messages)
    if provider == "openai":
        return _chat_openai(cfg, messages)
    if provider == "claude":
        return _chat_claude(cfg, messages)
    if provider == "gemini":
        return _chat_gemini(cfg, messages)

    raise ValueError(f"Unknown provider: {cfg.provider}")


def _extract_json_block(text: str) -> str:
    text = (text or "").strip()

    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?", "", text).strip()
        text = re.sub(r"```$", "", text).strip()

    first = text.find("{")
    last = text.rfind("}")
    if first != -1 and last != -1 and last > first:
        return text[first:last + 1]

    return text


def _normalize_interpretation(parsed: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(parsed, dict):
        parsed = {}

    parsed.setdefault("page_goal", "unknown")
    parsed.setdefault("candidate_parameters", [])
    parsed.setdefault("candidate_actions", [])
    parsed.setdefault("candidate_urls", [])
    parsed.setdefault("forms", [])
    parsed.setdefault("suggested_requests", [])
    parsed.setdefault("reasoning_summary", "")

    for key in [
        "candidate_parameters",
        "candidate_actions",
        "candidate_urls",
        "forms",
        "suggested_requests",
    ]:
        if not isinstance(parsed.get(key), list):
            parsed[key] = []

    if not isinstance(parsed.get("page_goal"), str):
        parsed["page_goal"] = str(parsed["page_goal"])

    if not isinstance(parsed.get("reasoning_summary"), str):
        parsed["reasoning_summary"] = str(parsed["reasoning_summary"])

    return parsed


def _dedupe_keep_order(items: List[Any]) -> List[Any]:
    seen = set()
    result = []
    for item in items:
        key = json.dumps(item, sort_keys=True) if isinstance(item, (dict, list)) else str(item)
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result


def _extract_candidate_params_from_text(text: str) -> List[str]:
    text_l = (text or "").lower()
    params = []

    # Common parameter names
    common_params = [
        "id", "user", "uid", "pid", "item", "cat", "category",
        "name", "search", "q", "query", "page", "lang", "sort"
    ]

    for p in common_params:
        if re.search(rf"\b{re.escape(p)}\b", text_l):
            params.append(p)

    # Strong hints like "input the ID as parameter"
    if "input the id as parameter" in text_l:
        params.append("id")
    if "id as parameter" in text_l:
        params.append("id")
    if "pass id" in text_l:
        params.append("id")
    if "parameter with numeric value" in text_l:
        params.append("id")

    return _dedupe_keep_order(params)


def _build_candidate_urls(base_url: str, params: List[str]) -> List[str]:
    urls = []
    if not base_url:
        return urls

    base = base_url.rstrip("/")

    for p in params:
        if p == "id":
            urls.append(f"{base}/?id=1")
            urls.append(f"{base}/?id=2")
        elif p in ("q", "query", "search", "name"):
            urls.append(f"{base}/?{p}=test")
            urls.append(f"{base}/?{p}=admin")
        else:
            urls.append(f"{base}/?{p}=1")

    return _dedupe_keep_order(urls)


def _heuristic_page_interpretation(page_data: Dict[str, Any], raw_text: str = "") -> Dict[str, Any]:
    url = page_data.get("url", "")
    title = page_data.get("title", "")
    visible_text = page_data.get("visible_text", "")
    raw_html = page_data.get("raw_html_excerpt", "")
    forms = page_data.get("forms", [])
    links = page_data.get("links", [])

    combined_text = "\n".join([
        str(title or ""),
        str(visible_text or ""),
        str(raw_html or ""),
        str(raw_text or ""),
    ])

    candidate_parameters = _extract_candidate_params_from_text(combined_text)
    candidate_urls = _build_candidate_urls(url, candidate_parameters)
    candidate_actions = []

    if candidate_parameters:
        candidate_actions.append("test_get_parameters")
    if forms:
        candidate_actions.append("test_forms")
    if "login" in combined_text.lower():
        candidate_actions.append("test_login_form")
    if not candidate_actions and links:
        candidate_actions.append("follow_links")

    suggested_requests = []
    for u in candidate_urls:
        suggested_requests.append({
            "method": "GET",
            "url": u,
            "params": {},
            "headers": {},
            "body": "",
        })

    reasoning = []
    if candidate_parameters:
        reasoning.append(f"Inferred parameters from page text: {', '.join(candidate_parameters)}")
    if candidate_urls:
        reasoning.append(f"Built candidate URLs: {', '.join(candidate_urls[:5])}")
    if not reasoning:
        reasoning.append("Heuristic fallback could not infer strong targets from the page.")

    return {
        "page_goal": "parameter_input_page" if candidate_parameters else "unknown",
        "candidate_parameters": candidate_parameters,
        "candidate_actions": _dedupe_keep_order(candidate_actions),
        "candidate_urls": candidate_urls,
        "forms": forms if isinstance(forms, list) else [],
        "suggested_requests": suggested_requests,
        "reasoning_summary": " | ".join(reasoning),
    }


def _merge_interpretations(primary: Dict[str, Any], fallback: Dict[str, Any]) -> Dict[str, Any]:
    primary = _normalize_interpretation(primary)
    fallback = _normalize_interpretation(fallback)

    merged = dict(primary)

    for key in [
        "candidate_parameters",
        "candidate_actions",
        "candidate_urls",
        "forms",
        "suggested_requests",
    ]:
        merged[key] = _dedupe_keep_order(primary.get(key, []) + fallback.get(key, []))

    if merged.get("page_goal") in ("", "unknown", None) and fallback.get("page_goal"):
        merged["page_goal"] = fallback["page_goal"]

    if fallback.get("reasoning_summary"):
        if merged.get("reasoning_summary"):
            merged["reasoning_summary"] = (
                f"{merged['reasoning_summary']} | Heuristic: {fallback['reasoning_summary']}"
            )
        else:
            merged["reasoning_summary"] = fallback["reasoning_summary"]

    return merged


def _safe_page_interpretation_fallback(
    raw_text: str = "",
    page_data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if page_data is None:
        page_data = {}

    heuristic = _heuristic_page_interpretation(page_data, raw_text)

    if raw_text:
        heuristic["reasoning_summary"] = (
            f"{heuristic['reasoning_summary']} | Model/raw parse note: {raw_text[:700]}"
        )

    return heuristic


def llm_healthcheck(cfg: LlmConfig) -> bool:
    provider = cfg.provider.lower()

    try:
        if provider == "ollama":
            r = requests.get(f"{cfg.base_url}/api/tags", timeout=5)
            return r.status_code == 200

        if provider == "openai":
            import openai
            client = openai.OpenAI(api_key=cfg.api_key)
            client.models.list()
            return True

        if provider == "claude":
            import anthropic
            client = anthropic.Anthropic(api_key=cfg.api_key)
            client.messages.create(
                model=cfg.model,
                max_tokens=10,
                messages=[{"role": "user", "content": "hi"}],
            )
            return True

        if provider == "gemini":
            import google.generativeai as genai
            genai.configure(api_key=cfg.api_key)
            model = genai.GenerativeModel(cfg.model)
            response = model.generate_content("hi")
            return bool(response)

    except Exception as e:
        print(f"{cfg.provider} healthcheck failed: {e}")
        return False

    return False


def llm_chat(
    cfg: LlmConfig,
    user_text: str,
    context: Optional[Dict[str, Any]] = None,
    history: Optional[List[Dict[str, str]]] = None,
) -> str:
    # Cache first-time alert explanations (no history = triage mode)
    cache_key = None
    if context and not history:
        alert_id = str(context.get("id", context.get("pluginId", "")))
        cache_key = llm_cache.make_chat_key(alert_id, user_text)
        cached = llm_cache.get(cache_key)
        if cached is not None:
            return cached

    messages = _build_messages(cfg, user_text, context, history)

    try:
        result = _call_provider(cfg, messages)
        if cache_key:
            llm_cache.set(cache_key, result)
        return result
    except Exception as e:
        return f"(LLM error) {e}"


def llm_interpret_page(
    cfg: LlmConfig,
    page_data: Dict[str, Any],
) -> Dict[str, Any]:
    # Cache by URL to avoid re-interpreting the same page
    page_url = page_data.get("url", "")
    cache_key = llm_cache.make_page_key(page_url)
    cached = llm_cache.get(cache_key)
    if cached is not None:
        return cached

    # RAG: retrieve vulnerability patterns relevant to this page
    rag_hint = ""
    if rag_store and rag_store.is_ready():
        page_text = page_data.get("visible_text", "")[:300]
        rag_chunks = rag_store.retrieve(f"vulnerability patterns {page_text}", top_k=2)
        if rag_chunks:
            rag_hint = "\nRelevant vulnerability patterns:\n" + "\n".join(rag_chunks) + "\n"

    page_prompt = getattr(
        cfg,
        "page_interpreter_prompt",
        (
            "You analyze webpage data for security testing.\n"
            "Return ONLY valid JSON, with no markdown fences and no extra prose.\n"
            "Required keys:\n"
            "{\n"
            '  "page_goal": "string",\n'
            '  "candidate_parameters": ["param1"],\n'
            '  "candidate_actions": ["test_get_parameters"],\n'
            '  "candidate_urls": ["http://example/?id=1"],\n'
            '  "forms": [],\n'
            '  "suggested_requests": [\n'
            '    {"method":"GET","url":"http://example/?id=1","params":{},"headers":{},"body":""}\n'
            "  ],\n"
            '  "reasoning_summary": "short summary"\n'
            "}\n"
            "If the page text says things like 'input the ID as parameter', infer parameter 'id'.\n"
            "Prefer useful GET parameter guesses over empty arrays."
        ),
    )

    messages = [
        {"role": "system", "content": page_prompt},
        {
            "role": "user",
            "content": (
                "Analyze this webpage data and infer useful parameters, actions, "
                "forms, and suggested requests.\n\n"
                "Rules:\n"
                "1. Return ONLY valid JSON.\n"
                "2. Do not wrap the answer in markdown.\n"
                "3. If text hints at a GET parameter, infer it.\n"
                "4. If text mentions ID as a parameter, include 'id' and candidate URLs like '?id=1'.\n\n"
                f"{rag_hint}"
                f"{json.dumps(page_data, indent=2)[:14000]}"
            ),
        },
    ]

    heuristic = _heuristic_page_interpretation(page_data)

    try:
        raw = _call_provider(cfg, messages)
        candidate = _extract_json_block(raw)
        parsed = json.loads(candidate)

        if not isinstance(parsed, dict):
            return _safe_page_interpretation_fallback(raw, page_data)

        parsed = _normalize_interpretation(parsed)
        merged = _merge_interpretations(parsed, heuristic)

        llm_cache.set(cache_key, merged)
        return merged

    except Exception as e:
        return _safe_page_interpretation_fallback(str(e), page_data)


def _chat_ollama(cfg: LlmConfig, messages: List[Dict[str, str]]) -> str:
    chat_payload = {
        "model": cfg.model,
        "messages": messages,
        "stream": False,
    }

    try:
        r = requests.post(f"{cfg.base_url}/api/chat", json=chat_payload, timeout=180)
        r.raise_for_status()
        data = r.json()
        return (data.get("message", {}).get("content") or "").strip() or "(No response)"
    except Exception:
        flat_prompt = "\n".join(f"[{m['role'].upper()}] {m['content']}" for m in messages)
        gen_payload = {
            "model": cfg.model,
            "prompt": flat_prompt,
            "stream": False,
        }
        r = requests.post(f"{cfg.base_url}/api/generate", json=gen_payload, timeout=180)
        r.raise_for_status()
        data = r.json()
        return (data.get("response") or "").strip() or "(No response)"


def _chat_openai(cfg: LlmConfig, messages: List[Dict[str, str]]) -> str:
    import openai
    client = openai.OpenAI(api_key=cfg.api_key)
    response = client.chat.completions.create(
        model=cfg.model,
        messages=messages,
        temperature=0.2,
    )
    return (response.choices[0].message.content or "").strip()


def _chat_claude(cfg: LlmConfig, messages: List[Dict[str, str]]) -> str:
    import anthropic

    system_text = ""
    chat_messages = []
    for msg in messages:
        if msg["role"] == "system":
            system_text = msg["content"]
        else:
            chat_messages.append(msg)

    client = anthropic.Anthropic(api_key=cfg.api_key)
    response = client.messages.create(
        model=cfg.model,
        max_tokens=4096,
        system=system_text,
        messages=chat_messages,
    )
    return response.content[0].text.strip()


def _chat_gemini(cfg: LlmConfig, messages: List[Dict[str, str]]) -> str:
    import google.generativeai as genai

    genai.configure(api_key=cfg.api_key)

    prompt_parts = []
    for msg in messages:
        prompt_parts.append(f"[{msg['role'].upper()}]\n{msg['content']}")
    flat_prompt = "\n\n".join(prompt_parts)

    model = genai.GenerativeModel(cfg.model)
    response = model.generate_content(flat_prompt)
    text = getattr(response, "text", None)
    if text:
        return text.strip()

    try:
        return response.candidates[0].content.parts[0].text.strip()
    except Exception:
        return "(No response)"
