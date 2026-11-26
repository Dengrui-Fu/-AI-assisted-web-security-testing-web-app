"""
Main Streamlit Application - ZAP + LLM Security Triage Dashboard
Run with: streamlit run app.py
"""

import time
import html
import markdown
import streamlit as st
import pandas as pd
from core.config import ZapConfig, LlmConfig
from core.zap_client import (
    zap_healthcheck,
    zap_fetch_alerts,
    get_zap_version,
    get_alert_summary,
    create_zap_client,
    save_zest_script,
    load_zest_into_zap,
    run_zest_script,
    fetch_page_for_ai,
    build_seed_urls,
    seed_urls_via_zap,
    seed_suggested_requests_via_zap,
)
from core.llm_client import llm_healthcheck, llm_chat, llm_interpret_page
from core.zest_generator import llm_generate_zest_auth
from core.suggestions import suggest_next_steps
from utils.mock_data import mock_alerts

# ============================================================================
# PAGE CONFIG
# ============================================================================

st.set_page_config(
    page_title="ZAP + LLM Triage UI",
    layout="wide"
)

# ============================================================================
# UI STYLES
# ============================================================================

st.markdown("""
<style>
.status-pill {
  display:inline-block;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 700;
  margin-left: 6px;
}
.ok {
  background: rgba(0, 200, 0, 0.15);
  color: #2ecc71;
  border: 1px solid rgba(46, 204, 113, 0.35);
}
.bad {
  background: rgba(255, 0, 0, 0.12);
  color: #ff4d4d;
  border: 1px solid rgba(255, 77, 77, 0.35);
}

.chat-scroll {
  height: 520px;
  overflow-y: auto;
  border: 1px solid rgba(49, 51, 63, 0.2);
  border-radius: 10px;
  padding: 10px;
  background: rgba(255, 255, 255, 0.02);
}

.chat-user {
  background: rgba(0, 123, 255, 0.10);
  border: 1px solid rgba(0, 123, 255, 0.25);
  border-radius: 10px;
  padding: 10px;
  margin-bottom: 10px;
}

.chat-assistant {
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid rgba(255, 255, 255, 0.10);
  border-radius: 10px;
  padding: 10px;
  margin-bottom: 10px;
}

.chat-assistant h1, .chat-assistant h2, .chat-assistant h3 {
  margin-top: 8px;
  margin-bottom: 4px;
}

.chat-assistant code {
  background: rgba(255, 255, 255, 0.08);
  border-radius: 4px;
  padding: 2px 5px;
  font-size: 12px;
}

.chat-assistant pre {
  background: rgba(0, 0, 0, 0.25);
  border-radius: 6px;
  padding: 10px;
  overflow-x: auto;
  font-size: 12px;
}

.chat-assistant ul, .chat-assistant ol {
  padding-left: 20px;
}

/* Hide Streamlit's animated running character, keep the Stop button */
[data-testid="stStatusWidget"] > div:first-child {
    display: none;
}
</style>
""", unsafe_allow_html=True)

# ============================================================================
# SESSION STATE INITIALIZATION
# ============================================================================

def init_session_state():
    defaults = {
        "alerts": [],
        "selected_alert_id": None,
        "chat": [],
        "zap_connected": False,
        "llm_connected": False,
        "zap_version": None,
        "llm_model": None,
        "scan_running": False,
        "scan_log": [],
        "ai_interpretations": [],
        "ai_seeded_urls": [],
        "ai_replayed_requests": [],
        "suggestions": [],
        "suggestions_loading": False,
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val

init_session_state()

# ============================================================================
# SIDEBAR - CONFIGURATION
# ============================================================================

st.sidebar.header("⚙️ Connections")

# ZAP Configuration
st.sidebar.subheader("ZAP Configuration")
zap_url = st.sidebar.text_input("ZAP Base URL", value="http://localhost:8080")
zap_key = st.sidebar.text_input(
    "ZAP API Key",
    value="",
    type="password",
    help="Find this in ZAP: Tools → Options → API"
)

st.sidebar.divider()

# LLM Configuration
st.sidebar.subheader("LLM Configuration")
provider = st.sidebar.selectbox("Provider", ["Ollama", "OpenAI", "Claude", "Gemini"])

_default_urls = {
    "Ollama": "http://localhost:11434",
    "OpenAI": "https://api.openai.com",
    "Claude": "https://api.anthropic.com",
    "Gemini": "https://generativelanguage.googleapis.com"
}
_default_models = {
    "Ollama": "gemma3:4b",
    "OpenAI": "gpt-4o-mini",
    "Claude": "claude-sonnet-4-20250514",
    "Gemini": "gemini-2.5-flash"
}

llm_url = st.sidebar.text_input(
    "LLM Base URL",
    value=_default_urls.get(provider, "http://localhost:11434")
)
model = st.sidebar.text_input(
    "Model",
    value=_default_models.get(provider, "llama3")
)

if provider in ("OpenAI", "Claude", "Gemini"):
    llm_api_key = st.sidebar.text_input("API Key", value="", type="password")
else:
    llm_api_key = ""
    st.sidebar.caption("ℹ️ Ollama runs locally — no API key needed.")

st.sidebar.divider()

# Export section
st.sidebar.subheader("📤 Exports")
st.sidebar.button("Export JSON (stub)", disabled=True)
st.sidebar.button("Export Report (stub)", disabled=True)

# Create config objects
zap_cfg = ZapConfig(base_url=zap_url, api_key=zap_key)
llm_cfg = LlmConfig(provider=provider, base_url=llm_url, model=model, api_key=llm_api_key)

# ============================================================================
# TITLE
# ============================================================================

st.title("🛡️ ZAP + LLM Security Triage Dashboard")

# ============================================================================
# TOP BAR - CONNECTION CONTROLS
# ============================================================================

top1, top2, top3, top4 = st.columns([1, 1, 1, 1])

with top1:
    connect_zap_btn = st.button("Connect ZAP")

with top2:
    connect_llm_btn = st.button("Connect LLM")

with top3:
    zap_class = "ok" if st.session_state.zap_connected else "bad"
    llm_class = "ok" if st.session_state.llm_connected else "bad"
    version_text = f" v{st.session_state.zap_version}" if st.session_state.zap_version else ""
    llm_model_text = f" {st.session_state.llm_model}" if st.session_state.llm_model else ""

    st.markdown(
        f'<span class="status-pill {zap_class}">ZAP{version_text}</span>'
        f'<span class="status-pill {llm_class}">LLM{llm_model_text}</span>',
        unsafe_allow_html=True
    )

with top4:
    try:
        from core.rag_store import rag_store as _rag
        if _rag.is_ready():
            rag_count = _rag.stats().get("document_count", 0)
            st.markdown(
                f'<span class="status-pill ok">RAG ✓ {rag_count} docs</span>',
                unsafe_allow_html=True
            )
        else:
            st.markdown(
                '<span class="status-pill bad">RAG off</span>',
                unsafe_allow_html=True
            )
    except Exception:
        st.markdown(
            '<span class="status-pill bad">RAG N/A</span>',
            unsafe_allow_html=True
        )

# Handle ZAP connection
if connect_zap_btn:
    if not zap_key:
        st.warning("Please enter your ZAP API Key in the sidebar first.")
    else:
        with st.spinner("Connecting to ZAP..."):
            is_healthy = zap_healthcheck(zap_cfg)
            if is_healthy:
                st.session_state.zap_connected = True
                st.session_state.zap_version = get_zap_version(zap_cfg)
                st.success(f"Connected to ZAP v{st.session_state.zap_version} at {zap_url}")
            else:
                st.session_state.zap_connected = False
                st.session_state.zap_version = None
                st.error(f"Failed to connect to ZAP at {zap_url}. Make sure ZAP is running.")
    st.rerun()

# Handle LLM connection
if connect_llm_btn:
    with st.spinner("Connecting to LLM..."):
        is_healthy = llm_healthcheck(llm_cfg)
        if is_healthy:
            st.session_state.llm_connected = True
            st.session_state.llm_model = model
            st.success(f"Connected to {provider} ({model})")
            st.rerun()
        else:
            st.session_state.llm_connected = False
            st.session_state.llm_model = None
            st.error(f"Failed to connect to {provider} at {llm_url}. Is it running?")

st.divider()

# ============================================================================
# SCAN CONFIGURATION
# ============================================================================

st.subheader("🎯 Scan Configuration")

top_left, top_right = st.columns([3, 4])

with top_left:
    st.markdown("### Scan Configuration")

    target = st.text_input("Target URL", placeholder="http://localhost:4280")

    scan_mode = st.selectbox(
        "Scan Mode",
        [
            "Spider only (crawl)",
            "Spider + Active Scan",
            "Fetch existing alerts"
        ]
    )

    btn_col1, btn_col2 = st.columns(2)

    with btn_col1:
        start_scan_btn = st.button(
            "🚀 Start Scan",
            type="primary",
            disabled=not st.session_state.zap_connected,
            use_container_width=True
        )

    with btn_col2:
        load_alerts_btn = st.button(
            "📋 Load Existing Alerts",
            disabled=not st.session_state.zap_connected,
            use_container_width=True
        )

    st.markdown("### 🔐 Authentication (optional)")
    st.caption("Leave blank for unauthenticated scan")

    auth_col1, auth_col2 = st.columns(2)

    with auth_col1:
        auth_username = st.text_input("Username", placeholder="admin")

    with auth_col2:
        auth_password = st.text_input("Password", placeholder="password", type="password")
        
    auth_login_url = st.text_input("Login URL", placeholder="http://localhost:4280/login.php", help="Specify if login is not strictly /login.php")

with top_right:
    st.markdown("### 🤖 AI-assisted Module")

    ai_assisted_crawl = st.checkbox(
        "Interpret page text with LLM",
        value=True,
        disabled=not st.session_state.llm_connected,
        help="Lets the LLM infer hidden parameters, forms, and extra requests from visible page text.",
    )

    ai_guided_attack = st.checkbox(
        "Enable AI-guided attack",
        value=True,
        disabled=not st.session_state.llm_connected,
        help="Enable AI-guided payload planning and attack-oriented reasoning.",
    )

    ai_modes = st.multiselect(
        "SQL Injection Techniques",
        [
            "Error-based SQLi",
            "Boolean-based SQLi",
            "Time-based SQLi",
            "Union-based SQLi",
            "Login Bypass SQLi",
            "Header-based Injection",
            "POST Form Injection",
            "GET Parameter Injection",
        ],
        default=["Error-based SQLi", "Boolean-based SQLi"]
    )

    ai_instruction = st.text_area(
        "Instruction / Chat Box",
        placeholder=(
            "Tell AI what SQL injection techniques to focus on.\n"
            "Example: Test GET parameters, POST forms, headers, and login inputs for boolean-based and time-based SQL injection."
        ),
        height=130,
        disabled=not st.session_state.llm_connected,
    )

    limits_col1, limits_col2 = st.columns(2)

    with limits_col1:
        ai_max_pages = st.number_input(
            "Pages to analyze",
            min_value=1,
            max_value=50,
            value=8,
            step=1
        )

    with limits_col2:
        ai_max_seed_urls = st.number_input(
            "Max inferred URLs / requests",
            min_value=1,
            max_value=100,
            value=25,
            step=1
        )

extra_btn_col1, extra_btn_col2, extra_btn_col3 = st.columns([1, 1, 4])

with extra_btn_col1:
    load_mock_btn = st.button("🧪 Load Mock Data")

# ============================================================================
# SCAN EXECUTION LOGIC
# ============================================================================

def run_authenticated_scan(
    zap_cfg,
    llm_cfg,
    target_url,
    username,
    password,
    login_url_input,
    scan_mode,
    use_ai_assisted_crawl=False,
    max_ai_pages=8,
    max_ai_seed_urls=25,
    ai_mode=None,
    ai_instruction="",
    ai_guided_attack=False,
):
    """Run the full authenticated scan pipeline."""
    if ai_mode is None:
        ai_mode = ["Error-based SQLi"]

    zap = create_zap_client(zap_cfg)
    log = st.session_state.scan_log
    log.clear()
    st.session_state.ai_interpretations = []
    st.session_state.ai_seeded_urls = []
    st.session_state.ai_replayed_requests = []

    progress_bar = st.progress(0, text="Starting scan...")

    # ----- Step 1: Setup Context -----
    log.append("Setting up scan context...")
    progress_bar.progress(5, text="Setting up context...")

    try:
        zap.context.remove_context("AutoScan")
    except Exception:
        pass

    ctx_id = zap.context.new_context("AutoScan")
    zap.context.include_in_context("AutoScan", target_url + ".*")
    zap.context.exclude_from_context("AutoScan", target_url + "/logout.*")
    log.append(f"Context created (ID: {ctx_id})")

    # ----- Step 2: Authentication (if credentials provided) -----
    user_id = None
    if username and password:
        log.append("Configuring authentication...")
        progress_bar.progress(10, text="Configuring authentication...")

        login_url = login_url_input if login_url_input else target_url.rstrip("/") + "/login.php"

        # AI generating ZEST Authentication directly
        zest_script_name = None
        if use_ai_assisted_crawl and st.session_state.llm_connected:
            log.append(f"AI analyzing login page {login_url}...")
            page_data = fetch_page_for_ai(zap_cfg, login_url)
            if not page_data.get("error"):
                from core.zest_generator import llm_generate_zest_auth
                script_name, status = llm_generate_zest_auth(
                    zap_cfg=zap_cfg, 
                    llm_cfg=llm_cfg, 
                    login_url=login_url, 
                    page_data=page_data
                )
                if script_name and "ERROR" not in status:
                    log.append(f"AI successfully generated and ran ZEST auth script: {script_name}")
                    zest_script_name = script_name
                else:
                    log.append(f"AI failed to generate ZEST script: {status}")

        import urllib.parse
        if zest_script_name:
            auth_method_cfg = f"scriptName={urllib.parse.quote(zest_script_name)}"
            zap.authentication.set_authentication_method(ctx_id, "scriptBasedAuthentication", auth_method_cfg)
            log.append(f"Context auth method set to scriptBasedAuthentication ({zest_script_name})")
        else:
            log.append("Falling back to basic requests proxy authentication...")
            try:
                import requests
                from bs4 import BeautifulSoup
                from core.zest_generator import llm_extract_login_form_spec
                proxies = {
                    "http": zap_cfg.base_url,
                    "https": zap_cfg.base_url,
                }
                
                log.append(f"POSTing credentials to {login_url}...")
                s = requests.Session()
                s.proxies.update(proxies)
                s.verify = False
                
                spec = None
                if st.session_state.llm_connected and 'page_data' in locals():
                    spec = llm_extract_login_form_spec(llm_cfg, login_url, page_data)
                
                fallback_data = {}
                final_action = login_url
                r_get = s.get(login_url, timeout=10)
                
                if spec:
                    fallback_data[spec.username_field] = username
                    fallback_data[spec.password_field] = password
                    if spec.csrf_field:
                        soup = BeautifulSoup(r_get.text, "html.parser")
                        token_input = soup.find('input', attrs={'name': spec.csrf_field})
                        if token_input:
                            fallback_data[spec.csrf_field] = token_input.get('value', '')
                    if spec.action:
                        final_action = urllib.parse.urljoin(login_url, spec.action)
                else:
                    fallback_data = {"username": username, "password": password, "Login": "Login"}
                
                r = s.post(final_action, data=fallback_data, timeout=10, allow_redirects=True)
                log.append(f"Fallback request completed with status {r.status_code}")
                
            except Exception as e:
                log.append(f"Fallback basic authentication request failed: {e}")

            # Ensure ZAP can attach to the manual authentication state established by requests
            zap.authentication.set_authentication_method(ctx_id, "manualAuthentication", "")

        user_id = zap.users.new_user(ctx_id, username)
        
        # Set credentials properly using built-in ZAP formatting mapped to our dynamic logic
        cred_params = f"Username={urllib.parse.quote(username)}&Password={urllib.parse.quote(password)}"
        zap.users.set_authentication_credentials(ctx_id, user_id, cred_params)
        
        zap.users.set_user_enabled(ctx_id, user_id, True)
        log.append(f"User '{username}' created context scope (ID: {user_id})")

        zap.forcedUser.set_forced_user(ctx_id, user_id)
        zap.forcedUser.set_forced_user_mode_enabled(True)
        log.append("Forced user mode ENABLED")

        progress_bar.progress(15, text="Accessing target pages...")
        zap.urlopen(target_url)
        time.sleep(1)

    else:
        log.append("No credentials provided - running unauthenticated scan")
        progress_bar.progress(10, text="Accessing target...")
        zap.urlopen(target_url)
        time.sleep(1)

    # ----- Step 3: Spider -----
    log.append("Starting spider...")
    progress_bar.progress(20, text="Spidering target...")

    if user_id:
        scan_id = zap.spider.scan_as_user(ctx_id, user_id, target_url, recurse=True)
    else:
        scan_id = zap.spider.scan(target_url, recurse=True)

    while int(zap.spider.status(scan_id)) < 100:
        spider_progress = int(zap.spider.status(scan_id))
        overall = 20 + int(spider_progress * 0.25)
        progress_bar.progress(overall, text=f"Spidering... {spider_progress}%")
        time.sleep(2)

    results = zap.spider.results(scan_id)
    if not isinstance(results, list):
        results = []
    log.append(f"Spider complete! Found {len(results)} URLs")

    # ----- Step 4: AI-assisted Crawl -----
    if use_ai_assisted_crawl and st.session_state.llm_connected and results:
        log.append(f"Starting AI-assisted page interpretation... Modes: {', '.join(ai_mode)}")
        if ai_instruction:
            log.append(f"AI instruction: {ai_instruction}")
        if ai_guided_attack:
            log.append("AI-guided attack is enabled")

        progress_bar.progress(48, text="AI analyzing discovered pages...")

        ai_pages = results[:max_ai_pages]
        all_seed_urls = []
        all_suggested_requests = []

        for idx, page_url in enumerate(ai_pages, start=1):
            log.append(f"AI analyzing page {idx}/{len(ai_pages)}: {page_url}")

            page_data = fetch_page_for_ai(zap_cfg, page_url)
            if page_data.get("error"):
                log.append(f"Skipped page due to fetch error: {page_data['error']}")
                continue

            inferred = llm_interpret_page(llm_cfg, page_data)
            inferred["ui_ai_mode"] = ai_mode
            inferred["ui_ai_instruction"] = ai_instruction
            inferred["ui_ai_guided_attack"] = ai_guided_attack

            st.session_state.ai_interpretations.append({
                "page_url": page_url,
                "page_data": page_data,
                "inferred": inferred,
            })

            seed_urls = build_seed_urls(page_url, inferred)
            if seed_urls:
                all_seed_urls.extend(seed_urls)

            suggested_requests = inferred.get("suggested_requests", [])
            if isinstance(suggested_requests, list):
                all_suggested_requests.extend(suggested_requests)

        all_seed_urls = list(dict.fromkeys(all_seed_urls))[:max_ai_seed_urls]

        if all_seed_urls:
            seeded = seed_urls_via_zap(zap_cfg, all_seed_urls)
            st.session_state.ai_seeded_urls = seeded
            log.append(f"Seeded {len(seeded)} AI-inferred GET URLs through ZAP")

        if all_suggested_requests:
            replayed = seed_suggested_requests_via_zap(
                zap_cfg,
                all_suggested_requests[:max_ai_seed_urls]
            )
            st.session_state.ai_replayed_requests = replayed
            log.append(f"Replayed {len(replayed)} AI-suggested requests through ZAP")

        if all_seed_urls or all_suggested_requests:
            log.append("Running second spider pass after AI seeding...")
            progress_bar.progress(55, text="Re-spidering AI-enriched targets...")

            if user_id:
                scan_id_2 = zap.spider.scan_as_user(ctx_id, user_id, target_url, recurse=True)
            else:
                scan_id_2 = zap.spider.scan(target_url, recurse=True)

            while int(zap.spider.status(scan_id_2)) < 100:
                spider_progress = int(zap.spider.status(scan_id_2))
                overall = 55 + int(spider_progress * 0.10)
                progress_bar.progress(overall, text=f"Re-spidering... {spider_progress}%")
                time.sleep(2)

            results = zap.spider.results(scan_id_2)
            if not isinstance(results, list):
                results = []
            log.append(f"Re-spider complete! Now found {len(results)} URLs total")
        else:
            log.append("AI did not infer extra URLs or requests.")

    # ----- Step 5: Active Scan (if selected) -----
    if "Active" in scan_mode:
        log.append("Starting active scan (this may take several minutes)...")
        progress_bar.progress(65, text="Active scanning...")

        if user_id:
            scan_id = zap.ascan.scan_as_user(target_url, ctx_id, user_id, recurse=True)
        else:
            scan_id = zap.ascan.scan(target_url, recurse=True)

        while int(zap.ascan.status(scan_id)) < 100:
            ascan_progress = int(zap.ascan.status(scan_id))
            overall = 65 + int(ascan_progress * 0.30)
            alert_count = len(zap.core.alerts())
            progress_bar.progress(
                overall,
                text=f"Active scanning... {ascan_progress}% ({alert_count} alerts)"
            )
            time.sleep(5)

        log.append("Active scan complete!")

    # ----- Step 6: Disable forced user mode -----
    if user_id:
        zap.forcedUser.set_forced_user_mode_enabled(False)
        log.append("Forced user mode disabled")

    # ----- Step 7: Fetch results -----
    progress_bar.progress(95, text="Fetching results...")
    alerts = zap_fetch_alerts(zap_cfg, count=5000)
    st.session_state.alerts = alerts
    log.append(f"Loaded {len(alerts)} alerts")

    progress_bar.progress(100, text="Scan complete!")

    # Generate AI suggestions based on scan results
    if alerts and st.session_state.llm_connected:
        log.append("Generating AI security suggestions...")
        suggestions = suggest_next_steps(
            llm_cfg, alerts, st.session_state.ai_interpretations
        )
        st.session_state.suggestions = suggestions
        log.append(f"Generated {len(suggestions)} security suggestions")

    return alerts


# Handle Start Scan
if start_scan_btn:
    if not target:
        st.warning("Please enter a Target URL.")
    elif scan_mode == "Fetch existing alerts":
        with st.spinner("Fetching alerts from ZAP..."):
            alerts = zap_fetch_alerts(zap_cfg, count=5000)
            st.session_state.alerts = alerts
            st.success(f"Loaded {len(alerts)} alerts from ZAP")
    else:
        try:
            alerts = run_authenticated_scan(
                zap_cfg=zap_cfg,
                llm_cfg=llm_cfg,
                target_url=target,
                username=auth_username,
                password=auth_password,
                login_url_input=auth_login_url,
                scan_mode=scan_mode,
                use_ai_assisted_crawl=ai_assisted_crawl,
                max_ai_pages=int(ai_max_pages),
                max_ai_seed_urls=int(ai_max_seed_urls),
                ai_mode=ai_modes,
                ai_instruction=ai_instruction,
                ai_guided_attack=ai_guided_attack,
            )

            with st.expander("📜 Scan Log", expanded=False):
                for entry in st.session_state.scan_log:
                    st.text(entry)

            summary = get_alert_summary(zap_cfg)
            st.success(
                f"Scan complete! Found: "
                f"🔴 {summary.get('High', 0)} High, "
                f"🟠 {summary.get('Medium', 0)} Medium, "
                f"🟡 {summary.get('Low', 0)} Low, "
                f"🔵 {summary.get('Informational', 0)} Info"
            )
        except Exception as e:
            st.error(f"Scan failed: {str(e)}")

# Handle Load Existing Alerts
if load_alerts_btn:
    with st.spinner("Fetching alerts from ZAP..."):
        alerts = zap_fetch_alerts(zap_cfg, count=5000)
        st.session_state.alerts = alerts
        if alerts:
            st.success(f"Loaded {len(alerts)} alerts from ZAP")
            if st.session_state.llm_connected:
                with st.spinner("Generating AI suggestions..."):
                    st.session_state.suggestions = suggest_next_steps(
                        llm_cfg, alerts, st.session_state.ai_interpretations
                    )
        else:
            st.info("No alerts found in ZAP. Run a scan first.")

# Handle Load Mock Data
if load_mock_btn:
    st.session_state.alerts = mock_alerts()
    st.success("Loaded mock data (3 sample alerts)")
    if st.session_state.llm_connected:
        with st.spinner("Generating AI suggestions..."):
            st.session_state.suggestions = suggest_next_steps(
                llm_cfg, st.session_state.alerts
            )
 
# ============================================================================
# SUGGESTIONS SECTION
# ============================================================================

if st.session_state.suggestions:
    st.divider()
    sugg_header, sugg_refresh = st.columns([4, 1])
    with sugg_header:
        st.subheader("🤖 Suggested Security Tests")
        st.caption(
            f"{len(st.session_state.suggestions)} suggestions based on scan results"
        )
    with sugg_refresh:
        if st.session_state.llm_connected and st.session_state.alerts:
            if st.button("🔄 Refresh", key="refresh_suggestions"):
                from core.cache import llm_cache
                # Clear cached suggestions to force regeneration
                llm_cache.clear()
                with st.spinner("Regenerating suggestions..."):
                    st.session_state.suggestions = suggest_next_steps(
                        llm_cfg,
                        st.session_state.alerts,
                        st.session_state.ai_interpretations,
                    )
                st.rerun()

    severity_colors = {
        "High": "🔴", "Medium": "🟠", "Low": "🟡",
    }

    for idx, sugg in enumerate(st.session_state.suggestions):
        severity_icon = severity_colors.get(sugg.get("severity", ""), "⚪")
        vuln_type = sugg.get("vuln_type", "Unknown")
        severity = sugg.get("severity", "Medium")

        with st.expander(
            f"{severity_icon} **{vuln_type}** ({severity}) — "
            f"`{sugg.get('url', 'N/A')}`",
            expanded=(idx == 0),  # First suggestion expanded by default
        ):
            st.markdown(sugg.get("description", ""))

            col_url, col_param = st.columns(2)
            with col_url:
                st.markdown(f"**Target URL:** `{sugg.get('url', 'N/A')}`")
            with col_param:
                param = sugg.get("parameter")
                st.markdown(f"**Parameter:** `{param or 'N/A'}`")

            payloads = sugg.get("payloads", [])
            if payloads:
                st.markdown("**Suggested Payloads:**")
                payload_text = "\n".join(f"  {p}" for p in payloads)
                st.code(payload_text, language="text")

            reasoning = sugg.get("reasoning", "")
            if reasoning:
                st.markdown(f"**Reasoning:** {reasoning}")

            # Action buttons
            btn_col1, btn_col2 = st.columns(2)
            with btn_col1:
                if st.button(
                    "💬 Ask LLM about this",
                    key=f"ask_sugg_{idx}",
                ):
                    question = (
                        f"The AI suggested testing for {vuln_type} at "
                        f"{sugg.get('url', 'N/A')} on parameter "
                        f"{sugg.get('parameter', 'N/A')}. "
                        f"Can you explain this vulnerability in more detail "
                        f"and provide step-by-step testing instructions?"
                    )
                    st.session_state.chat.append(
                        {"role": "user", "content": question}
                    )
                    answer = llm_chat(llm_cfg, question)
                    st.session_state.chat.append(
                        {"role": "assistant", "content": answer}
                    )
                    st.rerun()
            with btn_col2:
                if payloads:
                    payload_copy = " | ".join(payloads)
                    st.code(payload_copy, language="text")

st.divider()

# ============================================================================
# MAIN CONTENT - TWO COLUMNS
# ============================================================================

left, right = st.columns([1.35, 1])

# ============================================================================
# LEFT COLUMN - ALERTS PANEL
# ============================================================================

with left:
    alerts_header_col, alerts_count_col, alerts_clear_col = st.columns([2, 1, 1])
    with alerts_header_col:
        st.subheader("🔍 Alerts")
    with alerts_count_col:
        if st.session_state.alerts:
            st.markdown(
                f"<div style='padding-top: 10px; color: gray; font-size: 13px;'>"
                f"{len(st.session_state.alerts)} alert(s) loaded</div>",
                unsafe_allow_html=True
            )
    with alerts_clear_col:
        if st.session_state.alerts:
            if st.button("🗑️ Clear Alerts"):
                st.session_state.alerts = []
                st.session_state.selected_alert_id = None
                st.rerun()

    if st.session_state.alerts:
        alerts = st.session_state.alerts

        rows = []
        for a in alerts:
            rows.append({
                "ID": str(a.get("id", a.get("pluginId", ""))),
                "Risk": a.get("risk", "Unknown"),
                "Alert": a.get("alert", a.get("name", "Unknown")),
                "URL": a.get("url", "N/A"),
                "CWE": a.get("cweid", a.get("cwe", "N/A")),
            })

        df = pd.DataFrame(rows)

        risk_filter = st.multiselect(
            "Filter by risk",
            ["High", "Medium", "Low", "Informational"],
            default=["High", "Medium"]
        )
        if risk_filter:
            df = df[df["Risk"].isin(risk_filter)]

        st.dataframe(df, use_container_width=True, height=300)

        alert_options = {
            f"{a.get('alert', a.get('name', 'Unknown'))} [{a.get('risk', '')}] - {a.get('url', '')[:50]}": a
            for a in alerts
            if (not risk_filter) or (a.get('risk', '') in risk_filter)
        }

        if not alert_options:
            st.info("No alerts match the current filter.")
        else:
            selected_key = st.selectbox("Select alert for details", list(alert_options.keys())[:50])
            selected_alert = alert_options.get(selected_key)

            if not selected_alert:
                st.info("Please select an alert.")
            else:
                st.session_state.selected_alert_id = str(
                    selected_alert.get("id", selected_alert.get("pluginId", ""))
                )

                st.subheader("Alert details")
                st.markdown(f"**{selected_alert.get('alert', selected_alert.get('name', ''))}**")
                st.markdown(
                    f"**Risk:** {selected_alert.get('risk', 'N/A')} | "
                    f"**Confidence:** {selected_alert.get('confidence', 'N/A')} | "
                    f"**CWE:** {selected_alert.get('cweid', selected_alert.get('cwe', 'N/A'))}"
                )
                st.markdown(f"**URL:** `{selected_alert.get('url', 'N/A')}`")
                st.markdown(f"**Parameter:** `{selected_alert.get('param', 'N/A')}`")

                if selected_alert.get("attack"):
                    st.markdown(f"**Attack:** `{selected_alert.get('attack')}`")
                if selected_alert.get("evidence"):
                    st.markdown(f"**Evidence:** `{str(selected_alert.get('evidence'))[:200]}`")

                if selected_alert.get("description"):
                    with st.expander("Description"):
                        st.write(selected_alert["description"])
                if selected_alert.get("solution"):
                    with st.expander("Solution"):
                        st.write(selected_alert["solution"])
                if selected_alert.get("reference"):
                    with st.expander("References"):
                        st.write(selected_alert["reference"])

                if st.session_state.llm_connected:
                    question = (
                        f"Explain this vulnerability and suggest remediation: "
                        f"{selected_alert.get('alert', '')} found at {selected_alert.get('url', '')} "
                        f"on parameter {selected_alert.get('param', 'N/A')}"
                    )
                    if st.button("🤖 Explain with LLM"):
                        with st.spinner("Asking LLM..."):
                            alert_name = selected_alert.get('alert', selected_alert.get('name', ''))
                            st.session_state.chat.append({
                                "role": "user",
                                "content": f"[Alert: {alert_name}] {question}",
                            })
                            ans = llm_chat(llm_cfg, question, context=selected_alert)
                            st.session_state.chat.append({
                                "role": "assistant",
                                "content": ans,
                            })
                            st.rerun()
    else:
        st.info("No alerts loaded yet. Configure your target above and click **Start Scan**, or click **Load Existing Alerts**.")

# ============================================================================
# RIGHT COLUMN - CHAT PANEL
# ============================================================================

with right:
    st.subheader("💬 Chat")

    chat_html = ""
    for msg in st.session_state.chat:
        role = msg.get("role", "assistant")
        raw_content = str(msg.get("content", ""))

        if role == "user":
            content = html.escape(raw_content).replace("\n", "<br>")
            chat_html += (
                '<div class="chat-user">'
                '<strong>You:</strong><br>'
                f'{content}'
                '</div>'
            )
        else:
            content = markdown.markdown(
                raw_content,
                extensions=["fenced_code", "tables"]
            )
            chat_html += (
                '<div class="chat-assistant">'
                '<strong>LLM:</strong><br>'
                f'{content}'
                '</div>'
            )

    st.markdown(
        '<div class="chat-scroll">'
        f'{chat_html}'
        '</div>',
        unsafe_allow_html=True
    )

    use_selected = st.checkbox("Use selected alert as context", value=True)
    include_evidence = st.checkbox("Include evidence snippet", value=True)

    user_text = st.chat_input("Ask about the results…")

    if user_text:
        st.session_state.chat.append({"role": "user", "content": user_text})

        context = None
        if use_selected and st.session_state.alerts and st.session_state.selected_alert_id:
            sel = next(
                (
                    a for a in st.session_state.alerts
                    if str(a.get("id", a.get("pluginId", ""))) == st.session_state.selected_alert_id
                ),
                None
            )
            if sel:
                context = dict(sel)
                if not include_evidence:
                    context.pop("evidence", None)

        if st.session_state.llm_connected:
            answer = llm_chat(llm_cfg, user_text, context=context, history=st.session_state.chat)
        else:
            answer = "LLM is not connected. Connect an LLM model to receive a response."

        st.session_state.chat.append({"role": "assistant", "content": answer})
        st.rerun()

# ============================================================================
# AI-ASSISTED CRAWL DEBUG SECTION
# ============================================================================

st.divider()
st.subheader("🧠 AI-assisted Crawl Debug")

debug_col1, debug_col2, debug_col3 = st.columns([1, 1, 1])

with debug_col1:
    st.metric("Pages interpreted", len(st.session_state.ai_interpretations))

with debug_col2:
    st.metric("Seeded URLs", len(st.session_state.ai_seeded_urls))

with debug_col3:
    st.metric("Replayed requests", len(st.session_state.ai_replayed_requests))

if st.session_state.ai_interpretations:
    page_labels = [item["page_url"] for item in st.session_state.ai_interpretations]
    selected_page = st.selectbox("Inspect AI interpretation", page_labels)

    selected_item = next(
        (item for item in st.session_state.ai_interpretations if item["page_url"] == selected_page),
        None,
    )

    if selected_item:
        d1, d2 = st.columns(2)

        with d1:
            with st.expander("Extracted page data", expanded=False):
                st.json(selected_item["page_data"])

        with d2:
            with st.expander("LLM inference", expanded=True):
                st.json(selected_item["inferred"])

if st.session_state.ai_seeded_urls:
    with st.expander("Seeded GET URLs", expanded=False):
        st.json(st.session_state.ai_seeded_urls)

if st.session_state.ai_replayed_requests:
    with st.expander("Replayed suggested requests", expanded=False):
        st.json(st.session_state.ai_replayed_requests)

# ============================================================================
# FOOTER
# ============================================================================

st.sidebar.divider()
st.sidebar.caption("💡 Tip: Enter credentials for authenticated scanning, or leave blank for public scan.")
