# core/zap_client.py
"""
ZAP Client - Functions to interact with OWASP ZAP.

Includes:
- Connection & health checks
- Spider and active scanning
- Alert fetching
- ZEST script helpers
- Authentication helpers
- AI-assisted page understanding helpers
"""

import os
import json
import time
import requests

from typing import List, Dict, Any, Optional
from urllib.parse import (
    urljoin,
    urlencode,
    urlparse,
    urlunparse,
    parse_qsl,
)

from bs4 import BeautifulSoup
from zapv2 import ZAPv2

from core.config import ZapConfig


def create_zap_client(cfg: ZapConfig) -> ZAPv2:
    return ZAPv2(
        apikey=cfg.api_key,
        proxies={
            "http": cfg.base_url,
            "https": cfg.base_url,
        },
    )


def zap_healthcheck(cfg: ZapConfig) -> bool:
    try:
        params = {}
        if cfg.api_key:
            params["apikey"] = cfg.api_key

        r = requests.get(
            f"{cfg.base_url}/JSON/core/view/version/",
            params=params,
            timeout=5,
        )

        if r.status_code == 200:
            data = r.json()
            version = data.get("version", "Unknown")
            print(f"Connected to ZAP version: {version}")
            return True

        print(f"ZAP responded with status code: {r.status_code}")
        return False

    except requests.exceptions.ConnectionError:
        print("Cannot connect to ZAP - is it running?")
        return False
    except requests.exceptions.Timeout:
        print("ZAP connection timed out")
        return False
    except Exception as e:
        print(f"ZAP healthcheck failed: {e}")
        return False


def get_zap_version(cfg: ZapConfig) -> Optional[str]:
    try:
        zap = create_zap_client(cfg)
        return zap.core.version
    except Exception:
        return None


def start_spider(cfg: ZapConfig, target_url: str) -> str:
    zap = create_zap_client(cfg)
    scan_id = zap.spider.scan(target_url)
    return str(scan_id)


def get_spider_progress(cfg: ZapConfig, scan_id: str) -> int:
    zap = create_zap_client(cfg)
    return int(zap.spider.status(scan_id))


def wait_for_spider(cfg: ZapConfig, scan_id: str, poll_interval: int = 5) -> None:
    zap = create_zap_client(cfg)
    while int(zap.spider.status(scan_id)) < 100:
        progress = zap.spider.status(scan_id)
        print(f"Spider progress: {progress}%")
        time.sleep(poll_interval)
    print("Spider scan complete!")


def get_spider_results(cfg: ZapConfig, scan_id: str) -> List[str]:
    zap = create_zap_client(cfg)
    try:
        results = zap.spider.results(scan_id)
        return results if isinstance(results, list) else []
    except Exception as e:
        print(f"Failed to get spider results: {e}")
        return []


def start_active_scan(cfg: ZapConfig, target_url: str) -> str:
    zap = create_zap_client(cfg)
    scan_id = zap.ascan.scan(target_url)
    return str(scan_id)


def get_active_scan_progress(cfg: ZapConfig, scan_id: str) -> int:
    zap = create_zap_client(cfg)
    return int(zap.ascan.status(scan_id))


def wait_for_active_scan(cfg: ZapConfig, scan_id: str, poll_interval: int = 10) -> None:
    zap = create_zap_client(cfg)
    while int(zap.ascan.status(scan_id)) < 100:
        progress = zap.ascan.status(scan_id)
        print(f"Active scan progress: {progress}%")
        time.sleep(poll_interval)
    print("Active scan complete!")


def zap_fetch_alerts(
    cfg: ZapConfig,
    base_url: Optional[str] = None,
    start: int = 0,
    count: int = 100,
    risk_level: Optional[str] = None,
) -> List[Dict[str, Any]]:
    zap = create_zap_client(cfg)

    try:
        if base_url:
            alerts = zap.core.alerts(baseurl=base_url, start=start, count=count)
        else:
            alerts = zap.core.alerts(start=start, count=count)

        if risk_level and alerts:
            alerts = [a for a in alerts if a.get("risk", "").lower() == risk_level.lower()]

        return alerts if isinstance(alerts, list) else []

    except Exception as e:
        print(f"Failed to fetch alerts: {e}")
        return []


def get_alert_summary(cfg: ZapConfig) -> Dict[str, int]:
    alerts = zap_fetch_alerts(cfg, count=9999)
    summary = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}

    for alert in alerts:
        risk = alert.get("risk", "Informational")
        if risk in summary:
            summary[risk] += 1

    return summary


def _requests_proxies(cfg: ZapConfig) -> Dict[str, str]:
    return {
        "http": cfg.base_url,
        "https": cfg.base_url,
    }


def fetch_page_for_ai(cfg: ZapConfig, url: str, timeout: int = 10) -> Dict[str, Any]:
    try:
        r = requests.get(
            url,
            proxies=_requests_proxies(cfg),
            timeout=timeout,
            verify=False,
            allow_redirects=True,
        )
        html = r.text[:60000]

        soup = BeautifulSoup(html, "html.parser")

        title = ""
        if soup.title and soup.title.string:
            title = soup.title.string.strip()

        visible_text = " ".join(soup.stripped_strings)
        visible_text = visible_text[:10000]

        forms: List[Dict[str, Any]] = []
        for form in soup.find_all("form"):
            fields = []
            for field in form.find_all(["input", "textarea", "select"]):
                field_type = field.get("type", field.name or "unknown")
                fields.append(
                    {
                        "name": field.get("name"),
                        "type": field_type,
                        "value": field.get("value"),
                    }
                )

            forms.append(
                {
                    "action": urljoin(url, form.get("action", "")),
                    "method": form.get("method", "GET").upper(),
                    "fields": fields[:30],
                }
            )

        links: List[str] = []
        seen = set()
        for a in soup.find_all("a", href=True):
            full = urljoin(url, a["href"])
            if full not in seen:
                links.append(full)
                seen.add(full)

        return {
            "url": url,
            "status_code": r.status_code,
            "title": title,
            "visible_text": visible_text,
            "forms": forms[:15],
            "links": links[:50],
            "raw_html_excerpt": html[:5000],
        }

    except Exception as e:
        return {
            "url": url,
            "status_code": None,
            "title": "",
            "visible_text": "",
            "forms": [],
            "links": [],
            "raw_html_excerpt": "",
            "error": str(e),
        }


def _merge_query(url: str, extra_params: Dict[str, Any]) -> str:
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))

    for k, v in extra_params.items():
        if k:
            query[str(k)] = "" if v is None else str(v)

    return urlunparse(parsed._replace(query=urlencode(query, doseq=False)))


def build_seed_urls(base_url: str, inferred: Dict[str, Any]) -> List[str]:
    seed_urls: List[str] = []

    for item in inferred.get("candidate_parameters", []):
        if not isinstance(item, dict):
            continue

        name = item.get("name")
        values = item.get("example_values", [])
        location = (item.get("location") or "unknown").lower()

        if not name or not isinstance(values, list):
            continue

        if location in ("query", "unknown", "path"):
            for value in values[:5]:
                seed_urls.append(_merge_query(base_url, {name: value}))

    for candidate_url in inferred.get("candidate_urls", []):
        if isinstance(candidate_url, str) and candidate_url.strip():
            seed_urls.append(urljoin(base_url, candidate_url.strip()))

    for req in inferred.get("suggested_requests", []):
        if isinstance(req, dict) and (req.get("method", "GET").upper() == "GET"):
            url = req.get("url") or base_url
            params = req.get("params") or {}
            if isinstance(params, dict):
                seed_urls.append(_merge_query(urljoin(base_url, url), params))

    return list(dict.fromkeys(seed_urls))


def seed_urls_via_zap(
    cfg: ZapConfig,
    urls: List[str],
    timeout: int = 10,
) -> List[Dict[str, Any]]:
    visited: List[Dict[str, Any]] = []
    proxies = _requests_proxies(cfg)

    for url in urls:
        try:
            r = requests.get(
                url,
                proxies=proxies,
                timeout=timeout,
                verify=False,
                allow_redirects=True,
            )
            visited.append(
                {
                    "url": url,
                    "status_code": r.status_code,
                    "method": "GET",
                }
            )
            print(f"Seeded via ZAP: {url} [{r.status_code}]")
        except Exception as e:
            print(f"Failed to seed {url}: {e}")

    return visited


def seed_suggested_requests_via_zap(
    cfg: ZapConfig,
    suggested_requests: List[Dict[str, Any]],
    timeout: int = 10,
) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    proxies = _requests_proxies(cfg)

    for item in suggested_requests:
        if not isinstance(item, dict):
            continue

        method = str(item.get("method", "GET")).upper()
        url = item.get("url")
        params = item.get("params") or {}
        data = item.get("data") or {}

        if not url:
            continue

        try:
            if method == "POST":
                r = requests.post(
                    url,
                    params=params if isinstance(params, dict) else None,
                    data=data if isinstance(data, dict) else None,
                    proxies=proxies,
                    timeout=timeout,
                    verify=False,
                    allow_redirects=True,
                )
            else:
                r = requests.get(
                    url,
                    params=params if isinstance(params, dict) else None,
                    proxies=proxies,
                    timeout=timeout,
                    verify=False,
                    allow_redirects=True,
                )

            results.append(
                {
                    "url": r.url,
                    "status_code": r.status_code,
                    "method": method,
                }
            )
            print(f"Replayed via ZAP: {method} {url} [{r.status_code}]")

        except Exception as e:
            print(f"Failed to replay suggested request {method} {url}: {e}")

    return results


ZEST_SCRIPTS_DIR = os.path.join(os.path.expanduser("~"), "zap_zest_scripts")


def ensure_zest_dir() -> str:
    os.makedirs(ZEST_SCRIPTS_DIR, exist_ok=True)
    return ZEST_SCRIPTS_DIR


def save_zest_script(script_name: str, zest_json: Dict[str, Any]) -> str:
    ensure_zest_dir()

    filename = f"{script_name}.zst" if not script_name.endswith(".zst") else script_name
    filepath = os.path.join(ZEST_SCRIPTS_DIR, filename)

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(zest_json, f, indent=2)

    return filepath


def load_zest_into_zap(
    cfg: ZapConfig,
    script_name: str,
    filepath: str,
    script_type: str = "standalone",
) -> str:
    zap = create_zap_client(cfg)

    try:
        result = zap.script.load(
            scriptname=script_name,
            scripttype=script_type,
            scriptengine="Mozilla Zest",
            filename=filepath,
        )
        return str(result)
    except Exception as e:
        return f"ERROR: {e}"


def run_zest_script(cfg: ZapConfig, script_name: str) -> str:
    zap = create_zap_client(cfg)

    try:
        result = zap.script.run_stand_alone_script(script_name)
        return str(result)
    except Exception as e:
        return f"ERROR: {e}"


def enable_zest_script(cfg: ZapConfig, script_name: str) -> str:
    zap = create_zap_client(cfg)

    try:
        result = zap.script.enable(script_name)
        return str(result)
    except Exception as e:
        return f"ERROR: {e}"


def list_zap_scripts(cfg: ZapConfig) -> List[Dict[str, Any]]:
    zap = create_zap_client(cfg)

    try:
        scripts = zap.script.list_scripts
        return scripts if isinstance(scripts, list) else []
    except Exception:
        return []


def remove_zest_script(cfg: ZapConfig, script_name: str) -> str:
    zap = create_zap_client(cfg)

    try:
        result = zap.script.remove(script_name)
        return str(result)
    except Exception as e:
        return f"ERROR: {e}"
