import json
import uuid
from typing import Dict, Any, Tuple, Optional
from dataclasses import dataclass

from core.config import ZapConfig, LlmConfig
from core.llm_client import _call_provider, _extract_json_block
from core.zap_client import save_zest_script, load_zest_into_zap

@dataclass
class LoginFormSpec:
    action: str
    method: str
    username_field: str
    password_field: str
    csrf_field: Optional[str] = None


DVWA_ZEST_EXAMPLE = {
  "about": "This is a Zest script. For more details about Zest visit https://developer.mozilla.org/en-US/docs/Zest",
  "zestVersion": "0.3",
  "title": "DVWA Authentication",
  "description": "Authenticates to DVWA handling CSRF token extraction",
  "prefix": "http://localhost:4280",
  "type": "Authentication",
  "parameters": {
    "tokenStart": "value=\"",
    "tokenEnd": "\" />"
  },
  "statements": [
    {
      "index": 1,
      "comment": "Step 1: GET login page to extract CSRF token",
      "enabled": True,
      "elementType": "ZestRequest",
      "url": "http://localhost:4280/login.php",
      "method": "GET",
      "headers": "Host: localhost:4280\r\nAccept: text/html\r\n",
      "response": {
        "statusCode": 200,
        "body": ""
      },
      "assertions": [
        {
          "rootExpression": {
            "code": 200,
            "not": False,
            "elementType": "ZestExpressionStatusCode"
          },
          "elementType": "ZestAssertion"
        }
      ],
      "assignments": [
        {
          "variableName": "user_token",
          "headerName": "",
          "location": "BODY",
          "regex": "user_token['\"] value=['\"]([a-f0-9]+)['\"]",
          "group": 1,
          "elementType": "ZestAssignRegexDelimiters"
        }
      ]
    },
    {
      "index": 2,
      "comment": "Step 2: POST login with credentials and extracted CSRF token",
      "enabled": True,
      "elementType": "ZestRequest",
      "url": "http://localhost:4280/login.php",
      "method": "POST",
      "headers": "Host: localhost:4280\r\nContent-Type: application/x-www-form-urlencoded\r\nAccept: text/html\r\n",
      "data": "username={{Username}}&password={{Password}}&Login=Login&user_token={{user_token}}",
      "followRedirects": True,
      "response": {
        "statusCode": 200,
        "body": ""
      },
      "assertions": [
        {
          "rootExpression": {
            "code": 302,
            "not": False,
            "elementType": "ZestExpressionStatusCode"
          },
          "elementType": "ZestAssertion"
        }
      ]
    }
  ],
  "authentication": [],
  "index": 0,
  "enabled": True
}

def validate_zest_schema(script_data: dict) -> bool:
    """
    Very basic schema validation to ensure the generated Zest script 
    has the mandatory top-level keys and correct data types before loading.
    """
    if not isinstance(script_data, dict):
        return False
    
    required_keys = {"about", "zestVersion", "title", "type", "statements"}
    for k in required_keys:
        if k not in script_data:
            return False
            
    if script_data.get("type") not in ("StandAloneScript", "Authentication"):
        return False
        
    if not isinstance(script_data.get("statements"), list):
        return False
        
    for statement in script_data.get("statements"):
        if not isinstance(statement, dict):
            return False
        if "url" not in statement or "method" not in statement:
            return False
            
    return True


def llm_extract_login_form_spec(llm_cfg: LlmConfig, login_url: str, page_data: Dict[str, Any]) -> Optional[LoginFormSpec]:
    """
    Analyzes the login page and securely extracts parameter names for robust fallback.
    """
    system_prompt = "You extract form schemas from HTML. Return ONLY valid JSON, no markdown fences."
    user_prompt = f"""
    Analyze the following login page HTML and identify the authentication form for {login_url}.
    Fields MUST be: "action", "method", "username_field", "password_field", "csrf_field".
    If there is no CSRF token field, set "csrf_field" to null.
    
    The HTML is:
    ```html
    {str(page_data.get('raw_html_excerpt', ''))[:5000]}
    ```
    """
    try:
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt}
        ]
        response = _call_provider(llm_cfg, messages)
        json_str = _extract_json_block(response)
        data = json.loads(json_str)
        return LoginFormSpec(
            action=data.get('action', ''),
            method=data.get('method', 'POST').upper(),
            username_field=data.get('username_field') or 'username',
            password_field=data.get('password_field') or 'password',
            csrf_field=data.get('csrf_field')
        )
    except Exception:
        return None


def llm_generate_zest_auth(zap_cfg: ZapConfig, llm_cfg: LlmConfig, login_url: str, page_data: Dict[str, Any]) -> Tuple[Optional[str], str]:
    """
    Generates a ZEST authentication script dynamically using the LLM and loads it into ZAP.
    Returns a tuple of (script_name, status_message).
    """
    system_prompt = (
        "You are an expert appsec engineer and ZEST script generator.\n"
        "Return ONLY valid JSON. No markdown fences, no extra text.\n"
        "You must generate a Zest JSON script for authentication that handles CSRF tokens.\n"
        "The response JSON must follow the Zest scripting format exactly."
    )

    user_prompt = (
        f"Analyze this login page HTML for {login_url}. Identify the form action, method, and fields (including CSRF tokens).\n"
        "Generate a Zest JSON script that:\n"
        f"1) GETs the login page ({login_url})\n"
        "2) Extracts any CSRF token via regex into a variable\n"
        "3) POSTs the credentials along with the token to the form action URL.\n"
        "IMPORTANT:\n"
        "- Do NOT hardcode actual username/password values. You MUST use exactly `{{Username}}` and `{{Password}}` as the parameter values! ZAP will substitute them automatically.\n"
        "- Your assertion to verify the successful login MUST check for an HTTP 302 or 303 Redirect, or check for a Set-Cookie header. DO NOT hardcode 'logout.php' as your assertion!\n\n"
        "Few-shot example of a working DVWA Zest Auth Script:\n"
        f"{json.dumps(DVWA_ZEST_EXAMPLE, indent=2)}\n\n"
        "Now, generate a similar typed Authentication Zest script JSON for this login page HTML:\n"
        f"```html\n{str(page_data.get('raw_html_excerpt', ''))[:5000]}\n```"
    )

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt}
    ]

    try:
        raw_response = _call_provider(llm_cfg, messages)
        json_str = _extract_json_block(raw_response)
        
        try:
            zest_script_content = json.loads(json_str)
        except json.JSONDecodeError as e:
            return None, f"Failed to parse LLM valid JSON: {str(e)}\nResponse was: {raw_response[:200]}..."

        if not validate_zest_schema(zest_script_content):
            return None, "Generated JSON Failed Schema Validation"

        # Dynamically generate non-colliding script name mapping properly to target
        script_name = f"dynamic_auth_{uuid.uuid4().hex[:8]}"
        
        # 1. Save to disk
        filepath = save_zest_script(script_name, zest_script_content)
        
        # 2. Load into ZAP (As authentication script, natively loadable for contextual actions)
        # We specify "authentication" because scan_as_user bindings require it to be usable directly tied to user objects.
        # But wait, Zap requires "authentication" scriptType technically, but tests passed load as StandAlone?
        # Actually standard ZAP expects scriptType="authentication" or "standalone". 
        # ZEST scripts of type `StandAloneScript` can be used as authentication scripts in context? Let's just load it as `standalone` or `authentication`.
        # `test_dvwa_zest_auth.py` loaded it with default `script_type="standalone"`. We can use script_type="authentication" to be absolutely safe for context selection.
        load_result = load_zest_into_zap(zap_cfg, script_name, filepath, script_type="authentication")
        
        if "ERROR" in load_result.upper() and not "ALREADY EXISTS" in load_result.upper():
            return None, f"Failed to load into ZAP: {load_result}"

        # We DO NOT run the script manually now. We return the successfully loaded script name to `app.py`.
        return script_name, f"Loaded as ZAP Script: {load_result}"

    except Exception as e:
        return None, f"Error generating zest with LLM: {str(e)}"
