"""Resilient HTTP client helper for public OSINT tools with retry, headers, and sanitization."""

import os
import threading
import time
from typing import Any, Dict, Optional

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    requests = None

from core.sanitizer import sanitize_external_text

_THREAD_LOCAL = threading.local()

DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)


def get_session(user_agent: str | None = None) -> Any:
    """Return a thread-local requests.Session configured with safe retries."""
    if requests is None:
        return None
    sess = getattr(_THREAD_LOCAL, "session", None)
    if sess is None:
        sess = requests.Session()
        retry = Retry(
            total=2,
            backoff_factor=0.35,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=("GET", "HEAD", "POST"),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry, pool_connections=16, pool_maxsize=32)
        sess.mount("https://", adapter)
        sess.mount("http://", adapter)
        _THREAD_LOCAL.session = sess
    sess.headers.update({"User-Agent": user_agent or DEFAULT_UA})
    return sess


def fetch_json(
    url: str,
    config: Dict[str, Any],
    *,
    method: str = "GET",
    params: Optional[Dict[str, Any]] = None,
    data: Optional[Dict[str, Any]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[int] = None,
) -> tuple[int, Any, str]:
    """Perform a public HTTP request and decode JSON safely without raising on non-200."""
    if config.get("offline", False) or requests is None:
        return 0, None, "offline"
    sess = get_session(config.get("user_agent"))
    req_timeout = timeout or int(config.get("request_timeout_sec", 10))
    try:
        resp = sess.request(
            method=method.upper(),
            url=url,
            params=params,
            data=data,
            json=json_body,
            headers=headers,
            timeout=req_timeout,
        )
        if resp.status_code == 200:
            if is_captcha_or_challenge(resp.status_code, resp.text[:4000], {k.lower(): v for k, v in resp.headers.items()}):
                return 403, None, "antibot"
            try:
                return 200, resp.json(), ""
            except Exception:
                return 200, None, "source_error:invalid_json"
        if is_captcha_or_challenge(resp.status_code, resp.text[:4000], {k.lower(): v for k, v in resp.headers.items()}):
            return resp.status_code, None, "antibot"
        if resp.status_code == 404:
            return 404, None, "not_found"
        if resp.status_code in (403, 429):
            return resp.status_code, None, "antibot"
        if resp.status_code >= 500:
            return resp.status_code, None, f"source_error:http_{resp.status_code}"
        return resp.status_code, None, f"http_{resp.status_code}"
    except Exception as exc:
        msg = sanitize_external_text(str(exc), 200)
        low_m = msg.lower()
        if "timed out" in low_m or "timeout" in low_m:
            return 0, None, f"timeout:{msg}"
        return 0, None, f"source_error:{msg}"


def fetch_text(
    url: str,
    config: Dict[str, Any],
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[int] = None,
    allow_redirects: bool = True,
    max_bytes: int = 400_000,
) -> tuple[int, str, Dict[str, str], str, str]:
    """Fetch public HTML/text safely, capping body size to protect memory."""
    if config.get("offline", False) or requests is None:
        return 0, "", {}, url, "offline"
    sess = get_session(config.get("user_agent"))
    req_timeout = timeout or int(config.get("request_timeout_sec", 10))
    try:
        resp = sess.get(
            url,
            headers=headers,
            timeout=req_timeout,
            allow_redirects=allow_redirects,
        )
        raw_text = resp.text[:max_bytes] if resp.text else ""
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        if is_captcha_or_challenge(resp.status_code, raw_text[:4000], hdrs):
            return resp.status_code, "", hdrs, resp.url, "antibot"
        if resp.status_code == 404:
            return 404, raw_text, hdrs, resp.url, "not_found"
        if resp.status_code in (403, 429):
            return resp.status_code, "", hdrs, resp.url, "antibot"
        if resp.status_code >= 500:
            return resp.status_code, "", hdrs, resp.url, f"source_error:http_{resp.status_code}"
        return resp.status_code, raw_text, hdrs, resp.url, ""
    except Exception as exc:
        msg = sanitize_external_text(str(exc), 200)
        low_m = msg.lower()
        if "timed out" in low_m or "timeout" in low_m:
            return 0, "", {}, url, f"timeout:{msg}"
        return 0, "", {}, url, f"source_error:{msg}"


def doh_resolve(name: str, qtype: str, config: Dict[str, Any]) -> list[dict]:
    """Query Google DNS-over-HTTPS for a DNS record type."""
    code, payload, _ = fetch_json(
        "https://dns.google/resolve",
        config,
        params={"name": name, "type": qtype},
        timeout=min(8, int(config.get("request_timeout_sec", 10))),
    )
    if code != 200 or not isinstance(payload, dict):
        return []
    return payload.get("Answer", []) or []


def get_api_key(config: Dict[str, Any], key_name: str) -> str:
    """Resolve optional API key from environment variable (SEEWARRIOR_<KEY> or <KEY>) or settings."""
    env_candidates = (f"SEEWARRIOR_{key_name.upper()}", key_name.upper())
    for env_k in env_candidates:
        val = (os.getenv(env_k) or "").strip()
        if val:
            return val
    return str((config.get("api_keys") or {}).get(key_name, "") or "").strip()


def polite_pause(seconds: float = 0.05) -> None:
    if seconds > 0:
        time.sleep(seconds)


CAPTCHA_MARKERS = (
    "cf-turnstile",
    "challenges.cloudflare.com",
    "attention required! | cloudflare",
    "g-recaptcha",
    "hcaptcha.com/1/api.js",
    "verify you are human",
    "please verify you are a human",
    "are you a robot",
    "captcha-delivery",
)


def is_captcha_or_challenge(status_code: int, body: str, headers: Optional[Dict[str, str]] = None) -> bool:
    """Detect whether a public endpoint returned an anti-bot/CAPTCHA gate (never bypassed)."""
    low = (body or "").lower()
    if status_code in (403, 429, 503) and any(m in low for m in CAPTCHA_MARKERS):
        return True
    if headers and headers.get("cf-mitigated", "").lower() == "challenge":
        return True
    return any(m in low for m in ("g-recaptcha", "hcaptcha.com/1/api.js", "cf-turnstile"))

