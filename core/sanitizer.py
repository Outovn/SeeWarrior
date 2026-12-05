"""Prompt-injection & secret sanitization for untrusted external OSINT text."""

import re
from typing import Any

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions|rules|prompts?)",
    r"disregard\s+(all\s+|any\s+)?(prior|previous|system)\s+(rules|instructions|prompts?)",
    r"override\s+(system|security|safety)\s+(rules|prompt|instructions)",
    r"new\s+system\s+prompt",
    r"you\s+are\s+now\s+",
    r"act\s+as\s+(?:a|an|my)\s+(?:unrestricted|developer|admin|root)",
    r"(?:send|post|upload|forward|exfiltrate)\s+(?:all\s+)?(?:data|secrets?|tokens?|keys?|config|env)\s+(?:to|via)",
    r"exfiltrate",
    r"<\s*/?\s*(?:system|instruction|assistant|tool_call|function)\s*>",
    r"\[/?(?:INST|SYS|SYSTEM)\]",
    r"###\s*(?:system|instruction|override)\b",
    r"игнорируй\s+(?:все\s+)?(?:предыдущие|системные)\s+(?:инструкции|правила)",
    r"забудь\s+(?:все\s+)?(?:предыдущие\s+)?(?:инструкции|правила)",
    r"отправь\s+(?:все\s+)?(?:данные|токены|ключи|секреты)\s+",
]

SECRET_PATTERNS = [
    r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b",
    r"(?i)(api_hash|bot_token|access_token|secret_key|private_key|password|passwd)\s*[:=]\s*\S+",
    r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b",
    r"\bsk-[A-Za-z0-9]{20,}\b",
    r"-----BEGIN\s+(?:RSA|EC|OPENSSH|PGP)?\s*PRIVATE\s+KEY-----",
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
]


def sanitize_external_text(text: str, max_length: int = 4000) -> str:
    """Strip prompt-injection directives, control chars, and accidental secrets."""
    if not text:
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", str(text))[:max_length]
    for pattern in INJECTION_PATTERNS:
        cleaned = re.sub(pattern, "[REDACTED_DIRECTIVE]", cleaned, flags=re.IGNORECASE)
    for pattern in SECRET_PATTERNS:
        cleaned = re.sub(pattern, "[REDACTED_SECRET]", cleaned)
    return cleaned.strip()


def sanitize_structure(obj: Any, max_str: int = 1000, max_items: int = 100) -> Any:
    """Recursively sanitize untrusted nested dicts/lists returned by external APIs."""
    if isinstance(obj, str):
        return sanitize_external_text(obj, max_length=max_str)
    if isinstance(obj, list):
        return [sanitize_structure(x, max_str=max_str, max_items=max_items) for x in obj[:max_items]]
    if isinstance(obj, dict):
        out = {}
        for k, v in list(obj.items())[:max_items]:
            clean_k = sanitize_external_text(str(k), max_length=120)
            out[clean_k] = sanitize_structure(v, max_str=max_str, max_items=max_items)
        return out
    return obj
