"""Redaction of secrets before anything leaves the machine.

Masking is on by default. It keeps the *shape* of the traffic (header names,
cookie names, parameter names, token formats) so the model can still reason
about authentication and session handling, while replacing the secret values.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Iterable, List, Tuple

from .parser import HttpItem, HttpMessage

MASK = "[MASKED]"

# Headers whose whole value is a credential.
SECRET_HEADERS = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-amz-security-token",
    "x-session-id",
    "x-session-token",
}

# Parameter / JSON key names whose values are treated as secrets.
SECRET_PARAM_NAMES = (
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "api_key",
    "apikey",
    "session",
    "sessionid",
    "session_id",
    "jsessionid",
    "phpsessid",
    "csrf",
    "csrf_token",
    "_csrf",
    "xsrf_token",
    "otp",
    "pin",
    "code_verifier",
    "assertion",
    "samlresponse",
)

_PARAM_ALT = "|".join(re.escape(n) for n in sorted(SECRET_PARAM_NAMES, key=len, reverse=True))

# key=value in query strings and form bodies (stops at & ; whitespace or quote).
_FORM_RE = re.compile(r"(?i)(^|[?&;\s])(" + _PARAM_ALT + r")=([^&;\s\"']*)")
# "key": "value" in JSON.
_JSON_STR_RE = re.compile(r'(?i)("(?:' + _PARAM_ALT + r')"\s*:\s*)"((?:[^"\\]|\\.)*)"')
# "key": 1234 (numeric secrets such as PINs or OTPs) in JSON.
_JSON_NUM_RE = re.compile(r'(?i)("(?:' + _PARAM_ALT + r')"\s*:\s*)(-?\d+(?:\.\d+)?)')
# JSON web tokens anywhere in text.
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
# "Bearer xxx" / "Basic xxx" outside of the Authorization header.
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def _mask_cookie_list(value: str, sep: str = ";") -> str:
    """Mask every cookie value but keep the cookie names."""
    out = []
    for part in value.split(sep):
        if "=" in part:
            name, _ = part.split("=", 1)
            out.append(f"{name.strip()}={MASK}")
        elif part.strip():
            out.append(part.strip())
    return f"{sep} ".join(out)


def _mask_set_cookie(value: str) -> str:
    """Mask only the cookie value of a Set-Cookie header; keep attributes."""
    first, _, attrs = value.partition(";")
    if "=" in first:
        name, _ = first.split("=", 1)
        first = f"{name.strip()}={MASK}"
    return first + (";" + attrs if attrs else "")


def _mask_authorization(value: str) -> str:
    scheme, _, cred = value.partition(" ")
    if cred:
        return f"{scheme} {MASK}"
    return MASK


def mask_text(text: str) -> str:
    """Mask secrets in free text such as a URL, query string or body."""
    if not text:
        return text
    text = _JWT_RE.sub(MASK, text)
    text = _BEARER_RE.sub(lambda m: f"{m.group(1)} {MASK}", text)
    text = _JSON_STR_RE.sub(lambda m: f'{m.group(1)}"{MASK}"', text)
    text = _JSON_NUM_RE.sub(lambda m: f'{m.group(1)}"{MASK}"', text)
    text = _FORM_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}={MASK}", text)
    return text


def mask_headers(headers: Iterable[Tuple[str, str]]) -> List[Tuple[str, str]]:
    masked = []
    for name, value in headers:
        lname = name.lower()
        if lname == "cookie":
            value = _mask_cookie_list(value)
        elif lname == "set-cookie":
            value = _mask_set_cookie(value)
        elif lname in ("authorization", "proxy-authorization"):
            value = _mask_authorization(value)
        elif lname in SECRET_HEADERS:
            value = MASK
        else:
            value = mask_text(value)
        masked.append((name, value))
    return masked


def mask_message(message: HttpMessage) -> HttpMessage:
    return replace(
        message,
        start_line=mask_text(message.start_line),
        headers=mask_headers(message.headers),
        body=mask_text(message.body),
    )


def mask_item(item: HttpItem) -> HttpItem:
    return replace(
        item,
        request=mask_message(item.request),
        response=mask_message(item.response) if item.response else None,
        url=mask_text(item.url) if item.url else None,
    )
