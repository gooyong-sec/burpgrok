"""Minimal client for the xAI (Grok) Chat Completions API.

Uses only the Python standard library so the tool has no runtime dependencies.
The API key is read from the ``XAI_API_KEY`` environment variable and is never
written to disk or logs.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Callable, Dict, List, Optional

DEFAULT_BASE_URL = "https://api.x.ai/v1"
DEFAULT_MODEL = "grok-4.7"
API_KEY_ENV = "XAI_API_KEY"

# Signature of the low-level transport: (url, headers, payload_bytes, timeout) -> response bytes.
Transport = Callable[[str, Dict[str, str], bytes, float], bytes]


class GrokError(RuntimeError):
    """Raised when the Grok API cannot be reached or returns an error."""


def _urllib_transport(url: str, headers: Dict[str, str], data: bytes, timeout: float) -> bytes:
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URL)
            return resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise GrokError(f"Grok API returned HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise GrokError(f"could not reach Grok API: {exc.reason}") from exc


class GrokClient:
    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = 120.0,
        transport: Optional[Transport] = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get(API_KEY_ENV)
        if not self.api_key:
            raise GrokError(
                f"no API key: set the {API_KEY_ENV} environment variable "
                "(or use --dry-run to preview the prompt without calling the API)"
            )
        self.model = model or os.environ.get("GROK_MODEL") or DEFAULT_MODEL
        self.base_url = (base_url or os.environ.get("XAI_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.timeout = timeout
        self._transport = transport or _urllib_transport

    def chat(self, messages: List[Dict[str, str]], temperature: float = 0.2) -> str:
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
        }
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "User-Agent": "burpgrok",
        }
        raw = self._transport(
            f"{self.base_url}/chat/completions",
            headers,
            json.dumps(payload).encode("utf-8"),
            self.timeout,
        )
        try:
            data = json.loads(raw)
            content = data["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise GrokError("unexpected response format from Grok API") from exc
        if not content:
            raise GrokError("Grok API returned an empty answer")
        return content
