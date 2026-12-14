"""Minimal Chat Completions client for xAI (Grok) and OpenAI.

Uses only the Python standard library so the tool has no runtime dependencies.
Each provider's API key is read from its own environment variable and is never
written to disk or logs.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Callable, Dict, List, Optional

PROVIDERS = {
    "grok": {
        "base_url": "https://api.x.ai/v1",
        "model": "grok-4.7",
        "env": "XAI",
        "model_env": "GROK_MODEL",
        "temperature": 0.2,
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-6.2-sol",
        "env": "OPENAI",
        "model_env": "OPENAI_MODEL",
        "temperature": None,  # reasoning models reject a non-default temperature
    },
}

# Signature of the low-level transport: (url, headers, payload_bytes, timeout) -> response bytes.
Transport = Callable[[str, Dict[str, str], bytes, float], bytes]


class LLMError(RuntimeError):
    """Raised when the LLM API cannot be reached or returns an error."""


def _urllib_transport(url: str, headers: Dict[str, str], data: bytes, timeout: float) -> bytes:
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URL)
            return resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise LLMError(f"LLM API returned HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise LLMError(f"could not reach LLM API: {exc.reason}") from exc


class LLMClient:
    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = 120.0,
        transport: Optional[Transport] = None,
        provider: str = "grok",
    ) -> None:
        cfg = PROVIDERS[provider]
        key_env = f"{cfg['env']}_API_KEY"
        self.api_key = api_key if api_key is not None else os.environ.get(key_env)
        if not self.api_key:
            raise LLMError(
                f"no API key: set the {key_env} environment variable "
                "(or use --dry-run to preview the prompt without calling the API)"
            )
        self.model = model or os.environ.get(cfg["model_env"]) or cfg["model"]
        self.base_url = (base_url or os.environ.get(f"{cfg['env']}_BASE_URL") or cfg["base_url"]).rstrip("/")
        self.temperature = cfg["temperature"]
        self.timeout = timeout
        self._transport = transport or _urllib_transport

    def chat(self, messages: List[Dict[str, str]]) -> str:
        payload = {
            "model": self.model,
            "messages": messages,
        }
        if self.temperature is not None:
            payload["temperature"] = self.temperature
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
            raise LLMError("unexpected response format from LLM API") from exc
        if not content:
            raise LLMError("LLM API returned an empty answer")
        return content
