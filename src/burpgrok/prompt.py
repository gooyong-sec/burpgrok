"""Prompt construction for the analysis request."""

from __future__ import annotations

from typing import Dict, List

from .parser import HttpItem

SYSTEM_PROMPT = """\
You are an assistant to a professional penetration tester working on an \
authorized engagement. You receive HTTP traffic captured with Burp Suite. \
Secrets may have been replaced with [MASKED]; treat masked values as present \
but unknown and never try to guess them.

Analyse the traffic and answer in GitHub-flavoured Markdown with exactly these \
sections:

## Summary
Two or three sentences on what the endpoint(s) appear to do.

## Inputs and parameters
A table with columns: Location (path/query/body/header/cookie), Name, \
Observed value or type, Why it matters.

## Authentication and session handling
How the client is authenticated, which cookies/headers carry the session, \
token formats you can infer, CSRF protection, and anything that looks weak.

## Access-control suspects
Identifiers or parameters that could allow horizontal or vertical privilege \
escalation (IDOR/BOLA, role or tenant fields, mass assignment). Explain why \
each one is suspicious.

## Test ideas
A numbered list of concrete, manual tests to try in Burp Repeater \
(what to change, expected secure behaviour, what a vulnerable response would \
look like). Prioritise by likely impact.

## Open questions
What you could not determine from this traffic alone.

Rules: base every claim on the traffic shown and say when something is an \
inference. Do not produce exploit code for systems outside the captured \
traffic. Keep it concise."""


def render_item(index: int, item: HttpItem, include_response: bool, max_body: int) -> str:
    def clip(text: str) -> str:
        if max_body >= 0 and len(text) > max_body:
            return text[:max_body] + f"\n...[truncated {len(text) - max_body} chars]"
        return text

    req = item.request
    req_text = req.to_text().rstrip("\n")
    if req.body:
        head, _, body = req_text.partition("\n\n")
        req_text = head + "\n\n" + clip(body)

    parts = [f"### Item {index}: {item.method} {item.target}"]
    if item.comment:
        parts.append(f"Tester comment: {item.comment}")
    parts.append("Request:\n```http\n" + req_text + "\n```")

    if include_response and item.response is not None:
        resp = item.response
        resp_text = resp.start_line + "\n" + "\n".join(f"{k}: {v}" for k, v in resp.headers)
        if resp.body:
            resp_text += "\n\n" + clip(resp.body.strip("\n"))
        parts.append("Response:\n```http\n" + resp_text + "\n```")
    return "\n\n".join(parts)


def build_messages(
    items: List[HttpItem],
    include_response: bool = True,
    max_body: int = 4000,
    extra_context: str = "",
) -> List[Dict[str, str]]:
    rendered = "\n\n".join(
        render_item(i, item, include_response, max_body) for i, item in enumerate(items, 1)
    )
    user = f"Captured traffic ({len(items)} item(s)):\n\n{rendered}"
    if extra_context:
        user = f"Context from the tester: {extra_context}\n\n" + user
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user},
    ]
