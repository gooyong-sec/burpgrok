"""Parsing of Burp Suite exports and raw HTTP messages.

Two input formats are supported:

* Raw HTTP text, as produced by Burp's "Copy to file" / "Save item" on a single
  request. A response may follow the request when the two are separated by a
  line that contains only ``===`` (three or more ``=`` characters).
* Burp's "Save items" XML export (``<items><item>...</item></items>``), where the
  request and response bodies are usually base64-encoded.
"""

from __future__ import annotations

import base64
import binascii
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

_SEPARATOR_RE = re.compile(r"^\s*={3,}\s*$", re.MULTILINE)
_REQUEST_LINE_RE = re.compile(r"^([A-Z]+)\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*$")


class ParseError(ValueError):
    """Raised when an input file cannot be understood."""


@dataclass
class HttpMessage:
    """A parsed HTTP request or response."""

    start_line: str
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: str = ""

    def header(self, name: str) -> Optional[str]:
        """Return the first header value matching ``name`` (case-insensitive)."""
        lname = name.lower()
        for key, value in self.headers:
            if key.lower() == lname:
                return value
        return None

    def to_text(self) -> str:
        lines = [self.start_line]
        lines.extend(f"{k}: {v}" for k, v in self.headers)
        text = "\n".join(lines) + "\n\n"
        return text + self.body if self.body else text.rstrip("\n") + "\n"


@dataclass
class HttpItem:
    """One request, optionally paired with its response."""

    request: HttpMessage
    response: Optional[HttpMessage] = None
    url: Optional[str] = None
    comment: Optional[str] = None

    @property
    def method(self) -> str:
        match = _REQUEST_LINE_RE.match(self.request.start_line)
        return match.group(1) if match else "?"

    @property
    def target(self) -> str:
        if self.url:
            return self.url
        match = _REQUEST_LINE_RE.match(self.request.start_line)
        path = match.group(2) if match else "?"
        host = self.request.header("Host")
        return f"{host}{path}" if host else path


def parse_http_message(text: str) -> HttpMessage:
    """Parse a single raw HTTP message (request or response)."""
    text = text.replace("\r\n", "\n").lstrip("\n")
    if not text.strip():
        raise ParseError("empty HTTP message")

    head, sep, body = text.partition("\n\n")
    lines = head.split("\n")
    start_line = lines[0].strip()
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            continue
        if ":" not in line:
            raise ParseError(f"malformed header line: {line!r}")
        name, value = line.split(":", 1)
        headers.append((name.strip(), value.strip()))
    return HttpMessage(start_line=start_line, headers=headers, body=body if sep else "")


def parse_raw(text: str) -> List[HttpItem]:
    """Parse raw HTTP text: one request, optionally followed by ``===`` and a response."""
    parts = _SEPARATOR_RE.split(text, maxsplit=1)
    request = parse_http_message(parts[0])
    if not _REQUEST_LINE_RE.match(request.start_line):
        raise ParseError(
            f"first line does not look like an HTTP request line: {request.start_line!r}"
        )
    response = None
    if len(parts) > 1 and parts[1].strip():
        response = parse_http_message(parts[1])
    return [HttpItem(request=request, response=response)]


def _decode_element(elem: Optional[ET.Element]) -> Optional[str]:
    if elem is None or elem.text is None or not elem.text.strip():
        return None
    data = elem.text
    if elem.get("base64", "false").lower() == "true":
        try:
            raw = base64.b64decode(data.strip(), validate=False)
        except (binascii.Error, ValueError) as exc:
            raise ParseError(f"invalid base64 in <{elem.tag}>") from exc
        return raw.decode("utf-8", errors="replace")
    return data


def parse_burp_xml(text: str) -> List[HttpItem]:
    """Parse Burp Suite's "Save items" XML export."""
    # Burp's export carries a DOCTYPE with ELEMENT/ATTLIST declarations only.
    # Refuse entity declarations outright so a crafted file cannot expand
    # entities (billion laughs) or reference external resources.
    if re.search(r"<!ENTITY", text, re.IGNORECASE):
        raise ParseError("XML entity declarations are not allowed")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ParseError(f"invalid XML: {exc}") from exc
    if root.tag != "items":
        raise ParseError(f"expected <items> root element, found <{root.tag}>")

    items: List[HttpItem] = []
    for node in root.findall("item"):
        req_text = _decode_element(node.find("request"))
        if req_text is None:
            continue
        request = parse_http_message(req_text)
        resp_text = _decode_element(node.find("response"))
        response = parse_http_message(resp_text) if resp_text else None
        url_elem = node.find("url")
        comment_elem = node.find("comment")
        items.append(
            HttpItem(
                request=request,
                response=response,
                url=url_elem.text.strip() if url_elem is not None and url_elem.text else None,
                comment=(
                    comment_elem.text.strip()
                    if comment_elem is not None and comment_elem.text and comment_elem.text.strip()
                    else None
                ),
            )
        )
    if not items:
        raise ParseError("no <item> with a request was found")
    return items


def detect_format(text: str) -> str:
    """Return ``"burp-xml"`` or ``"raw"`` for the given file content."""
    head = text.lstrip()[:512]
    if head.startswith("<?xml") or head.startswith("<items") or "<!DOCTYPE items" in head:
        return "burp-xml"
    return "raw"


def load_items(text: str, fmt: str = "auto") -> List[HttpItem]:
    """Parse ``text`` in the given format (``auto``, ``raw`` or ``burp-xml``)."""
    if fmt == "auto":
        fmt = detect_format(text)
    if fmt == "burp-xml":
        return parse_burp_xml(text)
    if fmt == "raw":
        return parse_raw(text)
    raise ParseError(f"unknown format: {fmt}")
