import base64
from pathlib import Path

import pytest

from burpgrok.parser import ParseError, detect_format, load_items, parse_burp_xml, parse_raw

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_raw_request_with_response():
    items = load_items((EXAMPLES / "sample_request.txt").read_text())
    assert len(items) == 1
    item = items[0]
    assert item.method == "POST"
    assert item.target == "shop.example.test/api/v2/orders/10452/refund"
    assert item.request.header("content-type") == "application/json"
    assert '"order_id": 10452' in item.request.body
    assert item.response is not None
    assert item.response.start_line == "HTTP/1.1 200 OK"


def test_raw_request_without_response_and_crlf():
    text = "GET /a?b=1 HTTP/1.1\r\nHost: x.test\r\n\r\n"
    [item] = parse_raw(text)
    assert item.response is None
    assert item.request.body == ""
    assert item.request.header("Host") == "x.test"


def test_raw_rejects_non_request():
    with pytest.raises(ParseError):
        parse_raw("hello world\n")


def test_malformed_header_rejected():
    with pytest.raises(ParseError):
        parse_raw("GET / HTTP/1.1\nHost x.test\n\n")


def test_burp_xml_export():
    items = load_items((EXAMPLES / "sample_burp_items.xml").read_text())
    assert [i.method for i in items] == ["POST", "GET"]
    assert items[0].comment == "login flow"
    assert items[1].comment is None
    assert items[1].url.endswith("/users/1023/profile?include=addresses")
    assert "password=" in items[0].request.body
    assert items[1].response.header("Content-Type") == "application/json"


def test_burp_xml_plain_text_request():
    xml = (
        "<items><item><url>http://x.test/</url>"
        "<request base64=\"false\"><![CDATA[GET / HTTP/1.1\nHost: x.test\n\n]]></request>"
        "</item></items>"
    )
    [item] = parse_burp_xml(xml)
    assert item.method == "GET"


def test_burp_xml_rejects_entities():
    xml = (
        '<?xml version="1.0"?><!DOCTYPE items [<!ENTITY a "aaaa">]>'
        "<items><item><request>&a;</request></item></items>"
    )
    with pytest.raises(ParseError, match="entity"):
        parse_burp_xml(xml)


def test_burp_xml_without_items():
    with pytest.raises(ParseError):
        parse_burp_xml("<items></items>")


def test_detect_format():
    assert detect_format('<?xml version="1.0"?><items/>') == "burp-xml"
    assert detect_format("GET / HTTP/1.1\nHost: a\n\n") == "raw"


def test_base64_request_decoding():
    raw = base64.b64encode(b"POST /x HTTP/2\r\nHost: y.test\r\n\r\na=1").decode()
    xml = f'<items><item><request base64="true">{raw}</request></item></items>'
    [item] = parse_burp_xml(xml)
    assert item.method == "POST"
    assert item.request.body == "a=1"
