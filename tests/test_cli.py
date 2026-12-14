import json
from pathlib import Path

import pytest

from burpgrok.cli import main
from burpgrok.llm import LLMClient, LLMError

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
SAMPLE = EXAMPLES / "sample_request.txt"


class FakeTransport:
    """Records the outgoing request and returns a canned Chat Completions answer."""

    def __init__(self, content="## Summary\nFake analysis."):
        self.content = content
        self.calls = []

    def __call__(self, url, headers, data, timeout):
        self.calls.append({"url": url, "headers": headers, "payload": json.loads(data)})
        return json.dumps(
            {"choices": [{"index": 0, "message": {"role": "assistant", "content": self.content}}]}
        ).encode()


def make_client(transport, model="grok-test"):
    return LLMClient(api_key="test-key", model=model, transport=transport)


def test_report_written_and_secrets_masked(tmp_path):
    transport = FakeTransport()
    out = tmp_path / "report.md"
    rc = main([str(SAMPLE), "-o", str(out)], client=make_client(transport))
    assert rc == 0

    [call] = transport.calls
    assert call["url"] == "https://api.x.ai/v1/chat/completions"
    assert call["headers"]["Authorization"] == "Bearer test-key"
    assert call["payload"]["model"] == "grok-test"
    sent = json.dumps(call["payload"])
    assert "8f3c2a91d7e64b0c9a1f" not in sent  # session cookie
    assert "4b1d9e0c7a2f" not in sent  # CSRF token
    assert "eyJhbGciOiJIUzI1NiJ9" not in sent  # bearer JWT

    report = out.read_text()
    assert report.startswith("# burpgrok report")
    assert "Secrets masked before sending: yes" in report
    assert "Fake analysis." in report
    assert "authorized" in report


def test_no_mask_sends_raw_values(capsys):
    transport = FakeTransport()
    rc = main([str(SAMPLE), "--no-mask"], client=make_client(transport))
    assert rc == 0
    assert "8f3c2a91d7e64b0c9a1f" in json.dumps(transport.calls[0]["payload"])
    captured = capsys.readouterr()
    assert "Secrets masked before sending: NO" in captured.out
    assert "warning" in captured.err


def test_no_response_flag():
    transport = FakeTransport()
    main([str(SAMPLE), "--no-response"], client=make_client(transport))
    assert "RF-77821" not in json.dumps(transport.calls[0]["payload"])


def test_dry_run_does_not_need_key(monkeypatch, capsys):
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    rc = main([str(EXAMPLES / "sample_burp_items.xml"), "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "----- system -----" in out
    assert "Summer2026" not in out  # password from the fake login is masked


def test_missing_key_is_reported(monkeypatch, capsys):
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    rc = main([str(SAMPLE)])
    assert rc == 1
    assert "XAI_API_KEY" in capsys.readouterr().err


def test_bad_input_returns_2(tmp_path, capsys):
    bad = tmp_path / "bad.txt"
    bad.write_text("not http\n")
    assert main([str(bad)]) == 2
    assert "burpgrok:" in capsys.readouterr().err


def test_max_items(capsys):
    transport = FakeTransport()
    main([str(EXAMPLES / "sample_burp_items.xml"), "--max-items", "1"], client=make_client(transport))
    content = transport.calls[0]["payload"]["messages"][1]["content"]
    assert "1 item(s)" in content
    assert "analysing the first 1" in capsys.readouterr().err


def test_unexpected_api_response():
    def bad_transport(url, headers, data, timeout):
        return b'{"error": "nope"}'

    with pytest.raises(LLMError):
        make_client(bad_transport).chat([{"role": "user", "content": "x"}])


def test_model_from_env(monkeypatch):
    monkeypatch.setenv("GROK_MODEL", "grok-env-model")
    client = LLMClient(api_key="k", transport=FakeTransport())
    assert client.model == "grok-env-model"


def test_openai_provider_uses_its_own_endpoint_and_key(monkeypatch):
    monkeypatch.setenv("XAI_API_KEY", "xai-key")
    monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("OPENAI_MODEL", raising=False)
    transport = FakeTransport()
    LLMClient(provider="openai", transport=transport).chat([{"role": "user", "content": "x"}])

    [call] = transport.calls
    assert call["url"] == "https://api.openai.com/v1/chat/completions"
    assert call["headers"]["Authorization"] == "Bearer openai-key"
    assert call["payload"]["model"] == "gpt-6.2-sol"
    assert "temperature" not in call["payload"]


def test_openai_provider_does_not_fall_back_to_xai_key(monkeypatch, capsys):
    monkeypatch.setenv("XAI_API_KEY", "xai-key")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    assert main([str(SAMPLE), "--provider", "openai"]) == 1
    assert "OPENAI_API_KEY" in capsys.readouterr().err
