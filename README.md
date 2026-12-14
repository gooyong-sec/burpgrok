# burpgrok

[![tests](https://github.com/gooyong-sec/burpgrok/actions/workflows/tests.yml/badge.svg)](https://github.com/gooyong-sec/burpgrok/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**LLM-assisted recon for Burp Suite traffic (Grok or OpenAI).** Feed it a request (and response)
saved from Burp, and it asks [Grok](https://x.ai/api) or
[OpenAI](https://developers.openai.com/api) to map the attack surface:
parameters, authentication and session handling, access-control suspects
(IDOR/BOLA, mass assignment) and a prioritised list of manual tests to try in
Repeater. The result is a Markdown report you can drop into your notes.

It is built for day-to-day web and API penetration testing: the model does the
first pass of "what is interesting here?", and you stay in charge of testing.

- **Secrets masked by default.** Cookie values, `Authorization` / API-key /
  CSRF headers, JWTs and common secret parameters (`password`, `token`,
  `session`, `otp`, ...) are replaced with `[MASKED]` before anything leaves
  your machine. Names and structure are kept so the analysis still makes sense.
- **Two input formats.** Raw HTTP text, or Burp's *Save items* XML export
  (base64 or plain), with multi-request flows analysed together.
- **No runtime dependencies.** Pure Python standard library; talks to the xAI
  or OpenAI Chat Completions endpoint.
- **`--dry-run`** prints the exact, masked prompt so you can review what would
  be sent before spending a token.

> **Authorized testing only.** Use burpgrok only against systems you have
> explicit, written permission to test. Do not send client data to a third-party
> API unless your engagement rules allow it. Review the `--dry-run` output first.

## Install

```bash
git clone https://github.com/gooyong-sec/burpgrok.git
cd burpgrok
python -m pip install .
```

Python 3.9 or newer is required.

## Configure

```bash
export XAI_API_KEY="..."        # your xAI API key, never commit it
export GROK_MODEL="grok-4.7"     # optional, this is the default
```

To use OpenAI instead, set its key and pass `--provider openai`:

```bash
export OPENAI_API_KEY="..."
export OPENAI_MODEL="gpt-6.2-sol"  # optional, this is the default
burpgrok examples/sample_request.txt --provider openai
```

Keys are read only from the environment. `XAI_BASE_URL` / `OPENAI_BASE_URL` can
override the API base URL.

## Usage

1. In Burp, right-click a request in Proxy history or Repeater.
2. Either *Copy to file* (raw request), or select several items and use
   *Save items* (XML) to analyse a whole flow such as login, then profile access.
3. Run:

```bash
# Preview the masked prompt (no API call, no key needed)
burpgrok examples/sample_request.txt --dry-run

# Analyse and print the report
burpgrok examples/sample_request.txt

# Analyse a Burp XML export and save the report
burpgrok login_flow.xml -o login_flow.report.md -c "B2C shopping app, two test accounts"
```

To include a response in a raw file, put it after a line containing only `===`:

```http
POST /api/v2/orders/10452/refund HTTP/1.1
Host: shop.example.test
...

{"order_id": 10452}
===
HTTP/1.1 200 OK
...
```

### Options

| Option | Description |
|---|---|
| `-f, --format {auto,raw,burp-xml}` | Input format (auto-detected by default) |
| `-o, --output FILE` | Write the report to a file instead of stdout |
| `-p, --provider {grok,openai}` | LLM API to use (default `grok`) |
| `-m, --model NAME` | Model (default `$GROK_MODEL` / `$OPENAI_MODEL`, else `grok-4.7` / `gpt-6.2-sol`) |
| `-c, --context TEXT` | Extra context for the model (app purpose, roles, scope) |
| `--no-mask` | Send secrets unmasked (not recommended) |
| `--no-response` | Leave responses out of the prompt |
| `--max-items N` | Analyse at most N items from an XML export (default 20) |
| `--max-body N` | Truncate each body to N characters (default 4000, `-1` = no limit) |
| `--dry-run` | Print the prompt instead of calling the API |

## Example output

The report below is an **illustrative example** built from the fake data in
[`examples/sample_request.txt`](examples/sample_request.txt). Real output depends
on the model and the traffic. Full file: [`examples/sample_report.md`](examples/sample_report.md).

```markdown
## Access-control suspects
- `order_id` in the path and body: another user's order may be refundable.
- `user_id` in the body: the server may trust it instead of the session.
- `role` in the body: may be bound to the account object (mass assignment).
- `amount`: may not be checked against the original order total.

## Test ideas
1. Replace the path and body `order_id` with an order belonging to a second
   test account. Secure: 403/404. Vulnerable: `refund_requested`.
2. Send mismatched path and body order IDs to see which value is used.
3. Change `user_id` to the second account's ID while keeping your own session.
...
```

## How masking works

| Where | What happens |
|---|---|
| `Cookie` | every value masked, cookie names kept (`SESSIONID=[MASKED]`) |
| `Set-Cookie` | value masked, attributes kept (`Path`, `HttpOnly`, `SameSite`) |
| `Authorization`, `Proxy-Authorization` | scheme kept (`Bearer [MASKED]`) |
| `X-API-Key`, `X-CSRF-Token`, `X-Auth-Token`, ... | whole value masked |
| Query, form and JSON bodies | values of secret-looking keys masked |
| Anywhere | JWTs and `Bearer`/`Basic` credentials masked |

Masking is pattern-based and cannot catch every secret (for example a password
in an unusually named field, or personal data in a response). Always check
`--dry-run` output for sensitive engagements.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

Tests cover parsing, masking and the CLI. The LLM APIs are mocked, so no key is
needed and CI never calls a real API.

## 한국어 요약

burpgrok는 Burp Suite에서 저장한 HTTP 요청·응답(원문 텍스트 또는 *Save items* XML)을
Grok 또는 OpenAI API(`--provider openai`)에 보내, 파라미터, 인증·세션 흐름, 접근제어(IDOR/BOLA, 매스 어사인먼트) 의심
지점, Repeater에서 해 볼 변조 테스트 아이디어를 마크다운 리포트로 정리해 주는 CLI
도구입니다. 쿠키·Authorization 헤더·토큰·비밀번호 같은 민감값은 기본으로 `[MASKED]`
처리한 뒤 전송하며, `--dry-run`으로 실제 전송될 내용을 먼저 확인할 수 있습니다.
반드시 **사전에 허가받은 대상**에 대해서만 사용하세요.

## License

[MIT](LICENSE)
