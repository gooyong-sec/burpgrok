from burpgrok.masking import MASK, mask_headers, mask_item, mask_text
from burpgrok.parser import parse_raw

FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"


def test_cookie_values_masked_names_kept():
    [(_, value)] = mask_headers([("Cookie", "SESSIONID=abc123; theme=dark")])
    assert value == f"SESSIONID={MASK}; theme={MASK}"


def test_set_cookie_keeps_attributes():
    [(_, value)] = mask_headers([("Set-Cookie", "sid=xyz; Path=/; HttpOnly; Secure")])
    assert value == f"sid={MASK}; Path=/; HttpOnly; Secure"


def test_authorization_keeps_scheme():
    headers = mask_headers(
        [("Authorization", "Bearer abc.def.ghi"), ("Proxy-Authorization", "Basic dXNlcjpwYXNz")]
    )
    assert headers == [("Authorization", f"Bearer {MASK}"), ("Proxy-Authorization", f"Basic {MASK}")]


def test_api_key_and_csrf_headers():
    headers = dict(mask_headers([("X-API-Key", "k-123"), ("X-CSRF-Token", "t"), ("Accept", "*/*")]))
    assert headers["X-API-Key"] == MASK
    assert headers["X-CSRF-Token"] == MASK
    assert headers["Accept"] == "*/*"


def test_form_and_query_params():
    assert mask_text("user=bob&password=hunter2&x=1") == f"user=bob&password={MASK}&x=1"
    assert (
        mask_text("GET /cb?code=abc&access_token=tok HTTP/1.1")
        == f"GET /cb?code=abc&access_token={MASK} HTTP/1.1"
    )


def test_param_names_are_exact_not_prefixes():
    # "passenger" and "pinned" must not be treated as "pass" / "pin".
    assert mask_text("passenger=2&pinned=true") == "passenger=2&pinned=true"


def test_json_secrets():
    body = '{"username": "bob", "password": "p\\"w", "otp": 123456, "token": "abc"}'
    masked = mask_text(body)
    assert '"username": "bob"' in masked
    assert f'"password": "{MASK}"' in masked
    assert f'"otp": "{MASK}"' in masked
    assert f'"token": "{MASK}"' in masked
    assert "123456" not in masked


def test_jwt_and_bearer_in_free_text():
    text = f"refresh with {FAKE_JWT} or Bearer abcdefghijklmnop"
    masked = mask_text(text)
    assert FAKE_JWT not in masked
    assert "abcdefghijklmnop" not in masked
    assert f"Bearer {MASK}" in masked


def test_mask_item_does_not_mutate_original():
    [item] = parse_raw("GET /?token=s3cret HTTP/1.1\nHost: a.test\nCookie: sid=1\n\n")
    masked = mask_item(item)
    assert "s3cret" in item.request.start_line
    assert "s3cret" not in masked.request.start_line
    assert masked.request.header("Cookie") == f"sid={MASK}"
    assert masked.request.header("Host") == "a.test"
