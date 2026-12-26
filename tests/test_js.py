from reconic.modules.js import JsModule


def test_extracts_aws_and_google_keys():
    blob = (
        "const a='AKIAIOSFODNN7EXAMPLE';"
        "var g=\"AIzaSyA1234567890abcdefghijklmnopqrstuv\";"
    )
    kinds = {k for k, _, _ in JsModule._secrets(blob)}
    assert "aws_access_key" in kinds
    assert "google_api_key" in kinds


def test_extracts_generic_api_key_group_value():
    blob = 'config = {"api_key": "abcdef0123456789ABCDEF"}'
    found = JsModule._secrets(blob)
    generic = [v for k, v, _ in found if k == "generic_secret"]
    assert generic == ["abcdef0123456789ABCDEF"]


def test_jwt_detected():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpM"
    kinds = {k for k, _, _ in JsModule._secrets(jwt)}
    assert "jwt" in kinds


def test_endpoints_found_and_noise_filtered():
    blob = (
        'fetch("/api/v1/users");'
        'img.src="/assets/logo.png";'
        'u="https://api.example.com/v2/orders";'
    )
    eps = JsModule._endpoints(blob)
    assert "/api/v1/users" in eps
    assert "https://api.example.com/v2/orders" in eps
    assert "/assets/logo.png" not in eps  # static noise dropped


def test_no_false_positive_on_plain_text():
    assert JsModule._secrets("just some ordinary javascript code here") == []
