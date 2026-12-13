"""Native Bedrock SigV4: AWS published test vectors, an independent signer
cross-check, credential/region parsing, and the Converse request path."""

import hashlib
import hmac
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from urllib.parse import quote

import pytest
from langchain_core.messages import HumanMessage
from pydantic import SecretStr

from app.services.agent.bedrock_gateway import (
    AwsCredentials, BedrockGatewayChatModel, BedrockGatewayError, parse_aws_credentials,
    region_from_url, sigv4_headers,
)

VECTOR_CREDS = AwsCredentials("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
VECTOR_TIME = datetime(2015, 8, 30, 12, 36, tzinfo=timezone.utc)


# From the AWS Signature Version 4 test suite (aws-sig-v4-test-suite):
# region us-east-1, service "service", 20150830T123600Z.
@pytest.mark.parametrize("method,url,signature", [
    ("GET", "https://example.amazonaws.com/",
     "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"),  # get-vanilla
    ("POST", "https://example.amazonaws.com/",
     "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"),  # post-vanilla
    ("GET", "https://example.amazonaws.com/?Param2=value2&Param1=value1",
     "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"),  # get-vanilla-query-order-key-case
])
def test_aws_published_vectors(method, url, signature):
    headers = sigv4_headers(method, url, {}, b"", VECTOR_CREDS, "us-east-1", "service", now=VECTOR_TIME)
    assert headers["X-Amz-Date"] == "20150830T123600Z"
    assert headers["Authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
        f"SignedHeaders=host;x-amz-date, Signature={signature}")


def _reference_signature(method, host, path, headers, body, creds, region, service, amz_date):
    """Minimal independent SigV4 (spec steps), for a cross-check."""
    signed = {k.lower(): " ".join(str(v).split()) for k, v in headers.items()}
    signed["host"] = host
    names = sorted(signed)
    canonical = "\n".join([
        method, quote(path, safe="/~"), "",
        "".join(f"{n}:{signed[n]}\n" for n in names), ";".join(names),
        hashlib.sha256(body).hexdigest(),
    ])
    scope = f"{amz_date[:8]}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + creds.secret_key).encode()
    for part in (amz_date[:8], region, service, "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return ";".join(names), hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()


def test_bedrock_converse_request_matches_reference_signer():
    creds = AwsCredentials("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                           "session-token-value")
    model = "anthropic.claude-3-5-sonnet-20240620-v1:0"
    path = f"/model/{quote(model, safe='')}/converse"
    url = f"https://bedrock-runtime.us-west-2.amazonaws.com{path}"
    body = json.dumps({"messages": [{"role": "user", "content": [{"text": "hi"}]}]}).encode()
    base = {"Content-Type": "application/json", "Accept": "application/json"}
    when = datetime(2026, 12, 13, 8, 0, 5, tzinfo=timezone.utc)
    out = sigv4_headers("POST", url, base, body, creds, "us-west-2", now=when)
    assert out["X-Amz-Security-Token"] == "session-token-value"
    ref_headers = {**base, "X-Amz-Date": "20261213T080005Z",
                   "X-Amz-Security-Token": "session-token-value"}
    names, sig = _reference_signature("POST", "bedrock-runtime.us-west-2.amazonaws.com", path,
                                      ref_headers, body, creds, "us-west-2", "bedrock",
                                      "20261213T080005Z")
    assert out["Authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261213/us-west-2/bedrock/aws4_request, "
        f"SignedHeaders={names}, Signature={sig}")
    # The model id's ':' is percent-encoded in the path and encoded again in
    # the canonical URI, as AWS SDKs do for bedrock-runtime.
    assert "%3A" in path


def test_credentials_and_region_parsing():
    assert parse_aws_credentials("AKIAIOSFODNN7EXAMPLE:secret/with+chars") == AwsCredentials(
        "AKIAIOSFODNN7EXAMPLE", "secret/with+chars", None)
    assert parse_aws_credentials("ASIAIOSFODNN7EXAMPLE:s:tok==").session_token == "tok=="
    for bearer in ("ABSKQmVkcm9ja0FQSUtleS1", "sk-123", "", None, "AKIA:short"):
        assert parse_aws_credentials(bearer) is None
    assert region_from_url("https://bedrock-runtime.eu-central-1.amazonaws.com") == "eu-central-1"
    assert region_from_url("https://bedrock-runtime-fips.us-east-1.amazonaws.com/") == "us-east-1"
    assert region_from_url("https://vpce-01.bedrock-runtime.ap-southeast-2.vpce.amazonaws.com") == "ap-southeast-2"
    assert region_from_url("https://gateway.internal.example/bedrock") is None
    assert region_from_url("https://bedrock-runtime.us-east-1.amazonaws.com.evil.test") is None


def _model(key, base="https://bedrock-runtime.us-east-1.amazonaws.com"):
    return BedrockGatewayChatModel(model="anthropic.claude-3-haiku-20240307-v1:0", base_url=base,
                                   api_key=SecretStr(key), max_tokens=16)


def test_model_signs_with_aws_credentials(monkeypatch):
    import httpx

    seen = {}

    class FakeClient:
        def __init__(self, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, headers=None, content=None):
            seen.update(url=url, headers=headers, content=content)
            return SimpleNamespace(status_code=200, json=lambda: {
                "output": {"message": {"content": [{"text": "ok"}]}},
                "usage": {"inputTokens": 3, "outputTokens": 1}})

    monkeypatch.setattr(httpx, "Client", FakeClient)
    reply = _model("AKIAIOSFODNN7EXAMPLE:topsecret").invoke([HumanMessage(content="hi")])
    assert reply.content == "ok"
    auth = seen["headers"]["Authorization"]
    assert auth.startswith("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/")
    assert "/us-east-1/bedrock/aws4_request" in auth and "topsecret" not in auth
    assert "X-Amz-Date" in seen["headers"]
    assert seen["url"].endswith("/model/anthropic.claude-3-haiku-20240307-v1%3A0/converse")
    # The signed body is exactly the body sent.
    assert json.loads(seen["content"])["messages"][0]["content"][0]["text"] == "hi"

    reply = _model("bearer-key-123", base="https://gw.example.com").invoke([HumanMessage(content="hi")])
    assert seen["headers"]["Authorization"] == "Bearer bearer-key-123"


def test_sigv4_needs_an_aws_host():
    with pytest.raises(BedrockGatewayError, match="bedrock-runtime"):
        _model("AKIAIOSFODNN7EXAMPLE:topsecret", base="https://gw.example.com")._headers(b"{}")


def test_model_list_is_signed_against_control_plane(monkeypatch):
    from app.services.agent import llm_profiles

    monkeypatch.setattr(llm_profiles, "check_base_url", lambda url, **kw: url.rstrip("/"))
    calls = []

    def http_get(url, headers):
        calls.append((url, headers))
        return {"modelSummaries": [{"modelId": "anthropic.claude-3-haiku-20240307-v1:0"}]}

    profile = SimpleNamespace(provider_format="bedrock_gateway",
                              base_url="https://bedrock-runtime.us-east-1.amazonaws.com",
                              get_api_key=lambda: "AKIAIOSFODNN7EXAMPLE:topsecret",
                              get_extra_headers=lambda: {})
    assert llm_profiles.list_models(profile, http_get=http_get) == ["anthropic.claude-3-haiku-20240307-v1:0"]
    url, headers = calls[0]
    assert url == "https://bedrock.us-east-1.amazonaws.com/foundation-models"
    assert "/us-east-1/bedrock/aws4_request" in headers["Authorization"]
    # OpenAI-wire listing still sends the bearer key.
    calls.clear()
    profile = SimpleNamespace(provider_format="openai_compatible", base_url="https://api.example.com/v1",
                              get_api_key=lambda: "sk-1", get_extra_headers=lambda: {})
    llm_profiles.list_models(profile, http_get=lambda u, h: calls.append((u, h)) or {"data": []})
    assert calls[0][1]["Authorization"] == "Bearer sk-1"
