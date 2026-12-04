"""Amazon Bedrock provider (e.g. Amazon Ergo) in the provider-agnostic LLM factory."""

import pytest

from app.models.api_config import KEYLESS_LLM_PROVIDERS, LLM_PROVIDERS, ExternalService
from app.services.agent.llm_factory import build_chat_model, parse_model_spec

langchain_aws = pytest.importorskip("langchain_aws")


def test_bedrock_is_a_keyless_llm_provider():
    assert ExternalService.BEDROCK in LLM_PROVIDERS
    # IAM credential chain, never a stored key.
    assert ExternalService.BEDROCK in KEYLESS_LLM_PROVIDERS


def test_parse_bedrock_inference_profile_spec():
    assert parse_model_spec("bedrock:us.amazon.ergo-1.0") == ("bedrock", "us.amazon.ergo-1.0")
    assert parse_model_spec("bedrock:") == ("bedrock", "us.amazon.ergo-1.0")


def test_build_bedrock_model_ignores_api_key(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "BEDROCK_REGION", "us-west-2", raising=False)
    llm = build_chat_model(
        "bedrock", "us.amazon.ergo-1.0", "ollama",  # router's dummy keyless key
        max_tokens=1024, use_cache=False,
    )
    assert isinstance(llm, langchain_aws.ChatBedrockConverse)
    assert llm.model_id == "us.amazon.ergo-1.0"
    assert llm.region_name == "us-west-2"
    assert llm.max_tokens == 1024


def test_global_default_spec_honours_bedrock(monkeypatch):
    from app.core.config import settings
    from app.services.agent import model_router

    monkeypatch.setattr(settings, "AI_PROVIDER", "bedrock", raising=False)
    monkeypatch.setattr(settings, "BEDROCK_MODEL", "us.amazon.ergo-1.0", raising=False)
    assert model_router.global_runtime_model_spec() == ("bedrock", "us.amazon.ergo-1.0")
