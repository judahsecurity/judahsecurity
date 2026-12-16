"""Chat model for Bedrock Converse: bearer gateway or native SigV4.

Works against any endpoint that accepts the Bedrock Runtime Converse request
shape at ``POST {base_url}/model/{model_id}/converse``. Two auth modes, chosen
by the profile's API key:

- a bearer token (an internal LLM gateway in front of Bedrock, or Bedrock
  Runtime with a Bedrock API key) -> ``Authorization: Bearer <key>``;
- AWS credentials written ``ACCESS_KEY_ID:SECRET_ACCESS_KEY`` or
  ``ACCESS_KEY_ID:SECRET_ACCESS_KEY:SESSION_TOKEN`` (the access key id starts
  with ``AKIA`` / ``ASIA``) -> the request is signed with AWS Signature V4
  (service ``bedrock``) using botocore's signer. The region comes from the
  base URL host (``bedrock-runtime.<region>.amazonaws.com``, FIPS and VPC
  endpoint hosts included).

Supports text, system prompts, tool binding (OpenAI-format tool dicts are
converted to ``toolSpec``), tool calls and tool results, and usage including
prompt-cache read/write counts.

An optional ``proxy`` (the org's LLM egress proxy, P49) is set on the httpx
transport. botocore is only used to sign requests, never to send them, so
it needs no proxy setting of its own.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, NamedTuple, Optional, Sequence
from urllib.parse import quote, urlsplit

from langchain_core.callbacks import AsyncCallbackManagerForLLMRun, CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import (
    AIMessage,
    BaseMessage,
    SystemMessage,
    ToolMessage,
)
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import ConfigDict, Field, SecretStr


class BedrockGatewayError(RuntimeError):
    """A gateway failure. The message carries only the HTTP status, an error
    class name and a code-chosen category, never text from the response body
    (a gateway or proxy can echo prompts, keys or target data there)."""

    def __init__(self, status_code: int, message: str, error_class: str = ""):
        super().__init__(f"Bedrock gateway HTTP {status_code}: {message}")
        self.status_code = status_code
        self.error_class = error_class


_ERROR_CLASS = re.compile(r"^[A-Za-z][A-Za-z0-9_.]{0,63}$")
# Category phrases are fixed strings llm_errors.classify_llm_error knows; the
# body is only searched for them, never copied.
_BODY_CATEGORIES = (
    (("input is too long", "too many tokens", "context window", "maximum context length",
      "prompt is too long"), "context_length_exceeded"),
    (("quota", "out of credits", "resource_exhausted"), "insufficient_quota"),
    (("billing", "payment required"), "billing"),
    (("security token", "unauthorized", "invalid api key", "not authorized",
      "accessdenied", "access denied"), "unauthorized"),
    (("throttl", "too many requests", "rate limit", "rate exceeded"), "rate_limit"),
    (("overloaded", "capacity", "service unavailable", "temporarily unavailable"), "overloaded"),
    (("timed out", "timeout"), "timeout"),
)


def _error_class(resp: Any) -> str:
    """The provider's error type name (``ThrottlingException``), if it is one."""
    candidates = []
    try:
        candidates.append(str(resp.headers.get("x-amzn-ErrorType") or ""))
    except Exception:
        pass
    try:
        data = resp.json()
    except Exception:
        data = None
    if isinstance(data, dict):
        for key in ("__type", "type", "code"):
            if data.get(key):
                candidates.append(str(data[key]))
        err = data.get("error")
        if isinstance(err, dict):
            for key in ("type", "code"):
                if err.get(key):
                    candidates.append(str(err[key]))
    for raw in candidates:
        name = raw.split(":", 1)[0].split("#")[-1].strip()
        if _ERROR_CLASS.match(name):
            return name
    return ""


def _body_category(resp: Any) -> str:
    try:
        text = str(resp.text or "")[:20000].lower()
    except Exception:
        return ""
    for markers, category in _BODY_CATEGORIES:
        if any(m in text for m in markers):
            return category
    return ""


def gateway_error(resp: Any) -> BedrockGatewayError:
    """Status, error class and category only; the body text is not kept."""
    status = int(getattr(resp, "status_code", 0) or 0)
    error_class = _error_class(resp)
    category = _body_category(resp)
    detail = ", ".join(x for x in (error_class or "error", category) if x)
    return BedrockGatewayError(status, detail, error_class)


class AwsCredentials(NamedTuple):
    access_key: str
    secret_key: str
    session_token: Optional[str] = None


_AWS_KEY = re.compile(r"^((?:AKIA|ASIA)[A-Z0-9]{16}):([^:\s]+)(?::(\S+))?$")
_REGION_HOST = re.compile(
    r"(?:^|\.)bedrock(?:-runtime)?(?:-fips)?\.([a-z]{2}(?:-[a-z]+)+-\d)\.(?:vpce\.)?amazonaws\.com(?:\.cn)?$")


def parse_aws_credentials(key: Optional[str]) -> Optional[AwsCredentials]:
    """AWS credentials from ``AKID:SECRET[:TOKEN]``, else None (bearer key)."""
    match = _AWS_KEY.match((key or "").strip())
    if not match:
        return None
    return AwsCredentials(match.group(1), match.group(2), match.group(3) or None)


def region_from_url(url: str) -> Optional[str]:
    host = (urlsplit(url or "").hostname or "").lower()
    match = _REGION_HOST.search(host)
    return match.group(1) if match else None


def sigv4_headers(method: str, url: str, headers: Dict[str, str], body: bytes,
                  credentials: AwsCredentials, region: str, service: str = "bedrock",
                  now: Optional[datetime] = None) -> Dict[str, str]:
    """Return ``headers`` plus SigV4 auth headers (botocore signer).

    ``now`` pins the signing time (tests use AWS's published vectors).
    """
    from botocore.auth import SIGV4_TIMESTAMP, SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    creds = Credentials(credentials.access_key, credentials.secret_key, credentials.session_token)
    request = AWSRequest(method=method, url=url, data=body or b"", headers=dict(headers))
    signer = SigV4Auth(creds, service, region)
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    # Same steps as SigV4Auth.add_auth with an explicit timestamp, so the
    # signature does not depend on botocore's clock helper.
    request.context["timestamp"] = stamp.strftime(SIGV4_TIMESTAMP)
    signer._modify_request_before_signing(request)
    canonical = signer.canonical_request(request)
    signature = signer.signature(signer.string_to_sign(request, canonical), request)
    signer._inject_signature_to_request(request, signature)
    return {str(k): str(v) for k, v in request.headers.items()}


def _text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict) and part.get("type") == "text":
                parts.append(str(part.get("text") or ""))
        return "\n\n".join(p for p in parts if p)
    return str(content or "")


def to_converse_messages(messages: Sequence[BaseMessage]) -> tuple[list, list]:
    """LangChain messages -> (system blocks, converse messages).

    Consecutive same-role turns are merged because Converse requires the
    conversation to alternate user/assistant.
    """
    system: list = []
    out: list = []

    def push(role: str, blocks: list) -> None:
        if not blocks:
            return
        if out and out[-1]["role"] == role:
            out[-1]["content"].extend(blocks)
        else:
            out.append({"role": role, "content": list(blocks)})

    for msg in messages:
        if isinstance(msg, SystemMessage):
            text = _text_of(msg.content)
            if text:
                system.append({"text": text})
        elif isinstance(msg, ToolMessage):
            push("user", [{"toolResult": {
                "toolUseId": msg.tool_call_id,
                "content": [{"text": _text_of(msg.content) or "(empty)"}],
                "status": "error" if getattr(msg, "status", "") == "error" else "success",
            }}])
        elif isinstance(msg, AIMessage):
            blocks = []
            text = _text_of(msg.content)
            if text:
                blocks.append({"text": text})
            for call in msg.tool_calls or []:
                blocks.append({"toolUse": {"toolUseId": call.get("id") or call.get("name"),
                                           "name": call.get("name"),
                                           "input": call.get("args") or {}}})
            push("assistant", blocks or [{"text": "(empty)"}])
        else:
            text = _text_of(msg.content)
            push("user", [{"text": text or "(empty)"}])
    # A text turn (a compaction summary, an operator note) sitting between an
    # assistant tool call and its result merges into [text, toolResult], which
    # Converse rejects: tool results must lead the next user turn. Keep every
    # toolResult block first, in order (h1, idea from ARTEX 17c136ee).
    for message in out:
        if message["role"] == "user":
            blocks = message["content"]
            results = [b for b in blocks if "toolResult" in b]
            if results and results != blocks[:len(results)]:
                message["content"] = results + [b for b in blocks if "toolResult" not in b]
    if out and out[0]["role"] != "user":
        out.insert(0, {"role": "user", "content": [{"text": "(continue)"}]})
    return system, out


def to_tool_config(tools: Optional[list], tool_choice: Any = None) -> Optional[dict]:
    if not tools:
        return None
    specs = []
    for tool in tools:
        fn = tool.get("function", tool) if isinstance(tool, dict) else {}
        name = fn.get("name")
        if not name:
            continue
        specs.append({"toolSpec": {
            "name": name,
            "description": fn.get("description") or name,
            "inputSchema": {"json": fn.get("parameters") or {"type": "object", "properties": {}}},
        }})
    if not specs:
        return None
    config: dict = {"tools": specs}
    if isinstance(tool_choice, dict):
        name = (tool_choice.get("function") or {}).get("name") or tool_choice.get("name")
        if name:
            config["toolChoice"] = {"tool": {"name": name}}
    elif tool_choice in ("any", "required"):
        config["toolChoice"] = {"any": {}}
    elif isinstance(tool_choice, str) and tool_choice not in ("auto", "none", ""):
        config["toolChoice"] = {"tool": {"name": tool_choice}}
    return config


def from_converse_response(data: dict) -> AIMessage:
    message = ((data or {}).get("output") or {}).get("message") or {}
    texts, calls = [], []
    for block in message.get("content") or []:
        if "text" in block:
            texts.append(str(block["text"]))
        elif "toolUse" in block:
            use = block["toolUse"] or {}
            calls.append({"name": use.get("name"), "args": use.get("input") or {},
                          "id": use.get("toolUseId"), "type": "tool_call"})
    usage = (data or {}).get("usage") or {}
    inp = int(usage.get("inputTokens") or 0)
    read = int(usage.get("cacheReadInputTokens") or 0)
    write = int(usage.get("cacheWriteInputTokens") or 0)
    out = int(usage.get("outputTokens") or 0)
    # Converse reports cache tokens separately; fold them into input_tokens so
    # the usage shape matches Anthropic/OpenAI (cache is a subset of input).
    total_in = inp + read + write
    meta = {"input_tokens": total_in, "output_tokens": out, "total_tokens": total_in + out,
            "input_token_details": {"cache_read": read, "cache_creation": write}}
    return AIMessage(content="\n".join(texts), tool_calls=calls, usage_metadata=meta,
                     response_metadata={"stop_reason": data.get("stopReason")})


class BedrockGatewayChatModel(BaseChatModel):
    model: str
    base_url: str
    api_key: Optional[SecretStr] = None
    headers: dict = Field(default_factory=dict)
    temperature: Optional[float] = 0
    max_tokens: Optional[int] = None
    timeout: Optional[float] = 120
    max_retries: int = 2
    # Egress proxy URL (P49); None = direct. Never logged (may hold credentials).
    proxy: Optional[SecretStr] = None
    # Connect-time pinning (pinned_transport.Pinner) for a guarded base URL;
    # unused with a proxy (the proxy resolves the name).
    pinner: Any = Field(default=None, exclude=True)

    model_config = ConfigDict(arbitrary_types_allowed=True)

    @property
    def _llm_type(self) -> str:
        return "bedrock-gateway"

    def bind_tools(self, tools: Sequence[Any], *, tool_choice: Any = None, **kwargs: Any):
        from langchain_core.utils.function_calling import convert_to_openai_tool

        formatted = [convert_to_openai_tool(t) for t in tools]
        return self.bind(tools=formatted, tool_choice=tool_choice, **kwargs)

    def _url(self) -> str:
        return f"{self.base_url.rstrip('/')}/model/{quote(self.model, safe='')}/converse"

    def _headers(self, body: bytes = b"") -> dict:
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   **{str(k): str(v) for k, v in (self.headers or {}).items()}}
        secret = self.api_key.get_secret_value() if self.api_key is not None else ""
        aws = parse_aws_credentials(secret)
        if aws is not None:
            region = region_from_url(self.base_url)
            if not region:
                raise BedrockGatewayError(
                    400, "SigV4 credentials need a bedrock-runtime.<region>.amazonaws.com base URL")
            headers.pop("Authorization", None)
            return sigv4_headers("POST", self._url(), headers, body, aws, region)
        if secret:
            headers["Authorization"] = f"Bearer {secret}"
        return headers

    def _proxy_kwargs(self) -> dict:
        proxy = self.proxy.get_secret_value() if self.proxy is not None else ""
        return {"proxy": proxy} if proxy else {}

    def _transport(self, *, asynchronous: bool):
        import httpx

        retries = max(0, int(self.max_retries))
        proxy = self._proxy_kwargs()
        if self.pinner is not None and not proxy:
            from app.services.pinned_transport import pinned_transport

            return pinned_transport(self.pinner, asynchronous=asynchronous, retries=retries)
        cls = httpx.AsyncHTTPTransport if asynchronous else httpx.HTTPTransport
        if proxy:
            # httpx transports take an ``httpx.Proxy`` (a plain URL string
            # raises AttributeError on httpx < 0.26).
            return cls(retries=retries, proxy=httpx.Proxy(proxy["proxy"]))
        return cls(retries=retries)

    def _payload(self, messages: List[BaseMessage], stop: Optional[List[str]], **kwargs: Any) -> dict:
        system, converse = to_converse_messages(messages)
        body: dict = {"messages": converse}
        if system:
            body["system"] = system
        inference: dict = {}
        if self.max_tokens:
            inference["maxTokens"] = int(self.max_tokens)
        if self.temperature is not None:
            inference["temperature"] = float(self.temperature)
        if stop:
            inference["stopSequences"] = list(stop)
        if inference:
            body["inferenceConfig"] = inference
        tool_config = to_tool_config(kwargs.get("tools"), kwargs.get("tool_choice"))
        if tool_config:
            body["toolConfig"] = tool_config
        return body

    @staticmethod
    def _parse(resp: Any) -> ChatResult:
        if resp.status_code >= 400:
            raise gateway_error(resp)
        message = from_converse_response(resp.json())
        return ChatResult(generations=[ChatGeneration(message=message)])

    def _generate(self, messages: List[BaseMessage], stop: Optional[List[str]] = None,
                  run_manager: Optional[CallbackManagerForLLMRun] = None, **kwargs: Any) -> ChatResult:
        import httpx

        body = json.dumps(self._payload(messages, stop, **kwargs)).encode()
        transport = self._transport(asynchronous=False)
        with httpx.Client(timeout=self.timeout, follow_redirects=False, transport=transport) as client:
            resp = client.post(self._url(), headers=self._headers(body), content=body)
        return self._parse(resp)

    async def _agenerate(self, messages: List[BaseMessage], stop: Optional[List[str]] = None,
                         run_manager: Optional[AsyncCallbackManagerForLLMRun] = None,
                         **kwargs: Any) -> ChatResult:
        import httpx

        body = json.dumps(self._payload(messages, stop, **kwargs)).encode()
        transport = self._transport(asynchronous=True)
        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False,
                                     transport=transport) as client:
            resp = await client.post(self._url(), headers=self._headers(body), content=body)
        return self._parse(resp)


__all__ = ["BedrockGatewayChatModel", "BedrockGatewayError", "gateway_error", "to_converse_messages",
           "to_tool_config", "from_converse_response", "AwsCredentials",
           "parse_aws_credentials", "region_from_url", "sigv4_headers"]
