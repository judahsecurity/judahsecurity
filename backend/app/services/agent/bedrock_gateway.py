"""Chat model for Bedrock behind a bearer-token gateway (Converse-style JSON).

Works against any endpoint that accepts the Bedrock Runtime Converse request
shape at ``POST {base_url}/model/{model_id}/converse`` with
``Authorization: Bearer <key>``: an internal LLM gateway in front of Bedrock,
or Bedrock Runtime itself with a Bedrock API key. No SigV4 signing is done.

Supports text, system prompts, tool binding (OpenAI-format tool dicts are
converted to ``toolSpec``), tool calls and tool results, and usage including
prompt-cache read/write counts.
"""

from __future__ import annotations

import json
from typing import Any, List, Optional, Sequence
from urllib.parse import quote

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
    def __init__(self, status_code: int, message: str):
        super().__init__(f"Bedrock gateway HTTP {status_code}: {message}")
        self.status_code = status_code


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

    def _headers(self) -> dict:
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   **{str(k): str(v) for k, v in (self.headers or {}).items()}}
        if self.api_key is not None and self.api_key.get_secret_value():
            headers["Authorization"] = f"Bearer {self.api_key.get_secret_value()}"
        return headers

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
            try:
                detail = resp.json().get("message") or resp.text
            except Exception:
                detail = resp.text
            raise BedrockGatewayError(resp.status_code, str(detail)[:300])
        message = from_converse_response(resp.json())
        return ChatResult(generations=[ChatGeneration(message=message)])

    def _generate(self, messages: List[BaseMessage], stop: Optional[List[str]] = None,
                  run_manager: Optional[CallbackManagerForLLMRun] = None, **kwargs: Any) -> ChatResult:
        import httpx

        transport = httpx.HTTPTransport(retries=max(0, int(self.max_retries)))
        with httpx.Client(timeout=self.timeout, follow_redirects=False, transport=transport) as client:
            resp = client.post(self._url(), headers=self._headers(),
                               content=json.dumps(self._payload(messages, stop, **kwargs)))
        return self._parse(resp)

    async def _agenerate(self, messages: List[BaseMessage], stop: Optional[List[str]] = None,
                         run_manager: Optional[AsyncCallbackManagerForLLMRun] = None,
                         **kwargs: Any) -> ChatResult:
        import httpx

        transport = httpx.AsyncHTTPTransport(retries=max(0, int(self.max_retries)))
        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False,
                                     transport=transport) as client:
            resp = await client.post(self._url(), headers=self._headers(),
                                     content=json.dumps(self._payload(messages, stop, **kwargs)))
        return self._parse(resp)


__all__ = ["BedrockGatewayChatModel", "BedrockGatewayError", "to_converse_messages",
           "to_tool_config", "from_converse_response"]
