"""gRPC testing: reflection or uploaded descriptors, unary and streaming calls, cross-identity comparison.

Two transports, one code path:

* ``grpc`` (native HTTP/2, needs ``grpcio``): ``grpc.aio`` channel to
  ``host:port`` (TLS for ``https://`` targets, plaintext for ``http://``),
  through ``AEGIS_ASSESSMENT_PROXY_URL`` via the ``grpc.http_proxy`` channel
  option (the environment proxy is disabled), trusting
  ``AEGIS_ASSESSMENT_CA_BUNDLE``. Each call takes one request-budget unit and
  an egress-governor slot (each further request message on a client/bidi
  stream one more budget unit) and is recorded as an ``http_exchange`` (``POST
  /pkg.Service/Method``, ``protocol: grpc``; ``status`` is the HTTP equivalent
  of the gRPC status code, ``grpc_status`` keeps the original). Unary,
  server-streaming, client-streaming and bidirectional calls are supported,
  bounded by ``MAX_STREAM_SEND`` request messages, ``MAX_STREAM_RECEIVE``
  responses, ``MAX_STREAM_SECONDS`` and ``MAX_STREAM_BYTES``.
* ``grpc-web`` (``application/grpc-web-text`` over HTTP/1.1): sent through
  ``ASMToolsManager._http_exchange`` like any other probe, so Envoy /
  grpcwebproxy / Connect front-ends are testable without ``grpcio``. gRPC-Web
  has no client streaming, so it carries unary and server-streaming calls only.

Descriptors come from server reflection (``grpc.reflection.v1`` then
``v1alpha``) or, for services without reflection, from an operator-uploaded
``proto`` session artifact: a compiled FileDescriptorSet (needs only
``protobuf``), or ``.proto`` source / a ZIP of it, compiled with grpcio-tools'
``protoc`` when that optional package is importable. Messages are built and
read with ``protobuf``'s JSON mapping. Every call is a POST, so the operator
write rules apply to reflection and method calls alike.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

from app.services.agent.protocol_common import (
    check_scope, compare_identities, compare_owner_data, identity_material, meter_extra, metered, preview,
    proxy_ready, record_exchange, record_proof, value_set, verification_headers,
)
from app.services.agent.session_runtime import SessionValue

REFLECTION_SERVICES = ("grpc.reflection.v1.ServerReflection", "grpc.reflection.v1alpha.ServerReflection")
MAX_SERVICES = 30
MAX_DEPENDENCY_LOOKUPS = 15
CALL_TIMEOUT = 15.0
# Streaming caps: request messages sent per call, responses collected, seconds, bytes.
MAX_STREAM_SEND = 25
MAX_STREAM_RECEIVE = 50
MAX_STREAM_SECONDS = 30.0
MAX_STREAM_BYTES = 4 * 1024 * 1024
STATUS_NAMES = ("OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND",
                "ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION",
                "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS",
                "UNAUTHENTICATED")
# https://github.com/googleapis/googleapis/blob/master/google/rpc/code.proto
HTTP_FOR_STATUS = {"OK": 200, "CANCELLED": 499, "UNKNOWN": 500, "INVALID_ARGUMENT": 400,
                   "DEADLINE_EXCEEDED": 504, "NOT_FOUND": 404, "ALREADY_EXISTS": 409,
                   "PERMISSION_DENIED": 403, "RESOURCE_EXHAUSTED": 429, "FAILED_PRECONDITION": 400,
                   "ABORTED": 409, "OUT_OF_RANGE": 400, "UNIMPLEMENTED": 501, "INTERNAL": 500,
                   "UNAVAILABLE": 503, "DATA_LOSS": 500, "UNAUTHENTICATED": 401}
STATUS_FOR_HTTP = {400: "INTERNAL", 401: "UNAUTHENTICATED", 403: "PERMISSION_DENIED",
                   404: "UNIMPLEMENTED", 429: "UNAVAILABLE", 502: "UNAVAILABLE",
                   503: "UNAVAILABLE", 504: "UNAVAILABLE"}
_METADATA_KEY = re.compile(r"^[0-9a-z_.\-]+$")
_RESERVED_METADATA = {"host", "content-length", "content-type", "te", "connection", "upgrade",
                      "transfer-encoding", "user-agent", "grpc-timeout", "grpc-encoding"}
_CREDENTIAL_METADATA = {"authorization", "cookie", "proxy-authorization"}


def grpc_available() -> bool:
    try:
        import grpc  # noqa: F401
    except ImportError:
        return False
    return True


def _protobuf():
    try:
        from google.protobuf import descriptor_pb2, descriptor_pool, json_format
        from google.protobuf.message_factory import GetMessageClass
        from grpc_reflection.v1alpha import reflection_pb2
    except ImportError as exc:  # pragma: no cover - dependency missing
        raise RuntimeError("gRPC testing needs protobuf and grpcio-reflection "
                           "(backend/requirements.txt)") from exc
    return descriptor_pb2, descriptor_pool, json_format, GetMessageClass, reflection_pb2


# ---------------------------------------------------------------------------
# Framing and descriptors (pure)
# ---------------------------------------------------------------------------

def grpc_web_frame(payload: bytes, flag: int = 0) -> bytes:
    return bytes([flag]) + len(payload).to_bytes(4, "big") + payload


def grpc_web_decode(text: str) -> tuple[list[bytes], dict]:
    """Messages and trailers from a grpc-web-text body (possibly several base64 chunks)."""
    raw = b"".join(base64.b64decode(chunk + "=" * (-len(chunk) % 4))
                   for chunk in re.findall(r"[A-Za-z0-9+/]+={0,2}", re.sub(r"\s", "", text or "")))
    messages, trailers, offset = [], {}, 0
    while offset + 5 <= len(raw):
        flag, length = raw[offset], int.from_bytes(raw[offset + 1:offset + 5], "big")
        payload = raw[offset + 5:offset + 5 + length]
        offset += 5 + length
        if flag & 0x80:
            for line in payload.decode("utf-8", "replace").split("\r\n"):
                if ":" in line:
                    key, value = line.split(":", 1)
                    trailers[key.strip().lower()] = value.strip()
        else:
            messages.append(payload)
    return messages, trailers


def build_pool(files: dict):
    """DescriptorPool from serialized FileDescriptorProtos, adding dependencies first."""
    descriptor_pb2, descriptor_pool, *_ = _protobuf()
    pool = descriptor_pool.DescriptorPool()
    protos = {name: descriptor_pb2.FileDescriptorProto.FromString(data) for name, data in files.items()}
    default = descriptor_pool.Default()
    added: set[str] = set()

    def add(name: str, trail: tuple = ()) -> None:
        if name in added or name in trail:
            return
        proto = protos.get(name)
        if proto is None:
            try:
                found = default.FindFileByName(name)
            except KeyError:
                return
            proto = descriptor_pb2.FileDescriptorProto()
            found.CopyToProto(proto)
        for dependency in proto.dependency:
            add(dependency, trail + (name,))
        pool.Add(proto)
        added.add(name)

    for name in protos:
        add(name)
    return pool


def _repeated(field) -> bool:
    value = getattr(field, "is_repeated", None)
    if value is not None:
        return bool(value() if callable(value) else value)
    return field.label == field.LABEL_REPEATED


def message_template(descriptor, depth: int = 0) -> dict:
    out = {}
    for field in descriptor.fields:
        if field.message_type is not None:
            if field.message_type.GetOptions().map_entry:
                out[field.json_name] = {}
                continue
            full = field.message_type.full_name
            if full == "google.protobuf.Timestamp":
                value = "1970-01-01T00:00:00Z"
            elif full.startswith("google.protobuf.") or depth >= 2:
                continue
            else:
                value = message_template(field.message_type, depth + 1)
        elif field.enum_type is not None:
            value = field.enum_type.values[0].name if field.enum_type.values else 0
        elif field.type == field.TYPE_STRING:
            value = "aegis"
        elif field.type == field.TYPE_BYTES:
            value = ""
        elif field.type == field.TYPE_BOOL:
            value = False
        elif field.type in (field.TYPE_FLOAT, field.TYPE_DOUBLE):
            value = 0.0
        else:
            value = 0
        out[field.json_name] = [value] if _repeated(field) else value
    return out


def split_method(method: str) -> tuple[str, str]:
    text = str(method or "").strip().lstrip("/")
    if "/" in text:
        service, name = text.rsplit("/", 1)
    elif "." in text:
        service, name = text.rsplit(".", 1)
    else:
        raise ValueError("method must look like package.Service/Method")
    return service, name


def _target_parts(target: str) -> tuple[str, str]:
    """(scheme://host:port base used for scope and evidence, grpc-web path prefix)."""
    parts = urlsplit(str(target or "").strip())
    scheme = {"grpc": "http", "grpcs": "https"}.get(parts.scheme, parts.scheme)
    if scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("target must be http(s)://host:port (or grpc[s]://host:port)")
    base = urlunsplit((scheme, parts.netloc, "", "", ""))
    return base, parts.path.rstrip("/")


# ---------------------------------------------------------------------------
# Descriptors from an operator artifact (no reflection)
# ---------------------------------------------------------------------------

PROTOC_MISSING = ("Compiling .proto source needs grpcio-tools, which is not installed. Upload a compiled "
                  "FileDescriptorSet instead: protoc --include_imports --descriptor_set_out=x.pb your.proto "
                  "(kind=proto).")
MAX_ARCHIVE_MEMBERS = 200
MAX_ARCHIVE_BYTES = 16 * 1024 * 1024
_PROTO_TEXT = re.compile(rb"(?m)^\s*(syntax|package|import|message|service|enum|option)\b")


def files_from_descriptor_set(data: bytes) -> dict:
    """{file name: serialized FileDescriptorProto} from a FileDescriptorSet; ValueError if it is not one."""
    from google.protobuf import descriptor_pb2
    from google.protobuf.message import DecodeError

    try:
        fds = descriptor_pb2.FileDescriptorSet.FromString(data)
    except (DecodeError, ValueError) as exc:
        raise ValueError("not a FileDescriptorSet") from exc
    files = {f.name: f.SerializeToString() for f in fds.file}
    if not files or any(not name or not name.endswith(".proto") for name in files):
        raise ValueError("not a FileDescriptorSet")
    return files


def _safe_member(name: str) -> Optional[str]:
    clean = str(name or "").replace("\\", "/")
    parts = [p for p in clean.split("/") if p not in ("", ".")]
    if clean.startswith("/") or not parts or ".." in parts or ":" in parts[0]:
        return None
    return "/".join(parts)


def compile_proto_sources(sources: dict) -> dict:
    """protoc (grpcio-tools, if importable) over {relative path: .proto bytes} -> descriptor files."""
    try:
        from grpc_tools import protoc
    except ImportError as exc:
        raise ValueError(PROTOC_MISSING) from exc
    import importlib.resources
    import os
    import tempfile

    with tempfile.TemporaryDirectory(prefix="aegis_proto_") as tmp:
        src = os.path.join(tmp, "src")
        for name, data in sources.items():
            path = os.path.join(src, *name.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as handle:
                handle.write(data)
        out = os.path.join(tmp, "set.pb")
        include = str(importlib.resources.files("grpc_tools") / "_proto")
        code = protoc.main(["grpc_tools.protoc", f"-I{src}", f"-I{include}", "--include_imports",
                            f"--descriptor_set_out={out}", *sorted(sources)])
        if code != 0 or not os.path.exists(out):
            raise ValueError(f"protoc could not compile the uploaded .proto files (exit {code}); upload a "
                             "FileDescriptorSet built with protoc --include_imports --descriptor_set_out=x.pb")
        with open(out, "rb") as handle:
            return files_from_descriptor_set(handle.read())


def descriptor_files_from_upload(data: bytes, filename: str = "") -> tuple[dict, str]:
    """(descriptor files, format) from a FileDescriptorSet, a .proto file or a ZIP of either."""
    import io
    import zipfile

    name = str(filename or "").lower()
    if data[:4] == b"PK\x03\x04":
        sources, files = {}, {}
        total = 0
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = [m for m in archive.infolist() if not m.is_dir()]
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise ValueError(f"archive has more than {MAX_ARCHIVE_MEMBERS} files")
            for member in members:
                path = _safe_member(member.filename)
                lowered = (path or "").lower()
                if path is None or not lowered.endswith((".proto", ".pb", ".protoset", ".desc", ".binpb")):
                    continue
                total += member.file_size
                if total > MAX_ARCHIVE_BYTES:
                    raise ValueError("archive expands beyond the descriptor size limit")
                content = archive.read(member)[:MAX_ARCHIVE_BYTES]
                if lowered.endswith(".proto"):
                    sources[path] = content
                else:
                    files.update(files_from_descriptor_set(content))
        if sources:
            files.update({k: v for k, v in compile_proto_sources(sources).items() if k not in files})
        if not files:
            raise ValueError("the archive holds no .proto files or FileDescriptorSets")
        return files, "zip"
    if not name.endswith(".proto"):
        try:
            return files_from_descriptor_set(data), "descriptor_set"
        except ValueError:
            if name.endswith((".pb", ".protoset", ".desc", ".binpb")):
                raise ValueError("the upload is not a valid FileDescriptorSet") from None
    if b"\x00" in data[:4096] or not _PROTO_TEXT.search(data[:65536]):
        raise ValueError("upload a FileDescriptorSet (protoc --include_imports --descriptor_set_out=x.pb), "
                         "a .proto file or a ZIP of .proto files")
    return compile_proto_sources({_safe_member(filename or "") or "upload.proto": data}), "proto_source"


def services_in(files: dict) -> list:
    descriptor_pb2 = _protobuf()[0]
    names = []
    for data in files.values():
        proto = descriptor_pb2.FileDescriptorProto.FromString(data)
        names.extend(f"{proto.package}.{s.name}" if proto.package else s.name for s in proto.service)
    return sorted(set(names))


def method_mode(descriptor) -> str:
    if descriptor.client_streaming and descriptor.server_streaming:
        return "bidi_streaming"
    if descriptor.client_streaming:
        return "client_streaming"
    if descriptor.server_streaming:
        return "server_streaming"
    return "unary"


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

class GrpcAssessment:
    _grpc_catalogs = SessionValue(dict)
    _grpc_descriptor_sets = SessionValue(dict)

    def _grpc_metadata(self, identity: str, http_url: str, metadata: Optional[dict]) -> tuple[list, dict]:
        id_headers, cookie, info = identity_material(self, identity, http_url)
        extra = {str(k).lower(): str(v) for k, v in (metadata or {}).items()}
        if any(k in _CREDENTIAL_METADATA for k in extra):
            raise ValueError("Credentials come from the identity argument, not metadata")
        merged = {**extra, **{k.lower(): v for k, v in id_headers.items()},
                  **{k.lower(): v for k, v in verification_headers().items()}}
        if cookie:
            merged["cookie"] = cookie
        pairs = [(k, v) for k, v in merged.items()
                 if _METADATA_KEY.match(k) and k not in _RESERVED_METADATA and not k.startswith(":")]
        return pairs, info

    async def _grpc_native(self, base: str, path: str, payloads: list, metadata: list, mode: str,
                           max_responses: int = 1, max_seconds: float = CALL_TIMEOUT) -> dict:
        import asyncio

        import grpc

        from app.services.agent.assessment_proxy import assessment_ca_bundle, assessment_proxy_url

        parts = urlsplit(base)
        address = f"{parts.hostname}:{parts.port or (443 if parts.scheme == 'https' else 80)}"
        proxy = assessment_proxy_url()
        options = [("grpc.primary_user_agent", "Aegis-Assessment"),
                   ("grpc.max_receive_message_length", MAX_STREAM_BYTES)]
        options.append(("grpc.http_proxy", proxy) if proxy else ("grpc.enable_http_proxy", 0))
        if parts.scheme == "https":
            bundle = assessment_ca_bundle(proxy)
            roots = open(bundle, "rb").read() if isinstance(bundle, str) else None
            channel = grpc.aio.secure_channel(address, grpc.ssl_channel_credentials(roots), options=options)
        else:
            channel = grpc.aio.insecure_channel(address, options=options)
        result = {"grpc_status": "UNKNOWN", "details": "", "message": None, "messages": [],
                  "initial_metadata": {}, "trailing_metadata": {}, "truncated": False, "stop_reason": ""}
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max_seconds
        call = None
        try:
            if mode in ("unary", "client_streaming"):
                if mode == "unary":
                    call = channel.unary_unary(path)(payloads[0], metadata=metadata, timeout=max_seconds)
                else:
                    call = channel.stream_unary(path)(iter(payloads), metadata=metadata, timeout=max_seconds)
                result["messages"] = [await call]
                result["grpc_status"] = "OK"
            else:
                if mode == "server_streaming":
                    call = channel.unary_stream(path)(payloads[0], metadata=metadata,
                                                      timeout=max_seconds + 5)
                else:
                    call = channel.stream_stream(path)(iter(payloads), metadata=metadata,
                                                       timeout=max_seconds + 5)
                received = 0
                while True:
                    if len(result["messages"]) >= max_responses:
                        result["stop_reason"] = "max_messages"
                        break
                    if received >= MAX_STREAM_BYTES:
                        result["stop_reason"] = "max_bytes"
                        break
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        result["stop_reason"] = "max_seconds"
                        break
                    try:
                        item = await asyncio.wait_for(call.read(), remaining)
                    except asyncio.TimeoutError:
                        result["stop_reason"] = "max_seconds"
                        break
                    if item is grpc.aio.EOF:
                        break
                    result["messages"].append(item)
                    received += len(item)
                if result["stop_reason"]:
                    # Stopped by our caps: the stream itself was healthy so far.
                    result["truncated"] = True
                    call.cancel()
                    result["grpc_status"] = "OK" if result["messages"] else "DEADLINE_EXCEEDED"
                else:
                    result["grpc_status"] = (await call.code()).name
                    result["details"] = str(await call.details() or "")[:500]
            if not result["truncated"]:
                result["initial_metadata"] = {k: str(v) for k, v in (await call.initial_metadata() or ())}
                result["trailing_metadata"] = {k: str(v) for k, v in (await call.trailing_metadata() or ())}
        except grpc.aio.AioRpcError as exc:
            result["grpc_status"] = exc.code().name
            result["details"] = str(exc.details() or "")[:500]
            result["trailing_metadata"] = {k: str(v) for k, v in (exc.trailing_metadata() or ())}
        finally:
            await channel.close()
        result["message"] = result["messages"][0] if result["messages"] else None
        return result

    async def _grpc_web(self, base: str, prefix: str, path: str, payload: bytes, identity: str,
                        metadata: Optional[dict], hypothesis_id: str, max_responses: int = 1) -> dict:
        extra = {str(k): str(v) for k, v in (metadata or {}).items()}
        if any(k.lower() in _CREDENTIAL_METADATA for k in extra):
            raise ValueError("Credentials come from the identity argument, not metadata")
        headers = {**extra, "Content-Type": "application/grpc-web-text",
                   "Accept": "application/grpc-web-text", "X-Grpc-Web": "1",
                   "X-User-Agent": "grpc-web-aegis/1.0"}
        exchange = await self._http_exchange(
            "POST", base + prefix + path, headers=headers,
            body=base64.b64encode(grpc_web_frame(payload)).decode(),
            identity=None if identity == "legacy" else (identity or "anonymous"),
            use_auth_session=identity == "legacy", follow_redirects=False,
            hypothesis_id=hypothesis_id, map_traffic=False)
        status = int(exchange["response"]["status"])
        response_headers = {str(k).lower(): str(v) for k, v in exchange["response"]["headers"].items()}
        try:
            messages, trailers = grpc_web_decode(exchange.get("_body_text") or "")
        except ValueError:
            messages, trailers = [], {}
        code = trailers.get("grpc-status", response_headers.get("grpc-status"))
        if code is not None and str(code).isdigit() and int(code) < len(STATUS_NAMES):
            name = STATUS_NAMES[int(code)]
        else:
            name = "OK" if status == 200 and messages else STATUS_FOR_HTTP.get(status, "UNKNOWN")
        truncated = len(messages) > max_responses
        messages = messages[:max_responses]
        return {"grpc_status": name, "message": messages[0] if messages else None, "messages": messages,
                "details": trailers.get("grpc-message", response_headers.get("grpc-message", ""))[:500],
                "http_status": status, "evidence_id": exchange["evidence_id"],
                "trailing_metadata": trailers, "truncated": truncated,
                "stop_reason": "max_messages" if truncated else ""}

    async def _grpc_call(self, target: str, path: str, payloads: list, *, identity: str, transport: str,
                         metadata: Optional[dict] = None, hypothesis_id: str = "", mode: str = "unary",
                         max_responses: int = 1, max_seconds: float = CALL_TIMEOUT,
                         request_view: Any = None, decode=None) -> dict:
        base, prefix = _target_parts(target)
        http_url = check_scope(self, base + prefix + path, "POST")
        if not payloads or len(payloads) > MAX_STREAM_SEND:
            raise ValueError(f"Between 1 and {MAX_STREAM_SEND} request messages per call")
        if transport == "grpc-web":
            if mode in ("client_streaming", "bidi_streaming"):
                raise ValueError("gRPC-Web carries unary and server-streaming calls only; use transport='grpc' "
                                 "for client-streaming and bidirectional methods")
            result = await self._grpc_web(base, prefix, path, payloads[0], identity, metadata, hypothesis_id,
                                          max_responses)
        else:
            if not grpc_available():
                raise RuntimeError("Native gRPC needs grpcio; use transport='grpc-web' or install grpcio")
            pairs, info = self._grpc_metadata(identity, http_url, metadata)
            await proxy_ready(http_url)
            # One budget unit and governor slot for the call; each further request
            # message on a client/bidi stream costs one more budget unit.
            for _ in payloads[1:]:
                await meter_extra(http_url)
            async with metered(http_url) as outcome:
                result = await self._grpc_native(base, path, payloads, pairs, mode, max_responses, max_seconds)
                outcome["status"] = HTTP_FOR_STATUS.get(result["grpc_status"], 500)
            if decode and result["messages"]:
                decoded = [decode(m) for m in result["messages"]]
                body = decoded[0] if mode in ("unary", "client_streaming") else decoded
            else:
                body = result["details"] or ""
            result["http_status"] = HTTP_FOR_STATUS.get(result["grpc_status"], 500)
            result["evidence_id"] = record_exchange(
                self, protocol="grpc", http_url=http_url, method="POST",
                request_headers=dict(pairs) | {"content-type": "application/grpc"},
                request_body=request_view if request_view is not None else
                [base64.b64encode(p).decode() for p in payloads],
                status=result["http_status"], response_headers=result["trailing_metadata"],
                response_body=body, identity=info["identity"], hypothesis_id=hypothesis_id,
                success=result["grpc_status"] == "OK",
                extra={"grpc_status": result["grpc_status"], "grpc_details": result["details"],
                       "http_status_mapped_from_grpc": True, "call_type": mode,
                       "request_messages": len(payloads), "response_messages": len(result["messages"]),
                       "truncated": result["truncated"], "stop_reason": result["stop_reason"]})
        result["transport"] = transport
        return result

    async def _grpc_reflect(self, target: str, transport: str, identity: str, hypothesis_id: str,
                            max_services: int) -> dict:
        descriptor_pb2, descriptor_pool, _, _, reflection_pb2 = _protobuf()
        evidence: list[str] = []
        state = {"path": ""}

        async def ask(**request) -> Any:
            message = reflection_pb2.ServerReflectionRequest(**request)
            paths = [state["path"]] if state["path"] else [f"/{name}/ServerReflectionInfo"
                                                           for name in REFLECTION_SERVICES]
            last = None
            for path in paths:
                result = await self._grpc_call(
                    target, path, [message.SerializeToString()], identity=identity, transport=transport,
                    hypothesis_id=hypothesis_id, mode="bidi_streaming" if transport != "grpc-web"
                    else "server_streaming", request_view={"reflection": str(request)},
                    decode=lambda raw: {"reflection_response_bytes": len(raw)})
                evidence.append(result["evidence_id"])
                last = result
                if result["message"] is not None and result["grpc_status"] in ("OK", "CANCELLED"):
                    state["path"] = path
                    response = reflection_pb2.ServerReflectionResponse.FromString(result["message"])
                    if response.HasField("error_response"):
                        raise ValueError(f"Reflection error: {response.error_response.error_message[:200]}")
                    return response
            raise ValueError(f"Server reflection unavailable ({last['grpc_status']}: {last['details'][:200]})")

        listing = await ask(list_services="*")
        services = [s.name for s in listing.list_services_response.service]
        files: dict[str, bytes] = {}
        wanted = [s for s in services if not s.startswith("grpc.reflection.")][:max_services]
        for service in wanted:
            response = await ask(file_containing_symbol=service)
            for data in response.file_descriptor_response.file_descriptor_proto:
                files[descriptor_pb2.FileDescriptorProto.FromString(data).name] = data
        default = descriptor_pool.Default()
        for _ in range(MAX_DEPENDENCY_LOOKUPS):
            missing = set()
            for data in files.values():
                for dependency in descriptor_pb2.FileDescriptorProto.FromString(data).dependency:
                    if dependency in files:
                        continue
                    try:
                        default.FindFileByName(dependency)
                    except KeyError:
                        missing.add(dependency)
            if not missing:
                break
            response = await ask(file_by_filename=sorted(missing)[0])
            for data in response.file_descriptor_response.file_descriptor_proto:
                files[descriptor_pb2.FileDescriptorProto.FromString(data).name] = data
        return {"services": services, "files": files, "transport": transport, "evidence": evidence,
                "source": "reflection"}

    async def _grpc_artifact_catalog(self, artifact_id: str, transport: str) -> dict:
        """Descriptor catalog from an uploaded .proto / FileDescriptorSet artifact (no traffic)."""
        import asyncio

        from app.services.agent import session_artifacts

        org, session = session_artifacts.current_owner()
        try:
            path, meta = session_artifacts.resolve(org, session, artifact_id, "proto")
        except session_artifacts.ArtifactError as exc:
            raise ValueError(exc.detail) from exc
        cache_key = f"{meta['artifact_id']}:{meta.get('sha256', '')}"
        files = self._grpc_descriptor_sets.get(cache_key)
        if files is None:
            data = path.read_bytes()
            files, form = await asyncio.to_thread(descriptor_files_from_upload, data, meta.get("filename", ""))
            try:
                build_pool(files)
            except (TypeError, ValueError, KeyError) as exc:
                raise ValueError(f"The descriptors do not form a complete set ({str(exc)[:200]}); build it with "
                                 "protoc --include_imports") from exc
            self._grpc_descriptor_sets[cache_key] = files
            self._grpc_descriptor_sets[cache_key + ":format"] = form
        if transport in ("auto", "", None):
            transport = "grpc" if grpc_available() else "grpc-web"
        return {"services": services_in(files), "files": files, "transport": transport, "evidence": [],
                "source": "descriptor_artifact", "artifact_id": meta["artifact_id"],
                "format": self._grpc_descriptor_sets.get(cache_key + ":format", "")}

    @staticmethod
    def _grpc_service_rows(catalog: dict, pool) -> list:
        services = []
        for name in catalog["services"]:
            try:
                service = pool.FindServiceByName(name)
            except KeyError:
                services.append({"service": name, "methods": [], "note": "descriptor not returned"})
                continue
            services.append({"service": name, "methods": [{
                "method": f"{name}/{method.name}",
                "input_type": method.input_type.full_name, "output_type": method.output_type.full_name,
                "client_streaming": method.client_streaming, "server_streaming": method.server_streaming,
                "call_type": method_mode(method),
                "request_template": message_template(method.input_type),
            } for method in service.methods]})
        return services

    async def grpc_list_services(self, target: str, transport: str = "auto", identity: str = "anonymous",
                                 max_services: int = MAX_SERVICES, hypothesis_id: str = "",
                                 descriptor_artifact_id: str = "") -> str:
        """List services and methods by server reflection (or an uploaded descriptor set), with templates."""
        max_services = max(1, min(int(max_services or MAX_SERVICES), MAX_SERVICES))
        transports = {"auto": (["grpc", "grpc-web"] if grpc_available() else ["grpc-web"]),
                      "grpc": ["grpc"], "grpc-web": ["grpc-web"]}.get(transport)
        if transports is None:
            raise ValueError("transport must be auto, grpc or grpc-web")
        base, prefix = _target_parts(target)
        if descriptor_artifact_id:
            check_scope(self, base + prefix + "/")
            catalog = await self._grpc_artifact_catalog(descriptor_artifact_id, transport)
            catalog["services"] = catalog["services"][:max_services]
        else:
            errors, catalog = [], None
            for option in transports:
                try:
                    catalog = await self._grpc_reflect(target, option, identity, hypothesis_id, max_services)
                    break
                except ValueError as exc:
                    errors.append(f"{option}: {exc}")
            if catalog is None:
                return json.dumps({"target": target, "reflection": "unavailable", "errors": errors,
                                   "note": "Without reflection, ask the operator to upload the .proto files or a "
                                           "FileDescriptorSet (protoc --include_imports --descriptor_set_out=x.pb) "
                                           "as a kind=proto session artifact, then pass descriptor_artifact_id. "
                                           "grpc-web JS bundles often embed the message definitions."})
        services = self._grpc_service_rows(catalog, build_pool(catalog["files"]))
        self._grpc_catalogs[base + prefix] = catalog
        if catalog["source"] == "descriptor_artifact":
            return json.dumps({"target": target, "transport": catalog["transport"], "reflection": "not_used",
                               "descriptor_artifact_id": catalog["artifact_id"],
                               "descriptor_format": catalog["format"], "services": services,
                               "evidence_ids": [],
                               "note": "Descriptors come from the operator upload; no traffic was sent. "
                                       "grpc_invoke / grpc_authz_compare reuse them for this target."})
        return json.dumps({"target": target, "transport": catalog["transport"], "reflection": "enabled",
                           "services": services, "evidence_ids": catalog["evidence"],
                           "finding_note": "Reflection exposure alone is informational; test methods "
                                           "with grpc_invoke / grpc_authz_compare."})

    async def _grpc_method(self, target: str, method: str, transport: str, identity: str,
                           hypothesis_id: str, descriptor_artifact_id: str = ""):
        base, prefix = _target_parts(target)
        explicit = transport not in ("auto", "", None)
        if descriptor_artifact_id:
            check_scope(self, base + prefix + "/")
            catalog = await self._grpc_artifact_catalog(descriptor_artifact_id, transport)
            self._grpc_catalogs[base + prefix] = catalog
        else:
            catalog = self._grpc_catalogs.get(base + prefix)
            if catalog is None or (explicit and catalog.get("source", "reflection") == "reflection"
                                   and catalog["transport"] != transport):
                await self.grpc_list_services(target, transport=transport or "auto", identity=identity,
                                              hypothesis_id=hypothesis_id)
                catalog = self._grpc_catalogs.get(base + prefix)
                if catalog is None:
                    raise ValueError("No descriptors for this target: server reflection is unavailable. Pass "
                                     "descriptor_artifact_id (an uploaded kind=proto artifact).")
        service_name, method_name = split_method(method)
        pool = build_pool(catalog["files"])
        try:
            descriptor = pool.FindServiceByName(service_name).FindMethodByName(method_name)
        except KeyError as exc:
            raise ValueError(f"Unknown method {service_name}/{method_name}") from exc
        if descriptor is None:
            raise ValueError(f"Unknown method {service_name}/{method_name}")
        chosen = transport if explicit else catalog["transport"]
        return descriptor, chosen, f"/{service_name}/{method_name}"

    async def _grpc_invoke_raw(self, target, method, message, identity, transport, metadata, hypothesis_id,
                               messages=None, max_responses=10, max_seconds=CALL_TIMEOUT,
                               descriptor_artifact_id=""):
        _, _, json_format, GetMessageClass, _ = _protobuf()
        descriptor, chosen, path = await self._grpc_method(target, method, transport, identity, hypothesis_id,
                                                           descriptor_artifact_id)
        mode = method_mode(descriptor)
        if mode in ("client_streaming", "bidi_streaming"):
            items = list(messages) if messages is not None else ([message] if message is not None else [])
            if not items:
                raise ValueError(f"{method} is {mode.replace('_', '-')}: pass messages=[...]")
        else:
            if messages:
                raise ValueError(f"{method} takes one request message: pass message, not messages")
            items = [message or {}]
        if len(items) > MAX_STREAM_SEND:
            raise ValueError(f"At most {MAX_STREAM_SEND} request messages per call")
        max_responses = max(1, min(int(max_responses or 10), MAX_STREAM_RECEIVE))
        max_seconds = max(0.5, min(float(max_seconds or CALL_TIMEOUT), MAX_STREAM_SECONDS))
        request_class = GetMessageClass(descriptor.input_type)
        response_class = GetMessageClass(descriptor.output_type)
        requests = []
        for item in items:
            try:
                requests.append(json_format.ParseDict(item or {}, request_class()))
            except json_format.ParseError as exc:
                raise ValueError(f"message does not match {descriptor.input_type.full_name}: {exc}") from exc
        views = [json_format.MessageToDict(r, preserving_proto_field_name=True) for r in requests]

        def decode(raw: bytes) -> Any:
            try:
                return json_format.MessageToDict(response_class.FromString(raw), preserving_proto_field_name=True)
            except Exception:  # noqa: BLE001 - undecodable payload is still evidence
                return {"undecodable_bytes": len(raw)}

        sends_stream = mode in ("client_streaming", "bidi_streaming")
        result = await self._grpc_call(target, path, [r.SerializeToString() for r in requests], identity=identity,
                                       transport=chosen, metadata=metadata, hypothesis_id=hypothesis_id,
                                       mode=mode, max_responses=1 if mode in ("unary", "client_streaming")
                                       else max_responses, max_seconds=max_seconds,
                                       request_view=views if sends_stream else views[0], decode=decode)
        decoded = [decode(m) for m in result["messages"]]
        out = {"grpc_status": result["grpc_status"], "details": result["details"],
               "evidence_id": result["evidence_id"], "transport": chosen, "call_type": mode,
               "request": views if sends_stream else views[0], "method": path.lstrip("/")}
        if mode in ("server_streaming", "bidi_streaming"):
            out.update({"responses": decoded, "response_count": len(decoded),
                        "truncated": result["truncated"], "stop_reason": result["stop_reason"]})
            out["data"] = decoded
        else:
            out["response"] = decoded[0] if decoded else None
            out["data"] = out["response"]
        return out

    async def grpc_invoke(self, target: str, method: str, message: Optional[dict] = None,
                          identity: str = "anonymous", transport: str = "auto",
                          metadata: Optional[dict] = None, hypothesis_id: str = "",
                          messages: Optional[list] = None, max_responses: int = 10,
                          max_seconds: float = CALL_TIMEOUT, descriptor_artifact_id: str = "") -> str:
        """Call one gRPC method (unary or streaming) with JSON-mapped request message(s)."""
        result = await self._grpc_invoke_raw(target, method, message, identity, transport, metadata,
                                             hypothesis_id, messages, max_responses, max_seconds,
                                             descriptor_artifact_id)
        result.pop("data", None)
        if "responses" in result:
            result["responses"] = preview(result["responses"])
        else:
            result["response"] = preview(result["response"])
        return json.dumps({"target": target, "identity": identity, **result})

    async def grpc_authz_compare(self, target: str, method: str, owner_identity: str,
                                 other_identities: Optional[list] = None, message: Optional[dict] = None,
                                 include_anonymous: bool = True, transport: str = "auto",
                                 hypothesis_id: str = "", messages: Optional[list] = None,
                                 max_responses: int = 10, max_seconds: float = CALL_TIMEOUT,
                                 descriptor_artifact_id: str = "") -> str:
        """Same call (unary or streaming) per identity; a non-owner receiving the owner's values is proof."""
        from app.services.agent.protocol_common import identity_verified

        others = compare_identities(owner_identity, other_identities, include_anonymous)
        if "anonymous" in others:
            others = ["anonymous"] + [o for o in others if o != "anonymous"]
        base, prefix = _target_parts(target)
        http_url = base + prefix + "/" + split_method(method)[0] + "/" + split_method(method)[1]

        async def call(identity: str) -> dict:
            return await self._grpc_invoke_raw(target, method, message, identity, transport, None, hypothesis_id,
                                               messages, max_responses, max_seconds, descriptor_artifact_id)

        owner = await call(owner_identity)
        owner_ok = identity_verified(self, owner_identity, http_url)
        exclude = value_set(message or {}) | value_set(messages or [])
        rows, evidence, proof = [], [owner["evidence_id"]], False
        for name in others:
            other = await call(name)
            evidence.append(other["evidence_id"])
            compared = ({"verdict": "denied"} if other["grpc_status"] != "OK" or not other["data"]
                        else compare_owner_data(owner["data"], other["data"], exclude))
            if name == "anonymous" and other["grpc_status"] == "OK":
                exclude = exclude | value_set(other["data"])
            verified = name == "anonymous" or identity_verified(self, name, http_url)
            confirmed = bool(owner_ok and verified and owner["grpc_status"] == "OK"
                             and compared["verdict"] in ("same_data", "overlap") and compared.get("shared_values"))
            proof |= confirmed
            row = {"identity": name, "grpc_status": other["grpc_status"], "identity_verified": verified,
                   **compared, "proof_confirmed": confirmed, "evidence_id": other["evidence_id"]}
            if "responses" in other:
                row["response_count"] = other["response_count"]
            rows.append(row)
        owner_row = {"identity": owner_identity, "role": "owner", "grpc_status": owner["grpc_status"],
                     "identity_verified": owner_ok, "evidence_id": owner["evidence_id"]}
        if "responses" in owner:
            owner_row["response_count"] = owner["response_count"]
        rows.insert(0, owner_row)
        proof_id = record_proof(self, protocol="grpc", check="authz_compare", http_url=http_url,
                                identity=owner_identity, proof_confirmed=proof, evidence_ids=evidence,
                                detail={"method": method, "call_type": owner["call_type"], "comparisons": rows},
                                hypothesis_id=hypothesis_id)
        return json.dumps({"target": target, "method": method, "call_type": owner["call_type"],
                           "comparisons": rows, "proof_confirmed": proof,
                           "proof_evidence_id": proof_id, "evidence_ids": evidence,
                           "note": "" if owner_ok else
                           "Verify the owner with check_test_identity before this can confirm a proof."})


__all__ = ["GrpcAssessment", "grpc_web_frame", "grpc_web_decode", "build_pool", "message_template",
           "split_method", "grpc_available", "descriptor_files_from_upload", "files_from_descriptor_set",
           "method_mode"]
