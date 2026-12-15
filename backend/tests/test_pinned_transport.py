"""g2: connect-time DNS pinning. The address connected to is always one the
policy judged: a resolver that answers a public address for the check and
127.0.0.1 afterwards never gets the request to 127.0.0.1; redirects to
private addresses are refused; TLS SNI and Host keep the original name."""

import asyncio
import http.server
import ipaddress
import socket
import threading
import urllib.error
import urllib.request

import httpcore
import httpx
import pytest

from app.core.config import settings
from app.services import net_guard, pinned_transport as pt

PUBLIC = "93.184.216.34"


class FakeStream(httpcore.NetworkStream):
    def __init__(self, backend, address, response: bytes):
        self.backend, self.address = backend, address
        self._chunks = [response]

    def read(self, max_bytes, timeout=None):
        return self._chunks.pop(0) if self._chunks else b""

    def write(self, buffer, timeout=None):
        self.backend.written.append((self.address, bytes(buffer)))

    def close(self):
        pass

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        self.backend.sni.append((self.address, server_hostname))
        return self

    def get_extra_info(self, info):
        return None


class FakeBackend(httpcore.NetworkBackend):
    """Records connect_tcp addresses, TLS server names and bytes written."""

    def __init__(self, responses=None):
        self.connects, self.sni, self.written = [], [], []
        self.responses = responses or {}

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        self.connects.append((host, port))
        body = self.responses.get(host, b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        return FakeStream(self, host, body)

    def connect_unix_socket(self, path, timeout=None, socket_options=None):  # pragma: no cover
        raise AssertionError("no unix sockets")

    def sleep(self, seconds):  # pragma: no cover
        pass


class AsyncFakeBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, sync: FakeBackend):
        self.sync = sync

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        stream = self.sync.connect_tcp(host, port)

        class Async(httpcore.AsyncNetworkStream):
            async def read(self, max_bytes, timeout=None):
                return stream.read(max_bytes)

            async def write(self, buffer, timeout=None):
                stream.write(buffer)

            async def aclose(self):
                pass

            async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
                stream.start_tls(ssl_context, server_hostname)
                return self

            def get_extra_info(self, info):
                return None

        return Async()

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):  # pragma: no cover
        raise AssertionError

    async def sleep(self, seconds):  # pragma: no cover
        pass


def rebinding_resolver(first=PUBLIC, then="127.0.0.1"):
    """Answers ``first`` once per host, ``then`` on every later lookup."""
    seen = {}

    def resolve(host, port):
        seen[host] = seen.get(host, 0) + 1
        return [first] if seen[host] == 1 else [then]

    resolve.seen = seen
    return resolve


# -- the rebinding window -----------------------------------------------------

def test_check_then_rebind_connects_to_the_checked_address_never_loopback():
    resolver = rebinding_resolver()
    pinner = net_guard.pinner_for("https://hooks.example.com/x", resolver=resolver)
    # A second lookup now says 127.0.0.1 ...
    assert resolver("hooks.example.com", 443) == ["127.0.0.1"]
    backend = FakeBackend()
    with pt.pinned_client(pinner, backend=backend, trust_env=False) as client:
        response = client.post("https://hooks.example.com/x", json={"a": 1})
    assert response.status_code == 204
    # ... but the connection goes to the address the check judged.
    assert backend.connects == [(PUBLIC, 443)]
    assert all(addr != "127.0.0.1" for addr, _ in backend.connects)
    assert resolver.seen["hooks.example.com"] == 2  # never asked again by the transport


def test_unseeded_pinner_refuses_a_rebound_answer():
    pinner = pt.Pinner(pt.public_only(), resolver=lambda h, p: ["127.0.0.1"])
    backend = FakeBackend()
    with pt.pinned_client(pinner, backend=backend, trust_env=False) as client:
        with pytest.raises(pt.EgressRefused, match="loopback"):
            client.get("https://api.example.com/")
    assert backend.connects == []


@pytest.mark.parametrize("address, reason", [
    ("10.1.2.3", "private"), ("169.254.169.254", "metadata"), ("::ffff:127.0.0.1", "loopback"),
    ("64:ff9b::a9fe:a9fe", "metadata"), ("2002:7f00:1::1", "loopback"), ("0.0.0.0", "unspecified"),
    ("169.254.1.1", "link-local"), ("168.63.129.16", "metadata"), ("192.0.0.192", "metadata"),
])
def test_every_address_family_trick_is_judged_by_what_it_reaches(address, reason):
    pinner = pt.Pinner(pt.public_only(), resolver=lambda h, p: [PUBLIC, address])
    with pytest.raises(pt.EgressRefused, match=reason):
        pinner.addresses("mixed.example.com", 443)


def test_allow_private_still_refuses_metadata():
    pinner = pt.Pinner(pt.public_only(allow_private=True),
                       resolver=lambda h, p: ["10.0.0.5"])
    assert pinner.addresses("relay.internal.example", 25) == ["10.0.0.5"]
    for meta in ("169.254.169.254", "100.100.100.200", "fd00:ec2::254"):
        with pytest.raises(pt.EgressRefused):
            pt.Pinner(pt.public_only(allow_private=True), resolver=lambda h, p, m=meta: [m]).addresses(
                "x.example", 80)


# -- redirects ----------------------------------------------------------------

def test_redirect_to_a_private_address_is_refused_at_connect_time():
    resolver = {"start.example.com": [PUBLIC], "internal.example.com": ["10.0.0.7"]}
    pinner = pt.Pinner(pt.public_only(), resolver=lambda h, p: resolver[h])
    backend = FakeBackend({PUBLIC: (b"HTTP/1.1 302 Found\r\nLocation: http://internal.example.com/admin\r\n"
                                    b"Content-Length: 0\r\n\r\n")})
    with pt.pinned_client(pinner, backend=backend, trust_env=False, follow_redirects=True) as client:
        with pytest.raises(pt.EgressRefused, match="private"):
            client.get("http://start.example.com/")
    assert backend.connects == [(PUBLIC, 80)]


def test_redirect_to_a_literal_loopback_is_refused_too():
    pinner = pt.Pinner(pt.public_only(), resolver=lambda h, p: [PUBLIC])
    backend = FakeBackend({PUBLIC: (b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:8080/\r\n"
                                    b"Content-Length: 0\r\n\r\n")})
    with pt.pinned_client(pinner, backend=backend, trust_env=False, follow_redirects=True) as client:
        with pytest.raises(pt.EgressRefused):
            client.get("http://start.example.com/")
    assert ("127.0.0.1", 8080) not in backend.connects


# -- TLS SNI and Host ------------------------------------------------------------

def test_tls_sni_and_host_header_keep_the_original_name():
    pinner = pt.Pinner(pt.public_only()).seed("api.vendor.example", [PUBLIC])
    backend = FakeBackend({PUBLIC: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"})
    with pt.pinned_client(pinner, backend=backend, trust_env=False) as client:
        assert client.get("https://api.vendor.example/v1/models").text == "ok"
    assert backend.connects == [(PUBLIC, 443)]
    assert backend.sni == [(PUBLIC, "api.vendor.example")]
    request = b"".join(data for _addr, data in backend.written)
    assert b"Host: api.vendor.example\r\n" in request or b"host: api.vendor.example\r\n" in request


def test_async_client_pins_and_preserves_sni():
    pinner = pt.Pinner(pt.public_only(), resolver=rebinding_resolver()).seed("api.vendor.example", [PUBLIC])
    sync = FakeBackend({PUBLIC: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"})

    async def go():
        async with pt.pinned_client(pinner, asynchronous=True, backend=AsyncFakeBackend(sync),
                                    trust_env=False) as client:
            return (await client.get("https://api.vendor.example/")).text

    assert asyncio.run(go()) == "ok"
    assert sync.connects == [(PUBLIC, 443)] and sync.sni == [(PUBLIC, "api.vendor.example")]


def test_proxy_is_not_pinned_unless_asked(monkeypatch):
    pinner = pt.Pinner(pt.public_only(), resolver=lambda h, p: ["127.0.0.1"])
    transport = pt.pinned_transport(pinner, proxy="http://127.0.0.1:3128")
    assert not isinstance(transport._pool._network_backend, pt.PinnedBackend)
    pinned = pt.pinned_transport(pinner, proxy="http://proxy.example:3128", pin_proxy=True)
    assert isinstance(pinned._pool._network_backend, pt.PinnedBackend)


def test_emergency_switch_turns_pinning_off(monkeypatch):
    monkeypatch.setattr(settings, "EGRESS_PINNING", False)
    transport = pt.pinned_transport(pt.Pinner(pt.public_only()))
    assert not isinstance(transport._pool._network_backend, pt.PinnedBackend)


# -- urllib and smtplib ------------------------------------------------------------

class _Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.headers.get("Host", "").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def local_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()


def test_urllib_connects_to_the_pin_with_the_original_host(local_server):
    resolver = rebinding_resolver(first="127.0.0.1", then="203.0.113.9")
    pinner = pt.Pinner(pt.public_only(allow_private=True), resolver=resolver)
    pinner.seed("svc.example.com", resolver("svc.example.com", local_server))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         *pt.pinned_urllib_handlers(pinner))
    body = opener.open(f"http://svc.example.com:{local_server}/", timeout=5).read().decode()
    assert body == f"svc.example.com:{local_server}"
    assert pinner.connected[-1] == ("svc.example.com", "127.0.0.1")


def test_urllib_refuses_a_rebound_answer():
    pinner = pt.Pinner(pt.public_only(), resolver=lambda h, p: ["127.0.0.1"])
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         *pt.pinned_urllib_handlers(pinner))
    with pytest.raises(urllib.error.URLError) as err:
        opener.open("http://rebind.example.com/", timeout=5)
    assert isinstance(err.value.reason, pt.EgressRefused)


def test_urllib_https_wraps_with_the_original_server_name():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    names = []

    class Context:
        check_hostname = True
        post_handshake_auth = None

        def wrap_socket(self, sock, server_hostname=None, **kw):
            names.append(server_hostname)
            raise OSError("stop after the handshake would start")

    pinner = pt.Pinner(pt.public_only(allow_private=True)).seed("secure.example.com", ["127.0.0.1"])
    cls = pt.pinned_connection_class(__import__("http.client").client.HTTPSConnection, pinner)
    conn = cls("secure.example.com", port, timeout=5, context=Context())
    with pytest.raises(OSError, match="stop"):
        conn.connect()
    listener.close()
    assert names == ["secure.example.com"]
    assert pinner.connected[-1] == ("secure.example.com", "127.0.0.1")


def test_smtp_connects_to_the_checked_relay_address():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        conn.sendall(b"220 relay ready\r\n")
        conn.recv(1024)
        conn.sendall(b"221 bye\r\n")
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    pinner = pt.Pinner(pt.public_only(allow_private=True),
                       resolver=lambda h, p: ["169.254.169.254"]).seed("relay.example.com", ["127.0.0.1"])
    server = pt.pinned_smtp(pinner, "relay.example.com", port, timeout=5)
    server.quit()
    listener.close()
    assert pinner.connected[-1] == ("relay.example.com", "127.0.0.1")


# -- call sites -----------------------------------------------------------------

def test_notification_webhook_is_sent_to_the_checked_address(monkeypatch):
    from app.services import notification_service as ns

    resolver = rebinding_resolver()
    monkeypatch.setattr(net_guard, "_default_resolver", resolver)
    backend = FakeBackend()
    monkeypatch.setattr(httpcore, "SyncBackend", lambda: backend)
    ns._post_json("POST", "https://hooks.example.com/x", {"text": "hi"})
    assert backend.connects == [(PUBLIC, 443)]
    assert backend.sni == [(PUBLIC, "hooks.example.com")]


def test_llm_profile_clients_are_pinned_and_refuse_private_answers(monkeypatch):
    from types import SimpleNamespace

    from app.services.agent import llm_profiles

    monkeypatch.setattr(settings, "LLM_PRIVATE_BASE_URL_ALLOWLIST", "")
    llm_profiles.clear_guard_cache()
    profile = SimpleNamespace(id=1, provider_format="openai_compatible", base_url=f"https://{PUBLIC}/v1",
                              model="m", max_output_tokens=None, organization_id=None, updated_at="t",
                              get_api_key=lambda: "k", get_extra_headers=lambda: {})
    llm = llm_profiles.build_profile_chat_model(profile, use_cache=False)
    transport = llm.root_client._client._transport
    assert isinstance(transport._pool._network_backend, pt.PinnedBackend)
    validator = llm_profiles.base_url_validator()
    assert validator("llm.example.com", ipaddress.ip_address(PUBLIC)) is None
    assert "LLM_PRIVATE_BASE_URL_ALLOWLIST" in validator("llm.example.com",
                                                         ipaddress.ip_address("127.0.0.1"))
    monkeypatch.setattr(settings, "LLM_PRIVATE_BASE_URL_ALLOWLIST", "10.0.0.0/8")
    assert validator("ollama.lan", ipaddress.ip_address("10.2.3.4")) is None


def test_model_list_goes_to_the_address_the_check_judged(monkeypatch):
    from types import SimpleNamespace

    from app.services.agent import llm_profiles

    monkeypatch.setattr(llm_profiles, "egress_proxy_for", lambda profile: "")
    resolver = rebinding_resolver()
    monkeypatch.setattr(llm_profiles, "_resolve",
                        lambda host: [ipaddress.ip_address(a) for a in resolver(host, 443)])
    backend = FakeBackend({PUBLIC: (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                    b"Content-Length: 22\r\n\r\n{\"data\":[{\"id\":\"m1\"}]}")})
    monkeypatch.setattr(httpcore, "SyncBackend", lambda: backend)
    profile = SimpleNamespace(provider_format="openai_compatible", base_url="https://llm.example.com/v1",
                              get_api_key=lambda: "k", get_extra_headers=lambda: {})
    assert llm_profiles.list_models(profile) == ["m1"]
    assert backend.connects == [(PUBLIC, 443)]


def test_mcp_session_refuses_metadata_urls():
    from app.services.agent import mcp_client

    with pytest.raises(mcp_client.McpError, match="refused"):
        mcp_client.McpSession("x", "http://169.254.169.254/mcp", "http")
    session = mcp_client.McpSession("burp", "http://127.0.0.1:1", "http")
    assert isinstance(session._client._transport._pool._network_backend, pt.PinnedBackend)
    session.close()


def test_proxy_check_pins_the_proxy_host(monkeypatch):
    from app.api.routes import agent_traffic_shaping as routes

    monkeypatch.setattr(settings, "AGENT_PROXY_CHECK_ALLOW_PRIVATE", False, raising=False)
    monkeypatch.setattr(net_guard, "_default_resolver", rebinding_resolver())
    refused, pinner = routes.proxy_pinner("proxy.example.com", 3128)
    assert refused is None and pinner.addresses("proxy.example.com", 3128) == [PUBLIC]
    assert routes.proxy_pinner("127.0.0.1", 3128)[0]


# -- assessment transport ---------------------------------------------------------

@pytest.fixture
def assessment_context(monkeypatch):
    from app.services.agent import assessment_pinning, traffic_shaping
    from app.services.agent import traffic_shaping_store as store

    state = {"org": 7, "session": "s1", "pins": {}}
    monkeypatch.setattr(traffic_shaping, "current_context", lambda: (state["org"], state["session"]))
    monkeypatch.setattr(store, "peek_policy",
                        lambda org, sid: store.ShapingPolicy(pins=dict(state["pins"])))
    monkeypatch.setattr(assessment_pinning, "_load_scope_out", lambda org: list(state.get("roe", [])))
    assessment_pinning.clear_cache()
    yield state
    assessment_pinning.clear_cache()


def test_assessment_refuses_metadata_even_as_the_literal_target(assessment_context):
    from app.services.agent.assessment_pinning import assessment_pinner

    pinner = assessment_pinner(resolver=lambda h, p: ["169.254.169.254"])
    with pytest.raises(pt.EgressRefused, match="metadata"):
        pinner.addresses("target.example.com", 80)
    # f1: no literal-target exception any more.
    for literal in ("169.254.169.254", "100.100.100.200", "168.63.129.16", "fe80::1", "::ffff:169.254.169.254"):
        with pytest.raises(pt.EgressRefused, match="never reachable"):
            pinner.addresses(literal, 80)
    with pytest.raises(pt.EgressRefused, match="metadata name"):
        pinner.addresses("metadata.google.internal", 80)
    # Private targets stay reachable (internal assessments).
    assert assessment_pinner(resolver=lambda h, p: ["10.0.0.9"]).addresses("intranet.corp.example", 443)


def test_assessment_uses_scope_request_pins_without_a_lookup(assessment_context):
    from app.services.agent.assessment_pinning import assessment_pinner

    assessment_context["pins"] = {"approved.example.com": [PUBLIC]}
    calls = []
    pinner = assessment_pinner(resolver=lambda h, p: calls.append(h) or ["127.0.0.1"])
    assert pinner.addresses("approved.example.com", 443) == [PUBLIC]
    assert calls == []
    backend = FakeBackend()
    with pt.pinned_client(pinner, backend=backend, trust_env=False) as client:
        client.get("https://approved.example.com/")
    assert backend.connects == [(PUBLIC, 443)]


def test_assessment_applies_roe_exclusions_to_the_connected_address(assessment_context):
    from app.services.agent.assessment_pinning import assessment_pinner

    assessment_context["roe"] = ["10.9.0.0/16"]
    pinner = assessment_pinner(resolver=lambda h, p: ["::ffff:10.9.1.1"])
    with pytest.raises(pt.EgressRefused, match="Rules of Engagement"):
        pinner.addresses("app.example.com", 443)


def test_assessment_loopback_names_are_refused_by_default(assessment_context, monkeypatch):
    from app.services.agent.assessment_pinning import assessment_pinner

    resolver = lambda h, p: ["127.0.0.1"]  # noqa: E731
    assert settings.model_fields["AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES"].default is True
    monkeypatch.setattr(settings, "AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES", True)
    with pytest.raises(pt.EgressRefused, match="loopback"):
        assessment_pinner(resolver=resolver).addresses("lab.example.com", 80)
    assert assessment_pinner(resolver=resolver).addresses("localhost", 80)
    assert assessment_pinner(resolver=resolver).addresses("app.localhost", 80)
    assert assessment_pinner(resolver=resolver).addresses("127.0.0.1", 80) == ["127.0.0.1"]
    # Local labs opt out explicitly.
    monkeypatch.setattr(settings, "AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES", False)
    assert assessment_pinner(resolver=resolver).addresses("lab.example.com", 80)


def test_assessment_options_get_a_pinned_transport_only_without_a_proxy(monkeypatch, assessment_context):
    from app.services.agent import assessment_proxy

    monkeypatch.setattr(settings, "AGENT_TRAFFIC_SHAPING", False)
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    options = assessment_proxy.pin_assessment_options(assessment_proxy.assessment_httpx_options())
    assert isinstance(options["transport"]._pool._network_backend, pt.AsyncPinnedBackend)
    mock = {"transport": httpx.MockTransport(lambda r: httpx.Response(200))}
    assert assessment_proxy.pin_assessment_options(mock) is mock
    proxied = {"proxy": "http://caido:8082", "verify": True}
    assert assessment_proxy.pin_assessment_options(proxied) is proxied


def test_scopesentry_requests_go_to_the_checked_address(monkeypatch):
    from app.services import scopesentry_service as svc
    from app.services.agent import llm_profiles

    resolver = rebinding_resolver()
    monkeypatch.setattr(llm_profiles, "_resolve",
                        lambda host: [ipaddress.ip_address(a) for a in resolver(host, 443)])
    body = b'{"code": 200, "data": {"list": []}}'
    backend = FakeBackend({PUBLIC: b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)})
    monkeypatch.setattr(httpcore, "SyncBackend", lambda: backend)
    client = svc.ScopeSentryClient("https://scopesentry.example.com", "key")
    client.post("/api/project/data", {})
    assert backend.connects == [(PUBLIC, 443)]
    assert backend.sni == [(PUBLIC, "scopesentry.example.com")]


def test_bedrock_gateway_uses_a_pinned_transport_without_a_proxy():
    from app.services.agent.bedrock_gateway import BedrockGatewayChatModel

    pinner = pt.Pinner(pt.public_only())
    model = BedrockGatewayChatModel(model="m", base_url="https://gw.example.com", pinner=pinner)
    assert isinstance(model._transport(asynchronous=False)._pool._network_backend, pt.PinnedBackend)
    proxied = BedrockGatewayChatModel(model="m", base_url="https://gw.example.com", pinner=pinner,
                                      proxy="http://egress.example:3128")
    assert not isinstance(proxied._transport(asynchronous=False)._pool._network_backend,
                          pt.PinnedBackend)
