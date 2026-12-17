"""n2: per-session internal Docker networks for sandbox workers (fake Engine API)."""

import importlib.util
import json
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"


def _load(name, alias):
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


cb = _load("container_backend", "probe_container_backend_n2")

EGRESS_ID = "e" * 64
DISPATCHER_ID = "d" * 64


class NetEngine:
    """Containers and networks in dicts; records every call."""

    def __init__(self):
        self.calls = []
        self.containers = {
            EGRESS_ID: {"Id": EGRESS_ID, "Labels": {}, "networks": {"probe_net": ["probe-egress", "eabc"]}},
            DISPATCHER_ID: {"Id": DISPATCHER_ID, "Labels": {}, "networks": {"probe_net": ["probe-runner"]}},
        }
        self.networks = {"probe_net": {"Name": "probe_net", "Internal": True, "Labels": {},
                                       "members": {EGRESS_ID, DISPATCHER_ID}}}
        self.counter = 0
        self.fail = set()          # operation names that fail
        self.not_internal = set()  # network names created without Internal
        self.extra_worker_net = False

    def request(self, method, path, body=None, timeout=30.0):
        self.calls.append((method, path, body))
        parts = urlsplit(path)
        segs = [unquote(s) for s in parts.path.split("/") if s]
        if segs[0] == "networks":
            return self._network(method, segs, parts, body)
        if segs[0] == "containers":
            return self._container(method, segs, parts, body)
        return 404, {"message": "unexpected"}

    def _network(self, method, segs, parts, body):
        if method == "GET" and len(segs) == 1:
            wanted = json.loads(parse_qs(parts.query)["filters"][0])["label"]
            out = []
            for net in self.networks.values():
                labels = net["Labels"]
                if all(k in labels and (not v or labels[k] == v)
                       for k, _, v in (w.partition("=") for w in wanted)):
                    out.append({"Name": net["Name"], "Id": net["Name"], "Labels": labels})
            return 200, out
        if method == "POST" and segs[1:] == ["create"]:
            if "create" in self.fail:
                return 500, {"message": "boom"}
            name = body["Name"]
            internal = body["Internal"] and name not in self.not_internal
            self.networks[name] = {"Name": name, "Internal": internal, "Labels": body["Labels"],
                                   "members": set()}
            return 201, {"Id": name}
        name = segs[1]
        net = self.networks.get(name)
        if method == "GET":
            if net is None:
                return 404, {"message": "no such network"}
            return 200, {"Name": name, "Internal": net["Internal"],
                         "Containers": {cid: {} for cid in net["members"]}}
        if method == "POST" and segs[2] == "connect":
            if "connect" in self.fail or net is None:
                return 500, {"message": "connect failed"}
            net["members"].add(body["Container"])
            aliases = ((body.get("EndpointConfig") or {}).get("Aliases")) or []
            self.containers[body["Container"]]["networks"][name] = aliases
            return 200, None
        if method == "POST" and segs[2] == "disconnect":
            if net is not None:
                net["members"].discard(body["Container"])
                self.containers.get(body["Container"], {}).get("networks", {}).pop(name, None)
            return 200, None
        if method == "DELETE":
            if net is None:
                return 404, {"message": "no such network"}
            if net["members"]:
                return 403, {"message": "network has active endpoints"}
            del self.networks[name]
            return 204, None
        return 404, {"message": "unexpected"}

    def _container(self, method, segs, parts, body):
        if method == "GET" and segs[1] == "json":
            wanted = json.loads(parse_qs(parts.query)["filters"][0])["label"]
            out = []
            for c in self.containers.values():
                labels = c["Labels"]
                if all(k in labels and (not v or labels[k] == v)
                       for k, _, v in (w.partition("=") for w in wanted)):
                    out.append({"Id": c["Id"], "Labels": labels})
            return 200, out
        if method == "POST" and segs[1].startswith("create"):
            self.counter += 1
            cid = f"c{self.counter:063d}"
            net = body["HostConfig"]["NetworkMode"]
            nets = {net: []}
            if self.extra_worker_net:
                nets["probe_net"] = []
            self.containers[cid] = {"Id": cid, "Labels": body.get("Labels", {}), "body": body,
                                    "networks": nets}
            if net in self.networks:
                self.networks[net]["members"].add(cid)
            return 201, {"Id": cid}
        cid = segs[1]
        if method == "POST" and segs[-1] == "start":
            return 204, None
        if method == "GET" and segs[-1] == "json":
            container = self.containers.get(cid) or next(
                (c for c in self.containers.values() if c["Id"].startswith(cid)), None)
            if container is None:
                return 404, {"message": "no such container"}
            return 200, {"Id": container["Id"], "NetworkSettings": {"Networks": {
                name: {"IPAddress": f"10.77.0.{self.counter}", "Aliases": aliases}
                for name, aliases in container["networks"].items()}}}
        if method == "DELETE":
            container = self.containers.pop(cid, None)
            if container is None:
                return 404, {"message": "no such container"}
            for net in self.networks.values():
                net["members"].discard(cid)
            return 204, None
        return 404, {"message": "unexpected"}


def _settings(**over):
    s = cb.Settings()
    s.image = "asm-probe-runner@sha256:abc"
    s.network = "probe_net"
    s.idle_seconds = 100
    s.max_workers = 4
    s.session_networks = True
    s.dispatcher_container = DISPATCHER_ID[:12]
    s.dns_pin = False
    for key, value in over.items():
        setattr(s, key, value)
    return s


def _pool(engine, **over):
    clock = [time.time()]
    pool = cb.SessionContainers(engine, _settings(**over), http_post=lambda *a: {"ok": True},
                                http_ready=lambda base: True, clock=lambda: clock[0])
    return pool, clock


def _session_nets(engine):
    return {n: v for n, v in engine.networks.items() if n.startswith("prowl-sbx-")}


def test_default_is_on():
    assert cb.Settings().session_networks is True


def test_network_spec_is_internal_and_labelled():
    spec = cb.network_spec(_settings(), "s-abcdef12")
    assert spec["Internal"] is True and spec["Attachable"] is False and spec["EnableIPv6"] is False
    assert spec["Labels"] == {cb.LABEL: "network", cb.LABEL_SESSION: "s-abcdef12", cb.LABEL_OWNER: "prowl"}
    assert spec["Name"] == cb.session_network_name(_settings(), "s-abcdef12")
    assert cb.session_network_name(_settings(), "s-other123") != spec["Name"]


def test_create_attach_and_isolate_sessions():
    engine = NetEngine()
    pool, _clock = _pool(engine)
    first = pool.ensure("s-session-a")
    second = pool.ensure("s-session-b")
    nets = _session_nets(engine)
    assert len(nets) == 2
    net_a = cb.session_network_name(pool.settings, "s-session-a")
    net_b = cb.session_network_name(pool.settings, "s-session-b")
    # Each worker is on its own session network only.
    worker_a = engine.containers[first.container_id]
    worker_b = engine.containers[second.container_id]
    assert set(worker_a["networks"]) == {net_a} and set(worker_b["networks"]) == {net_b}
    assert worker_a["body"]["HostConfig"]["NetworkMode"] == net_a
    # The hubs: probe-egress (under its alias) and the dispatcher, nothing else.
    assert nets[net_a]["members"] == {first.container_id, EGRESS_ID, DISPATCHER_ID}
    assert engine.containers[EGRESS_ID]["networks"][net_a] == ["probe-egress"]
    assert first.container_id not in nets[net_b]["members"]
    # s2's internal check ran on each new network before anything joined it.
    created = [i for i, c in enumerate(engine.calls) if c[1] == "/networks/create"]
    inspected = [i for i, c in enumerate(engine.calls) if c[0] == "GET" and c[1] == f"/networks/{net_a}"]
    assert inspected and inspected[0] > created[0]
    assert pool.status()["session_networks"] is True


def test_end_removes_worker_disconnects_hubs_and_deletes_network():
    engine = NetEngine()
    pool, _clock = _pool(engine)
    worker = pool.ensure("s-session-a")
    assert pool.end("s-session-a") is True
    assert worker.container_id not in engine.containers
    assert _session_nets(engine) == {}
    assert all(not name.startswith("prowl-sbx-") for name in engine.containers[EGRESS_ID]["networks"])


def test_reaper_removes_idle_and_orphan_networks_but_keeps_live_ones():
    engine = NetEngine()
    pool, clock = _pool(engine)
    pool.ensure("s-session-a")
    pool.ensure("s-session-b")
    # An orphan from a previous dispatcher: labelled, attached to egress, no worker.
    orphan = cb.network_spec(pool.settings, "s-gone-1234")
    engine.request("POST", "/networks/create", orphan)
    engine.request("POST", f"/networks/{orphan['Name']}/connect", {"Container": EGRESS_ID})
    removed = pool.reap()
    assert "network:s-gone-1234" in removed
    assert len(_session_nets(engine)) == 2
    clock[0] += 1000  # both sessions idle
    pool.reap()
    assert _session_nets(engine) == {}


def test_reaper_retries_a_network_whose_delete_failed():
    engine = NetEngine()
    pool, _clock = _pool(engine)
    pool.ensure("s-session-a")
    name = cb.session_network_name(pool.settings, "s-session-a")
    original = engine.request

    def flaky(method, path, body=None, timeout=30.0):
        if method == "DELETE" and path == f"/networks/{name}" and not flaky.done:
            flaky.done = True
            return 500, {"message": "transient"}
        return original(method, path, body, timeout)

    flaky.done = False
    engine.request = flaky
    pool.end("s-session-a")
    assert name in engine.networks
    pool.reap()
    assert name not in engine.networks


def test_non_internal_session_network_fails_closed():
    engine = NetEngine()
    engine.not_internal.add(cb.session_network_name(_settings(), "s-session-a"))
    pool, _clock = _pool(engine)
    with pytest.raises(cb.DockerError, match="not internal"):
        pool.ensure("s-session-a")
    assert _session_nets(engine) == {}
    assert not any(c[1].startswith("/containers/create") for c in engine.calls)


def test_connect_failure_fails_closed_and_cleans_up():
    engine = NetEngine()
    engine.fail.add("connect")
    pool, _clock = _pool(engine)
    with pytest.raises(cb.DockerError, match="connect probe-egress"):
        pool.ensure("s-session-a")
    assert _session_nets(engine) == {}
    assert not any(c[1].startswith("/containers/create") for c in engine.calls)


def test_network_create_failure_creates_no_worker():
    engine = NetEngine()
    engine.fail.add("create")
    pool, _clock = _pool(engine)
    with pytest.raises(cb.DockerError, match="create session network"):
        pool.ensure("s-session-a")
    assert not any(c[1].startswith("/containers/create") for c in engine.calls)


def test_worker_on_another_network_is_refused_and_removed():
    engine = NetEngine()
    engine.extra_worker_net = True
    pool, _clock = _pool(engine)
    with pytest.raises(cb.DockerError, match="more than its session network"):
        pool.ensure("s-session-a")
    assert _session_nets(engine) == {}
    assert set(engine.containers) == {EGRESS_ID, DISPATCHER_ID}


@pytest.mark.parametrize("aliases,match", [([], "found 0"), (["probe-egress"], "found 2")])
def test_egress_discovery_must_be_unambiguous(aliases, match):
    engine = NetEngine()
    other = "f" * 64
    engine.containers[other] = {"Id": other, "Labels": {}, "networks": {"probe_net": aliases}}
    engine.networks["probe_net"]["members"].add(other)
    if not aliases:
        engine.containers[EGRESS_ID]["networks"]["probe_net"] = []
    pool, _clock = _pool(engine)
    with pytest.raises(cb.DockerError, match=match):
        pool.ensure("s-session-a")
    assert _session_nets(engine) == {}


def test_explicit_egress_container_and_missing_dispatcher():
    engine = NetEngine()
    pool, _clock = _pool(engine, egress_container=EGRESS_ID[:12], dispatcher_container="nope")
    with pytest.raises(cb.DockerError, match="dispatcher"):
        pool.ensure("s-session-a")
    pool2, _ = _pool(NetEngine(), egress_container=EGRESS_ID[:12])
    assert pool2.ensure("s-session-a").address.startswith("http://10.77.0.")


def test_flag_off_keeps_the_shared_network():
    engine = NetEngine()
    pool, _clock = _pool(engine, session_networks=False)
    worker = pool.ensure("s-session-a")
    assert engine.containers[worker.container_id]["body"]["HostConfig"]["NetworkMode"] == "probe_net"
    assert _session_nets(engine) == {}


def test_other_backends_never_create_networks():
    class Other(cb.SessionContainers):
        backend_name = "kubernetes"

    pool = Other(NetEngine(), _settings())
    assert pool._per_session() is False


def test_worker_spec_dns_pin_and_landlock_env():
    settings = _settings(landlock="required")
    spec = cb.worker_spec(settings, "s-abc12345", "t" * 24, network="prowl-sbx-x")
    assert "PROBE_LANDLOCK=required" in spec["Env"] and spec["HostConfig"]["NetworkMode"] == "prowl-sbx-x"
    settings.dns_pin = True
    settings.resolv_conf = ""
    with pytest.raises(cb.DockerError, match="PROBE_WORKER_RESOLV_CONF"):
        cb.worker_spec(settings, "s-abc12345", "t" * 24)
    settings.resolv_conf = "/srv/prowl/resolv-pinned.conf"
    spec = cb.worker_spec(settings, "s-abc12345", "t" * 24)
    assert "/srv/prowl/resolv-pinned.conf:/etc/resolv.conf:ro" in spec["HostConfig"]["Binds"]
    assert "PROBE_DNS_PIN=1" in spec["Env"]


def test_dns_pin_without_resolv_conf_creates_nothing():
    engine = NetEngine()
    pool, _clock = _pool(engine, dns_pin=True, resolv_conf="")
    with pytest.raises(cb.DockerError, match="PROBE_WORKER_RESOLV_CONF"):
        pool.ensure("s-session-a")
    assert _session_nets(engine) == {}
    assert not any(c[1].startswith(("/containers/create", "/networks/create")) for c in engine.calls)
