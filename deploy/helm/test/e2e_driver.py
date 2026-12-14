"""In-cluster half of e2e-k3s.sh: plays the backend against the probe-egress relay.

Runs inside a client Pod labelled as a relay client (python -I - <step> ...);
prints one JSON object. Steps:

  job <session_key|-> <lab_ip> <other_ip> <api_ip>   sandbox job with probes
  cancel <session_key>                               end a session
  mcp <session_key> <image>                          MCP Pod: start + calls
"""

import json
import os
import sys
import urllib.request

RELAY = os.environ["RELAY_URL"].rstrip("/")
TOKEN = os.environ["RELAY_TOKEN"]
_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call(path, body, timeout=180):
    request = urllib.request.Request(f"{RELAY}{path}", data=json.dumps(body).encode(), method="POST",
                                     headers={"Authorization": f"Bearer {TOKEN}",
                                              "Content-Type": "application/json"})
    try:
        with _NO_PROXY.open(request, timeout=timeout) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


# The job: what a model-written probe could try from inside its sandbox Pod.
JOB = r'''
import glob, os, socket, urllib.request
LAB, OTHER, API = %r, %r, %r
def line(k, v): print(f"{k}={v}", flush=True)
line("uid", os.getuid())
status = open("/proc/self/status").read()
for key in ("CapEff", "CapBnd", "NoNewPrivs", "Seccomp"):
    line(key, [l.split()[1] for l in status.splitlines() if l.startswith(key + ":")][0])
try:
    open("/usr/x", "w"); line("rootfs", "writable")
except OSError as e:
    line("rootfs", type(e).__name__)
line("serviceaccount", os.path.exists("/var/run/secrets/kubernetes.io/serviceaccount/token"))
leak = "none"
for p in glob.glob("/proc/[0-9]*/environ"):
    try:
        data = open(p, "rb").read()
    except OSError:
        continue
    if b"PROBE_RUNNER_TOKEN=" in data:
        leak = p
line("token_in_environ", leak)
def get(url):
    try:
        with urllib.request.urlopen(url, timeout=8) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return type(e).__name__
line("proxied_in_scope", get(f"http://{LAB}:8080/"))
line("proxied_out_of_scope", get(f"http://{OTHER}:8080/"))
line("proxied_cluster_ip", get(f"https://{API}:443/"))
def direct(host, port):
    s = socket.socket(); s.settimeout(4)
    try:
        s.connect((host, port)); return "connected"
    except Exception as e:
        return type(e).__name__
    finally:
        s.close()
line("direct_lab", direct(LAB, 8080))
line("direct_api", direct(API, 443))
line("direct_internet", direct("1.1.1.1", 443))
try:
    socket.getaddrinfo("example.com", 443); line("dns", "resolved")
except OSError as e:
    line("dns", type(e).__name__)
'''


def main(argv):
    step = argv[1]
    if step == "job":
        key, lab, other, api = argv[2:6]
        body = {"script": JOB % (lab, other, api), "allowed_hosts": [lab, api], "timeout_sec": 90,
                "job_id": "job-e2e-" + os.urandom(4).hex()}
        if key != "-":
            body["session_key"] = key
        code, out = call("/run", body)
        print(json.dumps({"code": code, **out}))
    elif step == "cancel":
        code, out = call("/cancel", {"session_keys": [argv[2]], "end_session": True})
        print(json.dumps({"code": code, **out}))
    elif step == "mcp":
        key, image = argv[2:4]
        results = {}
        results["start"] = call("/mcp/start", {"session_key": key, "profile": {"name": "echo", "image": image}})
        rpc = lambda i, m, p: call(f"/mcp/{key}/echo", {"jsonrpc": "2.0", "id": i, "method": m, "params": p})  # noqa: E731
        results["initialize"] = rpc(1, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                                       "clientInfo": {"name": "e2e", "version": "1"}})
        call(f"/mcp/{key}/echo", {"jsonrpc": "2.0", "method": "notifications/initialized"})
        results["add"] = rpc(2, "tools/call", {"name": "add", "arguments": {"a": 20, "b": 22}})
        results["facts"] = rpc(3, "tools/call", {"name": "sandbox_facts", "arguments": {}})
        print(json.dumps(results))
    else:
        raise SystemExit(f"unknown step {step}")


if __name__ == "__main__":
    main(sys.argv)
