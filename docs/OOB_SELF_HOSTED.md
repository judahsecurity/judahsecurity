# Self-hosted OOB callbacks

Blind SSRF, blind XXE, blind SQL injection and blind command injection only
show up when the target reaches back out to a host we control. Prowl uses
[Interactsh](https://github.com/projectdiscovery/interactsh) for that host. By
default the client registers with ProjectDiscovery's public `oast.*` servers,
so a client target's callback, and any data it carries (file contents, hostnames,
query results), goes to a third party. That is why `AGENT_ALLOW_OOB_CALLBACKS`
is off by default.

Running our own `interactsh-server` keeps callbacks in-house, and lets OOB
proof run by default. This follows ARTEX's self-hosted DNS log
([BaaRai/ARTEX](https://github.com/BaaRai/ARTEX), `server/dnslog.go`); the
code here is independent.

## What you need

- A host with its own public IP where nothing else uses ports 53 (UDP and TCP),
  80, 443 and 25. Don't run it next to the platform's nginx.
- A domain you control, for example `oast.example.com`, delegated to that
  host:

  ```
  oast.example.com.      NS   ns1.oast.example.com.
  ns1.oast.example.com.  A    203.0.113.10
  ```

  Set the NS record at the parent zone (`example.com`) and the glue A record
  for `ns1`. The server answers every name under the domain itself.
- A long random token. The server refuses clients without it, so only the
  platform can register sessions and read callbacks.

## Start the server

On the OAST host, with this repository checked out:

```bash
export AEGIS_OAST_DOMAIN=oast.example.com
export AEGIS_OAST_PUBLIC_IP=203.0.113.10
export AEGIS_INTERACTSH_TOKEN="$(openssl rand -hex 32)"
docker compose --profile oast up -d interactsh-server
```

The service only starts under the `oast` profile, and refuses to start if
any of the three values is missing. The server requests TLS certificates
for the domain itself (ACME); check its logs after the first start.

Check delegation from anywhere:

```bash
dig +short test.oast.example.com @8.8.8.8
```

It should return `203.0.113.10`.

## Point the platform at it

On the platform host, set the same domain and token in `.env`:

```bash
AEGIS_INTERACTSH_SERVER=oast.example.com
AEGIS_INTERACTSH_TOKEN=<the token above>
```

and restart `backend`, `oast-worker`, `scanner` and `autonomy-worker`. Then:

- Every Interactsh session (`execute_interactsh`, the OOB proof workflow, the
  independent verifier, injection payload seeding) registers with your server
  using the configured token.
- A session that asks for a different server is refused, so the model cannot
  move callbacks to a host of its choosing. The token is never taken from a
  tool argument and is never persisted with session state.
- Nuclei OAST templates, both scheduled scans and the agent's
  `execute_nuclei`, call back to your server (`-iserver`, `-itoken`). Any
  `-iserver`/`-itoken` the model passes is dropped.
- OOB proof is allowed by default (`AGENT_OOB_WHEN_SELF_HOSTED=true`). An
  operator policy with `oob_callbacks_allowed: false`, or an objective that
  says not to use callbacks, still turns it off for that run. Set
  `AGENT_OOB_WHEN_SELF_HOSTED=false` to keep OOB opt-in.

`execute_interactsh health` reports `server`, `self_hosted` and
`self_hosted_required`.

## Refusing the public servers

To make sure callbacks never reach `oast.*` (for example while the server is
not yet set up), set:

```bash
AEGIS_INTERACTSH_REQUIRE_SELF_HOSTED=true
```

With no `AEGIS_INTERACTSH_SERVER`, Interactsh registration then fails with a
clear error and nuclei runs with `-ni` (no OAST).

## Settings

| Setting | Default | Effect |
|---|---|---|
| `AEGIS_INTERACTSH_SERVER` | unset | Our Interactsh server; unset uses the public `oast.*` servers |
| `AEGIS_INTERACTSH_TOKEN` | unset | Token for that server |
| `AEGIS_INTERACTSH_REQUIRE_SELF_HOSTED` | `false` | Refuse the public servers when no server is configured |
| `AGENT_OOB_WHEN_SELF_HOSTED` | `true` | A configured server allows OOB proof by default |
| `AGENT_ALLOW_OOB_CALLBACKS` | `false` | Allow OOB proof on every run, whatever the server |
| `AEGIS_OAST_DOMAIN`, `AEGIS_OAST_PUBLIC_IP` | unset | Only on the OAST host, for the `interactsh-server` service |
