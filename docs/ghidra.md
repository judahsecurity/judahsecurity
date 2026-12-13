# Ghidra sidecar (optional)

The agent can statically analyze a binary an operator uploaded to a run's session
workspace, using a headless Ghidra REST service. The service never executes the file.
Without it nothing changes: the `ghidra_*` tools are not offered to the agent and are
not listed in its prompt.

## Enable

```bash
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
```

The overlay starts the public `biniamfd/ghidra-headless-rest` image (override with
`GHIDRA_IMAGE`; pin a digest in production) on an internal-only network with no
published port, a read-only root filesystem, dropped capabilities and CPU/memory/pid
limits, and sets `GHIDRA_URL=http://ghidra:9090` on the backend. To use a sidecar
elsewhere, set `GHIDRA_URL` (and `GHIDRA_API_KEY` if it sits behind an authenticating
proxy; sent as `Authorization: Bearer`) without the overlay.

| Setting | Default | Meaning |
|---|---|---|
| `GHIDRA_URL` | `""` | Sidecar base URL. Empty hides the tools. |
| `GHIDRA_API_KEY` | `""` | Optional bearer token. |
| `GHIDRA_TIMEOUT_SECONDS` | `60` | Per-request timeout (uploads get at least 120 s). |
| `GHIDRA_MAX_UPLOAD_BYTES` | `536870912` | Client-side upload cap. |
| `AGENT_WORKSPACE_DIR` | `/tmp/prowl-workspace` | Root of the per-session workspace (the overlay uses `/app/data/workspace`). |
| `AGENT_WORKSPACE_MAX_FILE_BYTES` | `104857600` | Upload cap for the workspace API. |

## Getting a file to the agent

`POST /api/v1/agent/sessions/{session_id}/files` (multipart `file`, analyst role, the
session must belong to the caller's organization) stores the file under
`AGENT_WORKSPACE_DIR/<org_id>/<session_id>/`. `GET` lists, `DELETE .../files/{name}`
removes. Names are reduced to a safe base name.

## Tools

| Tool | What it does |
|---|---|
| `ghidra_analyze` | Upload a workspace file (relative `path`) and wait up to `wait_seconds` (max 300) for the analysis; or poll with `job_id`. |
| `ghidra_attack_surface` | Functions ranked by the sidecar's security score (filters: band, category, min_score). |
| `ghidra_functions` | List functions (search by name or address, paged). |
| `ghidra_decompile` | Pseudocode of one function by hex address. |
| `ghidra_strings` | Printable strings (min length, paged). |

## Guards

- Paths are resolved inside the session's own directory: absolute paths, `..`,
  symlinks and anything whose real path leaves the directory are refused.
- The client uses http(s) only, ignores ambient proxy variables, never follows
  redirects (a bearer key is never sent elsewhere), caps responses at 8 MiB and
  validates job ids and addresses before they go into a URL path.
- Tool output is clipped at 96 KiB with a note, and labelled as untrusted content
  from the binary.
