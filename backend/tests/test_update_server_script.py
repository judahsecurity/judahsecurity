"""scripts/update-server.sh, run for real against fake docker, sudo and curl."""

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "update-server.sh"

pytestmark = pytest.mark.skipif(not SCRIPT.exists(), reason="needs the full repository")

DOCKER = r"""#!/bin/bash
echo "docker $*" >> "$CALLS"
case "$*" in
  *"inspect -f"*) echo true ;;
  *"exec asm_nginx test -f"*) [[ "$*" == *"/live/$CERT/"* ]] ;;
  *"exec asm_nginx ls"*) echo "$CERT" ;;
  *"config --services"*) echo backend ;;
  *"ps --status running --services"*) echo autonomy-worker ;;
  *"ps --format json"*) echo '{"Service":"david","State":"restarting"}'; echo '{"Service":"backend","State":"running"}' ;;
  *"--profile david up"*) [ -z "$DAVID_FAILS" ] ;;
esac
"""


def git(cwd, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=cwd, check=True, capture_output=True,
    )


@pytest.fixture
def server(tmp_path):
    origin, app, fake = tmp_path / "origin", tmp_path / "app", tmp_path / "bin"
    for d in (origin / "david", fake):
        d.mkdir(parents=True)
    git(origin, "init", "-q", "-b", "main")
    (origin / ".gitignore").write_text(".env\nbackups/\n/data/david-runs/\n")
    (origin / "david" / "x").write_text("1")
    git(origin, "add", "-A")
    git(origin, "commit", "-qm", "one")
    git(tmp_path, "clone", "-q", str(origin), str(app))
    (origin / "david" / "x").write_text("2")
    git(origin, "commit", "-qam", "two")

    scripts = {
        "docker": DOCKER,
        "sudo": '#!/bin/bash\ncase "$1" in systemctl|chown) exit 0 ;; esac\nexec "$@"\n',
        "curl": "#!/bin/bash\n",
        "sleep": "#!/bin/bash\n",
    }
    for name, text in scripts.items():
        (fake / name).write_text(text)
        (fake / name).chmod(0o755)

    def run(env_text, **extra):
        (app / ".env").write_text(env_text)
        calls = tmp_path / "calls"
        calls.write_text("")
        env = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}", "CALLS": str(calls),
               "CERT": "asm.example.com", "DAVID_FAILS": "", **extra}
        # Piped in, the way the server and SSH run it.
        done = subprocess.run(["bash", "-s", "--", str(app)], input=SCRIPT.read_text(),
                              text=True, capture_output=True, env=env, timeout=60)
        lines = (app / ".env").read_text().splitlines()
        return done, dict(l.split("=", 1) for l in lines if "=" in l), calls.read_text(), app

    return run


def test_update_starts_david_on_deepseek(server):
    # No newline at the end of the file, and a key in quotes.
    done, env, calls, app = server('DOMAIN=asm.example.com\nDEEPSEEK_API_KEY="k"')
    assert done.returncode == 0, done.stderr
    assert "David is running" in done.stdout
    assert env["DEEPSEEK_API_KEY"] == '"k"'
    assert env["DAVID_LLM_CONFIG"] == "/etc/david/deepseek.json"
    assert env["DAVID_MODEL"] == "deepseek-v4-pro"
    assert env["DAVID_SERVICE_URL"] == "http://david:8790"
    assert len(env["DAVID_SERVICE_TOKEN"]) == 48
    assert env["DAVID_SERVICE_TOKEN"] not in done.stdout + done.stderr
    assert "--profile david up -d --build --no-deps david" in calls
    assert (app / "david" / "x").read_text() == "2"

    # Saved runs do not block the next update, and settings are kept.
    (app / "data" / "david-runs" / "r1").write_text("x")
    text = "".join(f"{k}={v}\n" for k, v in env.items())
    again, env2, _, _ = server(text)
    assert again.returncode == 0, again.stderr
    assert env2 == env


def test_claude_key_keeps_the_default_model_unless_deepseek_is_the_provider(server):
    base = "DOMAIN=asm.example.com\nANTHROPIC_API_KEY=a\nDEEPSEEK_API_KEY=d\n"
    _, env, _, _ = server(base)
    assert "DAVID_LLM_CONFIG" not in env and "DAVID_SERVICE_TOKEN" in env
    _, env, _, _ = server(base + "AI_PROVIDER=deepseek\n")
    assert env["DAVID_LLM_CONFIG"] == "/etc/david/deepseek.json"


def test_openai_key_alone_or_as_the_provider_starts_david_on_openai(server):
    _, env, calls, _ = server("DOMAIN=asm.example.com\nOPENAI_API_KEY=o\n")
    assert env["DAVID_LLM_CONFIG"] == "/etc/david/openai.json"
    assert env["DAVID_MODEL"] == "gpt-6.2-sol"
    assert env["DAVID_DECISION_MODEL"] == "gpt-6-luna"
    assert "--profile david up" in calls
    both = "DOMAIN=asm.example.com\nANTHROPIC_API_KEY=a\nOPENAI_API_KEY=o\n"
    _, env, _, _ = server(both)
    assert "DAVID_LLM_CONFIG" not in env
    _, env, _, _ = server(both + "DEEPSEEK_API_KEY=d\nAI_PROVIDER=openai\n")
    assert env["DAVID_LLM_CONFIG"] == "/etc/david/openai.json"


@pytest.mark.parametrize("extra", ["", "DEEPSEEK_API_KEY=d\nDAVID_ENABLED=false\n"])
def test_david_stays_off_without_a_key_or_when_disabled(server, extra):
    done, env, calls, _ = server("DOMAIN=asm.example.com\n" + extra)
    assert done.returncode == 0, done.stderr
    assert "David is not running" in done.stdout
    assert "--profile david" not in calls
    assert "DAVID_SERVICE_TOKEN" not in env


def test_david_failing_does_not_undo_the_update(server):
    done, _, _, app = server("DOMAIN=asm.example.com\nDEEPSEEK_API_KEY=d\n", DAVID_FAILS="1")
    assert done.returncode == 1
    assert "platform was updated, but David did not start" in done.stderr
    assert "restoring" not in done.stderr
    assert (app / "david" / "x").read_text() == "2"


def test_missing_certificate_stops_before_any_change(server):
    done, env, calls, app = server("DOMAIN=other.example.com\nDEEPSEEK_API_KEY=d\n")
    assert done.returncode == 1
    assert "Nothing was changed" in done.stderr and "asm.example.com" in done.stderr
    assert " build " not in calls and " up " not in calls
    assert "DAVID_SERVICE_TOKEN" not in env
    assert (app / "david" / "x").read_text() == "1"
