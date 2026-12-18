"""q1: implicit-body writes inside sh -c / bash -c / eval / here-strings are mutations.

Before q1 ``shell_methods`` read only top-level tokens, so
``sh -c "curl -d a=1 https://a"`` skipped the baseline gate and the per-host
mutation lease.
"""

import shlex

import pytest

from app.services.agent import mutation_leases


def _shell(command):
    return {"command": command}


@pytest.mark.parametrize("command", [
    'sh -c "curl -d a=1 https://a.test/x"',
    "bash -c 'curl --json {} https://a.test/x'",
    "bash -lc 'curl -F f=@x https://a.test/up'",
    "zsh -ec 'wget --post-data=x https://a.test/x'",
    "dash -c 'curl --data-urlencode q=1 https://a.test/x'",
    'eval "curl -d a=1 https://a.test/x"',
    "eval 'curl -T f https://a.test/x'",
    'bash <<< "curl -d a=1 https://a.test/x"',
    "sudo -u me sh -c 'curl -d a=1 https://a.test/x'",
    "timeout 5 bash -c 'curl -d a=1 https://a.test/x'",
    "busybox sh -c 'curl -d a=1 https://a.test/x'",
    "sh -c \"bash -c 'curl -d a=1 https://a.test/x'\"",
    "bash <<'EOF'\ncurl -d a=1 https://a.test/x\nEOF",
    "cat <<EOF | sh\ncurl --form a=b https://a.test/x\nEOF",
])
def test_payload_writes_are_mutations(command):
    assert mutation_leases.is_mutation("sandbox_shell", _shell(command)), command


@pytest.mark.parametrize("command", [
    "sh -c 'curl https://a.test/x'",
    "bash -c 'curl -I https://a.test/x'",
    'eval "curl -G -d q=1 https://a.test/search"',
    "bash -c 'echo hello'",
    "sh script.sh",
])
def test_payload_reads_are_not_mutations(command):
    assert not mutation_leases.is_mutation("sandbox_shell", _shell(command)), command


def _nest(command, levels):
    for _ in range(levels):
        command = "sh -c " + shlex.quote(command)
    return command


def test_recursion_is_bounded_and_fails_closed():
    read = "curl https://a.test/x"
    within = _nest(read, mutation_leases.MAX_SHELL_DEPTH)
    assert mutation_leases.shell_methods(within) == {"GET"}
    beyond = _nest(read, mutation_leases.MAX_SHELL_DEPTH + 1)
    assert mutation_leases.UNREAD_METHOD in mutation_leases.shell_methods(beyond)
    assert mutation_leases.is_mutation("sandbox_shell", _shell(beyond))
    # Deeper nests stop at the cap instead of reading every level.
    assert mutation_leases.is_mutation("sandbox_shell", _shell(_nest(read, 8)))
