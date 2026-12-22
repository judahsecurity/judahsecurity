"""Advisory component names → host package names (component_aliases)."""

from datetime import datetime, timedelta, timezone

import pytest

from app.services import runtime_evidence as rt
from app.services.component_aliases import matches, package_keys, vendored

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
KW = {"mode": "ebpf", "continuous_since": NOW - timedelta(hours=30), "lost_events": 0, "now": NOW}


def pkg(name, version="1.0", *, native=True, loaded=False, running=False):
    return {"name": name, "installed": True, "native": native, "versions": [version],
            "last_used_at": (NOW - timedelta(minutes=5)).isoformat() if loaded or running else None,
            "last_used_by": f"/usr/lib/{name}.so in /usr/sbin/nginx" if loaded or running else None,
            "executing": running, "executing_by": f"/usr/lib/{name}.so in /usr/sbin/nginx" if running else None}


def host(*packages):
    return {rt.component_key(p["name"]): p for p in packages}


def ask(components, component, state):
    got = rt.answer_component(components, component, state, **KW)
    return got[0] if got else None


def test_openssl_is_the_loaded_libssl_not_just_the_cli_package():
    # Without aliases, "openssl" matched only the idle CLI package and read as not running.
    h = host(pkg("openssl", "3.0.13"), pkg("libssl3t64", "3.0.13", running=True))
    assert ask(h, "openssl", "executing") == "true"
    assert ask(h, "openssl", "used") == "true"
    evidence = rt.answer_component(h, "openssl", "installed", **KW)[1]
    assert "libssl3t64 3.0.13" in evidence and "openssl 3.0.13" in evidence


def test_vendored_components_never_read_as_absent():
    # OpenSSL is often statically linked into wheels, Node and Go binaries the agent cannot attribute.
    h = host(pkg("openssl"), pkg("libssl3"))
    assert vendored("OpenSSL")
    assert ask(h, "openssl", "installed") == "true"
    assert ask(h, "openssl", "used") is None
    assert ask(h, "openssl", "executing") is None


def test_distribution_name_for_a_python_package():
    h = host(pkg("python3-pil", "10.2.0"))
    assert ask(h, "Pillow", "installed") == "true"
    assert ask(h, "pillow", "executing") == "false"  # not vendored, native, nothing has it loaded
    h = host(pkg("python3-pil", "10.2.0", running=True))
    assert ask(h, "pillow", "executing") == "true"


def test_convention_applies_only_to_unlisted_components():
    assert matches("requests", "python3requests")
    assert not matches("git", "python3git")  # python3-git is GitPython
    assert "python3git" not in package_keys("git")


@pytest.mark.parametrize("component,package", [
    ("zlib", "zlib1g"), ("glibc", "libc6"), ("log4j", "liblog4j2-java"), ("libpng", "libpng16-16t64"),
    ("sqlite", "sqlite-libs"), ("xz", "liblzma5"), ("openssh", "openssh-server"), ("nginx", "nginx-core"),
])
def test_common_aliases(component, package):
    assert matches(component, rt.component_key(package))


def test_absence_needs_every_installed_member_to_be_native():
    # nginx-common (configs, no ELF) is installed alongside nginx-core: nginx-core idle is not enough.
    h = host(pkg("nginx-core"), pkg("nginx-common", native=False))
    assert ask(h, "nginx", "executing") is None
    assert ask(host(pkg("nginx-core"), pkg("nginx")), "nginx", "executing") == "false"


def test_unknown_component_stays_unknown():
    assert rt.answer_component(host(pkg("libssl3")), "libfoo", "installed", **KW) is None
