"""L1: the ARTEX assessment profile is on by default (docs/parity/l1-artex-profile.md)."""

import pytest

from app.core.config import (
    ARTEX_PROFILE_EXCLUDED,
    ARTEX_PROFILE_FLAGS,
    ARTEX_PROFILE_VALUES,
    Settings,
)

SECRET = "l1-artex-profile-test-signing-key-0123456789abcdef"


@pytest.fixture
def env(monkeypatch):
    """A clean environment: a valid key and no value for anything the profile touches."""
    monkeypatch.setenv("SECRET_KEY", SECRET)
    for name in ("AGENT_ARTEX_PROFILE", *ARTEX_PROFILE_FLAGS, *ARTEX_PROFILE_VALUES,
                 *ARTEX_PROFILE_EXCLUDED):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def _settings() -> Settings:
    return Settings(_env_file=None)


def test_profile_lists_are_real_settings():
    fields = Settings.model_fields
    for name in (*ARTEX_PROFILE_FLAGS, *ARTEX_PROFILE_EXCLUDED):
        assert fields[name].annotation is bool, name
    for name in ARTEX_PROFILE_VALUES:
        assert name in fields
    assert not set(ARTEX_PROFILE_FLAGS) & set(ARTEX_PROFILE_EXCLUDED)
    assert not set(ARTEX_PROFILE_VALUES) & set(ARTEX_PROFILE_EXCLUDED)


def test_profile_on_by_default_sets_every_flag_and_value(env):
    s = _settings()
    assert s.AGENT_ARTEX_PROFILE is True
    for name in ARTEX_PROFILE_FLAGS:
        assert getattr(s, name) is True, name
    for name, value in ARTEX_PROFILE_VALUES.items():
        assert getattr(s, name) == value, name
    assert s.AGENT_FINDING_LESSONS == "inject"


@pytest.mark.parametrize("flag", ARTEX_PROFILE_FLAGS)
def test_explicit_false_for_one_flag_wins(env, flag):
    env.setenv(flag, "false")
    s = _settings()
    assert getattr(s, flag) is False
    for other in ARTEX_PROFILE_FLAGS:
        if other != flag:
            assert getattr(s, other) is True, other


def test_explicit_lessons_value_wins(env):
    env.setenv("AGENT_FINDING_LESSONS", "shadow")
    assert _settings().AGENT_FINDING_LESSONS == "shadow"


def test_profile_off_restores_declared_defaults(env):
    env.setenv("AGENT_ARTEX_PROFILE", "false")
    s = _settings()
    assert s.AGENT_ARTEX_PROFILE is False
    for name in (*ARTEX_PROFILE_FLAGS, *ARTEX_PROFILE_VALUES):
        assert getattr(s, name) == Settings.model_fields[name].default, name
    assert s.AGENT_FINDING_LESSONS == "shadow"


def test_profile_off_keeps_an_explicit_true(env):
    env.setenv("AGENT_ARTEX_PROFILE", "false")
    env.setenv("AGENT_WORKER_POOL", "true")
    s = _settings()
    assert s.AGENT_WORKER_POOL is True
    assert s.AGENT_GOALS is Settings.model_fields["AGENT_GOALS"].default


@pytest.mark.parametrize("profile", ["true", "false"])
def test_excluded_settings_never_turn_on(env, profile):
    env.setenv("AGENT_ARTEX_PROFILE", profile)
    s = _settings()
    for name in ARTEX_PROFILE_EXCLUDED:
        assert getattr(s, name) is False, name
