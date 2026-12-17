"""DATABASE_URL driver pinning (SQLAlchemy 2.1 defaults postgresql:// to psycopg 3)."""

from app.db.url import sqlalchemy_database_url


def test_bare_postgresql_url_pins_psycopg2():
    assert (
        sqlalchemy_database_url("postgresql://u:p@db:5432/asm_db")
        == "postgresql+psycopg2://u:p@db:5432/asm_db"
    )


def test_url_with_explicit_driver_is_unchanged():
    for url in (
        "postgresql+psycopg2://u:p@db/asm_db",
        "postgresql+psycopg://u:p@db/asm_db",
        "sqlite:///:memory:",
    ):
        assert sqlalchemy_database_url(url) == url


def test_settings_database_url_uses_psycopg2():
    from app.core.config import settings

    assert not settings.DATABASE_URL.startswith("postgresql://")
